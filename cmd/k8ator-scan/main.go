//go:build linux && (amd64 || arm64)

// k8ator-scan computes the mounted ext4 content manifest in canonical path order.
// Each root subtree streams into bounded private scratch. The coordinator consumes
// those ranges in order, including names that sort between a directory and its children.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

var unsupported = errors.New("the native scanner requires a local ext4 filesystem")
var scratchFull = errors.New("scan scratch quota exceeded")
var width = errors.New("directory working set exceeds the native scanner limit")
var empty = sha256.Sum256(nil)

// Only a complete, read-only summary caller can retry these observations.
// A missing root, permission error, replaced inode or failed read is fatal.
var directoryMoved = errors.New("directory changed during enumeration")
var leafVanished = errors.New("regular file disappeared before open")

func moving(err error) bool {
	return err == directoryMoved || err == leafVanished
}

type row struct {
	name, key string
	inode     uint64
	kind      byte
	subtree   bool
	observed  *syscall.Stat_t
}
type counts struct{ Files, Directories, Bytes int64 }

func (c *counts) add(n counts) {
	c.Files += n.Files
	c.Directories += n.Directories
	c.Bytes += n.Bytes
}

type quota struct {
	sync.Mutex
	left int64
}
type segment struct {
	f    *os.File
	q    *quota
	used int64
}

// Reserve before writing so concurrent subtrees cannot each consume the same free space.
// A failed write keeps its reservation until the segment closes.
func (s *segment) Write(p []byte) (int, error) {
	n := int64(len(p))
	s.q.Lock()
	if n > s.q.left {
		s.q.Unlock()
		return 0, scratchFull
	}
	s.q.left -= n
	s.used += n
	s.q.Unlock()
	return s.f.Write(p)
}
func (s *segment) close() {
	s.f.Close()
	os.Remove(s.f.Name())
	s.q.Lock()
	s.q.left += s.used
	s.q.Unlock()
}

// Match scan_walk.escape_component for each directory entry. Names can contain
// invalid UTF-8, and the escaped bytes determine both ordering and the digest.
func escape(s string) string {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 32 && b < 127 && b != '\\' {
			continue
		}
		h := "0123456789abcdef"
		v := make([]byte, 0, len(s)+8)
		for j := 0; j < len(s); j++ {
			c := s[j]
			switch c {
			case '\\':
				v = append(v, '\\', '\\')
			case '\t':
				v = append(v, '\\', 't')
			case '\n':
				v = append(v, '\\', 'n')
			case '\r':
				v = append(v, '\\', 'r')
			default:
				if c >= 32 && c < 127 {
					v = append(v, c)
				} else {
					v = append(v, '\\', 'x', h[c>>4], h[c&15])
				}
			}
		}
		return string(v)
	}
	return s
}
func same(a, b *syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// Each directory has two positions in the lexical stream, its own row and the
// disjoint prefix range containing its descendants. For example, a! sorts before a/.
func list(fd int, dev uint64, capBytes int) ([]row, int, error) {
	var rows []row
	buf := make([]byte, 32768)
	cost := 0
	for {
		n, err := syscall.ReadDirent(fd, buf)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			break
		}
		for p := buf[:n]; len(p) > 0; {
			if len(p) < 20 {
				return nil, 0, errors.New("short directory entry")
			}
			// These offsets describe linux_dirent64 on the little-endian
			// architectures in the build constraint. Validate the stride
			// before advancing to the next record.
			l := int(binary.LittleEndian.Uint16(p[16:18]))
			if l < 20 || l > len(p) {
				return nil, 0, errors.New("bad directory entry length")
			}
			ino := binary.LittleEndian.Uint64(p)
			kind := p[18]
			raw := p[19:l]
			i := bytes.IndexByte(raw, 0)
			if i < 0 {
				return nil, 0, errors.New("unterminated name")
			}
			name := string(raw[:i])
			p = p[l:]
			if name == "." || name == ".." {
				continue
			}
			if name == "" || ino == 0 {
				return nil, 0, errors.New("unproven directory entry")
			}
			if kind == syscall.DT_UNKNOWN {
				return nil, 0, unsupported
			}
			if kind == syscall.DT_LNK {
				return nil, 0, fmt.Errorf("%q is a symlink; refusing", name)
			}
			if kind != syscall.DT_DIR && kind != syscall.DT_REG {
				return nil, 0, fmt.Errorf("unsupported directory entry type %d", kind)
			}
			key := escape(name)
			e := row{name: name, key: key, inode: ino, kind: kind}
			if kind == syscall.DT_DIR {
				child, info, err := open(fd, e, dev)
				if err != nil {
					return nil, 0, err
				}
				syscall.Close(child)
				e.observed = &info
				cost += 192
			}
			rows = append(rows, e)
			cost += len(name) + len(key) + 140
			if kind == syscall.DT_DIR {
				e.subtree = true
				e.key += "/"
				rows = append(rows, e)
				cost += len(key) + 142
			}
			if cost > capBytes {
				return nil, 0, width
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].key < rows[j].key })
	return rows, cost, nil
}

const seekData = 3

var zeroes = struct {
	sync.Mutex
	entries map[int64][]byte
	buffer  [1 << 20]byte
}{entries: make(map[int64][]byte)}

// Only reuse a digest by length when SEEK_DATA confirms a hole through EOF. A nil digest
// requests a normal read from offset zero.
func sparseChecksum(fd int, st syscall.Stat_t) ([]byte, error) {
	if st.Size < 1<<20 || st.Blocks != 0 {
		return nil, nil
	}
	_, err := syscall.Seek(fd, 0, seekData)
	if err != syscall.ENXIO {
		if err != nil && err != syscall.EINVAL && err != syscall.ENOTSUP && err != syscall.ENOSYS {
			return nil, err
		}
		_, err = syscall.Seek(fd, 0, 0)
		return nil, err
	}
	zeroes.Lock()
	defer zeroes.Unlock()
	if prior, ok := zeroes.entries[st.Size]; ok {
		return prior, nil
	}
	digest := sha256.New()
	for remaining := st.Size; remaining > 0; {
		n := min(remaining, int64(len(zeroes.buffer)))
		digest.Write(zeroes.buffer[:n])
		remaining -= n
	}
	checksum := digest.Sum(nil)
	if len(zeroes.entries) >= 32 {
		clear(zeroes.entries)
	}
	zeroes.entries[st.Size] = checksum
	return checksum, nil
}

type worker struct {
	data  []byte
	line  []byte
	sha   hash.Hash
	dev   uint64
	count counts
}

func newWorker(dev uint64) *worker {
	return &worker{data: make([]byte, 256*1024), line: make([]byte, 0, 1024), sha: sha256.New(), dev: dev}
}

// Anchor lookup at the enumerated parent and compare the opened inode to the directory
// entry. O_NONBLOCK also prevents a substituted FIFO from stalling the check.
func open(parent int, e row, dev uint64) (int, syscall.Stat_t, error) {
	var st syscall.Stat_t
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	if e.kind == syscall.DT_DIR {
		flags |= syscall.O_DIRECTORY
	}
	fd, err := syscall.Openat(parent, e.name, flags, 0)
	if err != nil {
		if e.kind == syscall.DT_REG && e.name != "lost+found" && err == syscall.ENOENT {
			return -1, st, leafVanished
		}
		return -1, st, err
	}
	if err = syscall.Fstat(fd, &st); err != nil || (e.observed != nil && !same(e.observed, &st)) || st.Ino != e.inode || st.Dev != dev || e.kind == syscall.DT_REG && st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		syscall.Close(fd)
		if err == nil {
			err = errors.New("directory entry changed or crossed a filesystem")
		}
		return -1, st, err
	}
	return fd, st, nil
}
func (w *worker) emit(parent int, e row, prefix string, out io.Writer, available, depth int) error {
	fd, st, err := open(parent, e, w.dev)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if e.subtree {
		if depth >= 96 {
			return width
		}
		return w.walk(fd, st, prefix+e.key, out, available, depth+1)
	}
	v := w.line[:0]
	d := e.kind == syscall.DT_DIR
	if d {
		v = append(v, 'd')
		w.count.Directories++
	} else {
		v = append(v, 'f')
	}
	v = append(v, '\t')
	v = append(v, prefix...)
	v = append(v, e.key...)
	if !d {
		sum, err := sparseChecksum(fd, st)
		if err != nil {
			return err
		}
		if st.Size == 0 {
			var probe [1]byte
			n, err := syscall.Read(fd, probe[:])
			if err != nil || n != 0 {
				return errors.New("empty file changed or unreadable")
			}
			sum = empty[:]
		} else if sum == nil {
			w.sha.Reset()
			var cnt int64
			for {
				n, err := syscall.Read(fd, w.data)
				if err == syscall.EINTR {
					continue
				}
				if err != nil {
					return err
				}
				if n == 0 {
					break
				}
				cnt += int64(n)
				_, _ = w.sha.Write(w.data[:n])
			}
			if cnt != st.Size {
				return errors.New("file size changed")
			}
			sum = w.sha.Sum(nil)
		}
		var end syscall.Stat_t
		if err := syscall.Fstat(fd, &end); err != nil {
			return err
		}
		if !same(&st, &end) {
			return errors.New("file changed during read")
		}
		v = append(v, '\t')
		v = strconv.AppendInt(v, st.Size, 10)
		v = append(v, '\t')
		v = hex.AppendEncode(v, sum)
		w.count.Files++
		w.count.Bytes += st.Size
	}
	v = append(v, '\t')
	v = strconv.AppendUint(v, uint64(st.Mode&07777), 8)
	v = append(v, '\t')
	v = strconv.AppendUint(v, uint64(st.Uid), 10)
	v = append(v, '\t')
	v = strconv.AppendUint(v, uint64(st.Gid), 10)
	v = append(v, '\n')
	_, err = out.Write(v)
	w.line = v[:0]
	return err
}
func stableDir(fd int, st syscall.Stat_t) error {
	var end syscall.Stat_t
	if err := syscall.Fstat(fd, &end); err != nil {
		return err
	}
	if !same(&st, &end) {
		// A change to ownership, mode, identity or link count does not
		// qualify as a publication into an otherwise stable directory.
		if st.Dev == end.Dev && st.Ino == end.Ino && st.Mode == end.Mode &&
			st.Uid == end.Uid && st.Gid == end.Gid && st.Nlink == end.Nlink && st.Mtim != end.Mtim {
			return directoryMoved
		}
		return errors.New("directory identity or metadata changed during enumeration")
	}
	return nil
}

// Each ancestor retains its sorted list while descending. Charge it against the same
// branch budget until the recursive call returns.
func (w *worker) walk(fd int, st syscall.Stat_t, prefix string, out io.Writer, available, depth int) error {
	rows, used, err := list(fd, st.Dev, available)
	if err != nil {
		return err
	}
	for _, e := range rows {
		if err = w.emit(fd, e, prefix, out, available-used, depth); err != nil {
			return err
		}
	}
	return stableDir(fd, st)
}

type completed struct {
	seg *segment
	n   counts
	err error
}
type resultDigest struct {
	h    hash.Hash
	tail []byte
}

// The on-disk rows end in LF. The public digest has LF only between rows.
func (d *resultDigest) Write(p []byte) (int, error) {
	if len(p) != 0 {
		if len(d.tail) > 0 {
			d.h.Write(d.tail)
		}
		d.h.Write(p[:len(p)-1])
		d.tail = append(d.tail[:0], p[len(p)-1])

	}
	return len(p), nil
}
func scan(path, scratch string, jobs int, budget int64, progress bool) (map[string]any, error) {
	return scanTo(path, scratch, jobs, budget, progress, nil)
}

// Optionally retain the exact canonical rows on a caller-owned scratch fd.
// Both the retained manifest and in-flight ranges count against one quota.
func scanTo(path, scratch string, jobs int, budget int64, progress bool, manifest *os.File) (summary map[string]any, failure error) {
	fd, err := syscall.Open(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err = syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	var fs syscall.Statfs_t
	if err = syscall.Fstatfs(fd, &fs); err != nil {
		return nil, err
	}
	if fs.Type != 0xef53 {
		return nil, unsupported
	}
	if scratch == "" {
		scratch = os.TempDir()
	}
	rootName, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil, err
	}
	scratchRoot, err := filepath.EvalSymlinks(scratch)
	if err != nil {
		return nil, err
	}
	scratchRoot, err = filepath.Abs(scratchRoot)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(rootName, scratchRoot)
	if err != nil {
		return nil, err
	}
	if relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, errors.New("scan scratch must be outside the selected tree")
	}
	rows, _, err := list(fd, st.Dev, 8<<20)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(scratch, "k8ator-partitions-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	dg := &resultDigest{h: sha256.New()}
	q := &quota{left: budget}
	var sink io.Writer = dg
	if manifest != nil {
		sink = io.MultiWriter(&segment{f: manifest, q: q}, dg)
	}
	dest := bufio.NewWriterSize(sink, 256<<10)
	group := newWorker(st.Dev)
	// Index by sorted position so a faster sibling cannot overtake a slower one.
	// Completed ranges count toward the worker limit until consumed.
	pending := map[int]chan completed{}
	next := 0
	start := func(e row, ch chan completed) {
		w := newWorker(st.Dev)
		f, err := os.CreateTemp(tmp, "range-")
		if err != nil {
			ch <- completed{err: err}
			return
		}
		s := &segment{f: f, q: q}
		buf := bufio.NewWriterSize(s, 128<<10)
		err = w.emit(fd, e, "", buf, 8<<20, 0)
		if err == nil {
			err = buf.Flush()
		}
		ch <- completed{seg: s, n: w.count, err: err}
	}
	defer func() {
		// An early return must still join workers before closing the shared root
		// descriptor and removing scratch.
		for _, ch := range pending {
			r := <-ch
			// Never let a concurrent failure disappear behind a retry.
			if moving(failure) && r.err != nil {
				failure = fmt.Errorf("multiple scan failures: %v and %v", failure, r.err)
			}
			if r.seg != nil {
				r.seg.close()
			}
		}
	}()
	for i, e := range rows {
		for next < len(rows) && len(pending) < jobs {
			j := next
			next++
			if rows[j].subtree {
				ch := make(chan completed, 1)
				pending[j] = ch
				go start(rows[j], ch)
			}
		}
		if !e.subtree {
			if err = group.emit(fd, e, "", dest, 8<<20, 0); err != nil {
				return nil, err
			}
			continue
		}
		ch := pending[i]
		r := <-ch
		delete(pending, i)
		if r.seg != nil {
			if r.err == nil {
				_, r.err = r.seg.f.Seek(0, 0)
			}
			if r.err == nil {
				var output io.Writer = dest
				var segmentHash hash.Hash
				if progress {
					segmentHash = sha256.New()
					output = io.MultiWriter(dest, segmentHash)
				}
				_, r.err = io.Copy(output, r.seg.f)
				if progress && r.err == nil {
					r.err = json.NewEncoder(os.Stderr).Encode(map[string]any{"directory": e.key[:len(e.key)-1], "files": r.n.Files, "directories": r.n.Directories, "bytes": r.n.Bytes, "streamSha256": hex.EncodeToString(segmentHash.Sum(nil))})
				}
			}
			r.seg.close()
		}
		if r.err != nil {
			return nil, r.err
		}
		group.count.add(r.n)
	}
	if err = stableDir(fd, st); err != nil {
		return nil, err
	}
	if err = dest.Flush(); err != nil {
		return nil, err
	}
	return map[string]any{"files": group.count.Files, "bytes": group.count.Bytes, "directories": group.count.Directories, "sha256": hex.EncodeToString(dg.h.Sum(nil))}, nil
}
func main() {
	p := flag.String("root", "", "root")
	tmp := flag.String("scratch", "", "scratch")
	progress := flag.Bool("progress", false, "emit one JSON receipt per completed top-level directory to stderr")
	version := flag.Bool("version", false, "print the Go runtime version and exit")
	n := flag.Int("workers", min(16, runtime.GOMAXPROCS(0)), "parallel directory readers, from 1 to 16")
	cap := flag.Int64("scratch-bytes", 512<<20, "scratch")
	output := flag.Int("manifest-fd", -1, "inherited private scratch descriptor for canonical rows")
	flag.Parse()
	if *version {
		fmt.Println(runtime.Version())
		return
	}
	if *n < 1 || *n > 16 || *cap < 1 {
		os.Exit(2)
	}
	var manifest *os.File
	if *output != -1 {
		if *output < 3 {
			os.Exit(2)
		}
		manifest = os.NewFile(uintptr(*output), "manifest")
		if manifest == nil {
			os.Exit(2)
		}
	}
	r, err := scanTo(*p, *tmp, *n, *cap, *progress, manifest)
	if manifest != nil {
		if closeErr := manifest.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		// Report a distinct error only for independent summaries. Do not
		// fall back to another scanner or reuse partially written output.
		if moving(err) && !*progress && manifest == nil {
			os.Exit(5)
		}
		// Exit 4 selects the general scanner for unsupported input shapes.
		if errors.Is(err, width) || errors.Is(err, unsupported) || errors.Is(err, scratchFull) {
			os.Exit(4)
		}
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(r)
}
