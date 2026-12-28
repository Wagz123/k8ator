"""Extra proof for a live publication during the first post-copy source scan.

A failed scan has no usable digest. Only the already copied, independently
verified earlier tree can be the basis of a single delta under the seed lease.
Never infer that a mismatching target is legitimate from later source changes.
"""
from contextlib import closing
import hashlib
import os
import stat
import threading

from .fidelity import capture
from .fresh_read import _meta_line, tree_descriptors, verify_tree


# Bound the optional evidence independently of the scanner's spill budget.
# Above this bound the ordinary verifier still runs, but an interrupted
# source scan cannot authorize a delta. Never retain paths or payloads.
_MAX_ENTRIES = 4096


def _stamp(path, fd, security):
    info = os.fstat(fd)
    kind = "root" if not path else "dir" if stat.S_ISDIR(info.st_mode) else "file"
    digest = hashlib.sha256(_meta_line(path, kind, security))
    digest.update(f"\n{info.st_dev} {info.st_ino} {info.st_ctime_ns} {info.st_mtime_ns}".encode("ascii"))
    return digest.digest()


class SeedProof:
    def __init__(self):
        self._lock = threading.Lock()
        self._entries = set()
        self.settled = None
        self._source = self._target = None

    def record(self, path, fd, security):
        # Record the security we wrote and the identity and times immediately
        # after the write. The copy manifest alone does not cover xattrs.
        with self._lock:
            if self._entries is None:
                return
            if len(self._entries) >= _MAX_ENTRIES:
                self._entries = None
                return
            if not path:
                info = os.fstat(fd)
                self._target = info.st_dev, info.st_ino
            # The canonical scanner separates components with NUL.
            self._entries.add(_stamp(os.fsencode(path).replace(b"/", b"\0"), fd, security))

    def check_written(self, target, manifest):
        if self._entries is None:
            raise ValueError("interrupted online scan exceeds the bounded metadata proof")
        expected = self._entries.copy()
        with closing(tree_descriptors(target, manifest.records())) as entries:
            for path, fd in entries:
                observed = _stamp(path, fd, capture(fd, "posix"))
                if observed not in expected:
                    raise ValueError("destination identity or metadata changed after initial write")
                expected.remove(observed)
        if expected:
            raise ValueError("destination entries missing after initial write")

    def pin(self, source):
        self._source = self._identity(source)
        observed = verify_tree(source)
        if not observed["complete"]:
            raise ValueError("incomplete source read after online scan movement")
        self.settled = observed
        return observed["treeDigest"]

    @staticmethod
    def _identity(root):
        info = os.stat(root, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("online readback root changed type")
        return info.st_dev, info.st_ino

    def require(self, root, *, target=False):
        # Compare the explicit time digest as well as the content and
        # security digests. No retry of this read is allowed.
        original = self._target if target else self._source
        if (not self.settled or self._identity(root) != original or
                verify_tree(root) != self.settled or self._identity(root) != original):
            raise ValueError("source kept changing or target failed independent online readback")
