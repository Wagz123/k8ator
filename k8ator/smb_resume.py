"""Bounded reconnects with independent writer checks and verified stream prefixes."""
import hashlib

from .smb_streams import MAX_CHUNK, READ, handle, metadata, query, read_at, require

MAIN = "::$DATA"


class Recovery:
    def __init__(self, config, binding, live, grant):
        from .replica_handoff import Observer
        self.client = Observer(config)
        self.scope = dict(binding=binding, phase="seed" if live else "freeze", grant=grant)
        self.attempts = self.verified = 0
        self.worker = self.restore = self.publish = None

    def authorize(self):
        raise ValueError("An interrupted session needs Kubernetes worker isolation")


def identity(fd):
    from smbprotocol.file_info import FileInternalInformation
    value = query(fd, FileInternalInformation, raw=True)
    require(len(value) == 8 and any(value), "Missing stable SMB file identity")
    return value


class Prefix:
    """Keep the acknowledged digest and at most one uncertain write, never the whole file."""
    def __init__(self):
        self.count = 0
        self.digest = hashlib.sha256()
        self.pending = b""
        self.rebuild = False

    def check(self, read_source, read_target, length):
        """Rehash both prefixes before advancing the resume offset."""
        require(self.rebuild or self.count <= length <= self.count + len(self.pending),
                "Unexpected partial SMB length")
        expected = self.digest.copy()
        expected.update(self.pending[:length-self.count])
        for read in (read_source, read_target):
            actual = hashlib.sha256()
            pos = 0
            while pos < length:
                want = min(MAX_CHUNK, length-pos)
                data = read(pos, want)
                require(0 < len(data) <= want, "Invalid partial SMB read")
                actual.update(data)
                pos += len(data)
            if self.rebuild:
                # A replacement has already matched the full source tree to
                # the checkpoint. Reconstruct the hash from that source.
                expected, self.rebuild = actual, False
            else:
                require(actual.digest() == expected.digest(), "Partial SMB content changed")
        require(not read_target(length, 1), "Partial SMB stream grew")
        # A disconnect can split the last write. Carry forward only proven bytes.
        self.count, self.digest, self.pending = length, expected, b""


class FileProgress:
    def __init__(self, publish=None, restore=None):
        self.publish, self.restore = publish, restore
        self.verified = 0
        self.disconnected = False
        self.streams = {}

    def pin(self, source, target, original, security, target_security):
        """Pin both file identities, stream layout and security descriptors."""
        current = (identity(source), identity(target), original, security, target_security)
        if not self.restore and not hasattr(self, 'pinned'):
            self.pinned = current
            if self.publish:
                self.publish(current)
            return {}
        self.disconnected = False
        if self.restore:
            from .smb_replacement import restore_file
            self.streams = restore_file(self.restore, current, metadata(target)["streams"])
            self.restore = None
            self.pinned = current
        require(current == self.pinned, "SMB file identity, metadata or security changed")
        sizes = metadata(target)["streams"]
        require(sizes.keys() == self.streams.keys(), "Partial SMB stream set changed")
        return sizes

    def verify(self, left, right, path, sizes):
        # Validate all acknowledged streams before allowing even one new byte.
        for name, length in sizes.items():
            file = path if name == MAIN else path + name
            with handle(left, file, READ) as src, handle(right, file, READ) as dst:
                self.streams[name].check(lambda pos, n: read_at(src, pos, n),
                                         lambda pos, n: read_at(dst, pos, n), length)
        return sum(sizes.values())

    def call(self, operation, *args):
        from smbprotocol.exceptions import SMBConnectionClosed, IOTimeout
        try:
            return operation(*args)
        except (ConnectionError, TimeoutError, SMBConnectionClosed, IOTimeout):
            # Preserve the transport signal even when FLUSH or teardown masks it.
            self.disconnected = True
            raise

    def write(self, prefix, fd, offset, data):
        # A timeout cannot tell us how many bytes reached the server. Keep the proposed
        # write until a full acknowledgement or a validated prefix resolves it.
        prefix.pending = data
        written = self.call(fd.write, data, offset)
        if type(written) is int and written == len(data):
            prefix.digest.update(data)
            prefix.count += written
            prefix.pending = b""
        return written
