"""Cold VM disk worker. The second Pod gets two read-only mounts and no API token."""
import argparse
from contextlib import ExitStack
import json
import os
import stat

from . import block_cutover as block
from .transfer import copy_fds


def check(condition, message):
    if not condition:
        raise ValueError(message)


def image(root, writable=False):
    names = set(os.listdir(root))
    # A privileged inspector is unnecessary for ext4's reserved recovery directory.
    if "lost+found" in names:
        info = os.lstat(os.path.join(root, "lost+found"))
        check(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_nlink == 2,
              "Unexpected recovery directory")
        names.remove("lost+found")
    check(names == {"disk.img"}, "Expected one standalone disk.img")
    path = os.path.join(root, "disk.img")
    before = os.lstat(path)
    check(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "Expected a single-link regular disk image")
    fd = os.open(path, os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDWR if writable else os.O_RDONLY))
    try:
        info = os.fstat(fd)
        check(os.path.samestat(before, info) and info.st_nlink == 1 and info.st_size > 0
              and not info.st_size % 512 and not os.listxattr(fd), "Unsupported disk metadata or size")
        check((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (107, 107, 0o660),
              "Expected CDI owner 107:107 and mode 0660")
        check(os.pread(fd, 4, 0) != b"QFI\xfb", "QCOW images and backing chains require separate review")
        return fd
    except BaseException:
        os.close(fd)
        raise


# Keep the proof independent of the writer's open descriptors. The verifier opens both
# endpoints read-only and must compare the same disk representation.
def run(mode, capacity, copy, roots=("/origin", "/target")):
    with ExitStack() as stack:
        if mode == "Block":
            paths = ("/dev/origin", "/dev/target")
            if copy:
                receipt = block.transfer_raw_block(*paths, capacity)
                return dict(bytes=capacity, sha256=receipt["source_sha256"])
            disks = []
            for path in paths:
                fd = os.open(path, os.O_RDONLY)
                stack.callback(os.close, fd)
                block._require_block(fd)
                check(block._size_fd(fd) == capacity, "Changed device size")
                disks.append(fd)
            check(os.fstat(disks[0]).st_rdev != os.fstat(disks[1]).st_rdev
                  and block._logical_sector(disks[0]) == block._logical_sector(disks[1]), "Device mismatch")
            size = capacity
        else:
            check(mode == "Filesystem", "Unexpected volume mode")
            disks = []
            for index, root in enumerate(roots):
                fd = image(root, index == 1 and copy)
                stack.callback(os.close, fd)
                disks.append(fd)
            a, b = map(os.fstat, disks)
            check(a.st_dev != b.st_dev and a.st_size == b.st_size <= capacity, "Image geometry or identity mismatch")
            size = a.st_size
            if copy:
                digest = copy_fds(*disks, size, lambda n: None)
                return dict(bytes=size, sha256=digest.hex())
        first, second = (block._digest_fd(fd, size) for fd in disks)
        check(first == second, "Disk readback mismatch")
        return dict(bytes=size, sha256=first)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("Block", "Filesystem"))
    parser.add_argument("capacity", type=int)
    parser.add_argument("--copy", action="store_true")
    print(json.dumps(run(**vars(parser.parse_args()))))
