"""Read-only device identity checks inside the unprivileged copy Pod."""
import hashlib
import json
import os
import re
import uuid
from pathlib import Path

CONTROLLERS = Path("/sys/class/nvme")
INVALID = (OSError, KeyError, TypeError, AttributeError, ValueError, RecursionError)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(metadata):
    """CSI publish context is opaque. Accept only explicit, unambiguous identities."""
    nqns = [v for v in metadata.values() if isinstance(v, str)
            and re.fullmatch(r"nqn\.[!-~]{1,219}", v)]
    ids = [v for k, v in metadata.items()
           if re.sub("[-_./]", "", k.lower()) in ("namespaceuuid", "nsuuid", "nvmenamespaceuuid", "nvmensuuid")]
    require(len(nqns) == len(ids) == 1, "no unique subsystem and namespace")
    value = uuid.UUID(ids[0])
    require(value.int and str(value) == ids[0].lower(), "invalid namespace UUID")
    return nqns[0], str(value)


def attribute(fd, name):
    with open(name, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, dir_fd=fd)) as stream:
        return stream.read(512).decode("ascii").strip()


def controller(fd):
    transport = attribute(fd, "transport")
    require(transport in ("tcp", "rdma", "fc") and attribute(fd, "state") == "live", "not live fabrics")
    return attribute(fd, "subsysnqn"), transport, os.fstat(fd).st_ino


def live():
    paths = {}
    if not CONTROLLERS.is_dir():
        return paths
    for path in CONTROLLERS.iterdir():
        if re.fullmatch(r"nvme[0-9]+", path.name):
            try:
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    paths[path] = controller(fd)
                finally:
                    os.close(fd)
            except (OSError, ValueError):
                continue
    return paths


# Check the namespace identities visible to the worker. The controller may reconnect
# through a different path, and the path alone cannot identify a volume.
def verify_disks(expected, source, destination, mode, *, sequence=False):
    """A Linux device name may be reused while CSI is reconnecting."""
    import stat
    disks = {}
    pins = json.loads(expected)
    if not isinstance(pins, dict) or not pins or set(pins) - {"source", "destination"}:
        raise ValueError("Invalid NVMe recovery identity")
    for side, path in (("source", source), ("destination", destination)):
        if side not in pins:
            continue
        info = os.stat(path, follow_symlinks=False)
        if mode == "Block" and stat.S_ISBLK(info.st_mode):
            dev = info.st_rdev
        elif mode == "Filesystem" and stat.S_ISDIR(info.st_mode):
            dev = info.st_dev
        else:
            raise ValueError("Unexpected recovered volume type")
        disk = Path("/sys/dev/block") / f"{os.major(dev)}:{os.minor(dev)}"
        value = (disk / "uuid").read_text(encoding="ascii").strip().lower()
        if not uuid.UUID(value).int or hashlib.sha256(value.encode()).hexdigest() != pins[side]:
            raise ValueError("Recovered NVMe disk identity differs from the original attachment")
        if sequence:
            serial = int((disk / "diskseq").read_text(encoding="ascii"))
            if serial <= 0:
                raise ValueError("Missing disk sequence number")
            disks[side] = (dev, serial)
    return disks
