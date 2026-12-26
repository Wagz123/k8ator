"""Qualify a Linux NFSv4.2 mount for persistent per-inode SELinux labels."""
import os
from pathlib import Path
import re

from .nfs4_qualify import QualificationError

LABEL = "security.selinux"
# RFC 7862, FATTR4_SEC_LABEL (attribute 80) in the third supported-attribute word.
SEC_LABEL_BIT = 1 << (80 - 64)


def _advertises_labels(mount, stats):
    words = []
    active = False
    for line in stats.splitlines():
        if line.startswith("device "):
            header = re.fullmatch(r"device (.+) mounted on (.+) with fstype (\S+) statvers=\S+", line)
            active = bool(header and tuple(re.sub(r"\\\\([0-7]{3})", lambda m: chr(int(m[1], 8)), part) for part in header.groups())
                          == (mount["source"], mount["path"], mount["fstype"]))
        elif active and line.lstrip().startswith("nfsv4:"):
            bits = re.search(r"(?:^|[,\s])bm2=(0x[0-9a-fA-F]+)(?:,|$)", line)
            if bits:
                words.append(int(bits[1], 16))
    # Multiple matching records make the advertised feature ambiguous. A capability on a
    # different mount of this server cannot qualify this one.
    return len(words) == 1 and bool(words[0] & SEC_LABEL_BIT)


def require_label_mount(mount):
    options = set(mount["options"].split(","))
    # A mount-wide context can mask differences between stored inode labels. Require both
    # client enforcement and independent server support.
    override = any(opt.partition("=")[0] in {"context", "fscontext", "defcontext", "rootcontext"} for opt in options)
    if mount["version"] != "4.2" or "seclabel" not in options or override:
        raise QualificationError(["persistent label staging requires an NFSv4.2 seclabel mount without context overrides"])
    if Path("/sys/fs/selinux/enforce").read_bytes().strip() != b"1":
        raise QualificationError(["an enforcing SELinux client is required"])
    if not _advertises_labels(mount, Path("/proc/self/mountstats").read_text()):
        raise QualificationError(["the NFS server did not advertise per-file security labels on this mount"])


def inode_label(fd):
    label = os.getxattr(fd, LABEL)
    payload = label.removesuffix(b"\0")
    fields = payload.split(b":", 3)
    if len(fields) != 4 or not all(fields) or fields[2] == b"unlabeled_t" or b"\0" in payload:
        raise QualificationError(["a missing, unlabeled or unrecognized inode context cannot certify persistent labels"])
    return label
