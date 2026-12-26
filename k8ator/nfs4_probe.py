"""Inspect one NFSv4 volume root through a pinned read-only descriptor."""
import hashlib
import os
from pathlib import Path

from .nfs4_qualify import QualificationError, observe, qualification_report, qualify_mount


def _raw_attribute(fd, name, field):
    try:
        value = os.getxattr(fd, name)
    except OSError as error:
        return observe(field, implemented=True, error=error)
    # A byte fingerprint permits comparison without printing native ACLs or labels.
    result = observe(field, implemented=True, payload=value)
    result.pop("payload", None)
    return {**result, "bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}


def _visible_application_attributes(fd):
    try:
        names = sorted(os.fsencode(name) for name in os.listxattr(fd) if name.startswith("user."))
    except OSError as error:
        return observe("visibleUserAttributeNames", implemented=True, error=error)
    return observe("visibleUserAttributeNames", implemented=True, payload=[name.hex() for name in names])


def descriptor_mount(fd, root, *, server=None, export=None):
    """Match mountinfo by the open descriptor's mount ID before checking the export path."""
    descriptor_info = Path(f"/proc/self/fdinfo/{fd}").read_text()
    mount_id = next((line.split()[1] for line in descriptor_info.splitlines() if line.startswith("mnt_id:")), None)
    mountinfo = Path("/proc/self/mountinfo").read_text()
    exact = "\n".join(line for line in mountinfo.splitlines() if line.partition(" ")[0] == mount_id)
    return qualify_mount(root, mountinfo=exact, server=server, export=export)


def inspect_mount(root, *, server=None, export=None):
    if bool(server) != bool(export):
        raise QualificationError(["expected server and export must be supplied together"])
    root = os.path.abspath(root)
    fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        mount = descriptor_mount(fd, root, server=server, export=export)
        stat = os.fstat(fd)
        fields = [
            observe("owner", implemented=True, payload=stat.st_uid),
            observe("group", implemented=True, payload=stat.st_gid),
            _raw_attribute(fd, "system.nfs4_acl", "nativeAclBytes"),
            _raw_attribute(fd, "security.selinux", "visibleLabelBytes"),
            _visible_application_attributes(fd),
            # Listing user.* xattrs above says nothing about the separate NFS named
            # attribute namespace.
            observe("named_attributes", implemented=False),
        ]
        result = qualification_report(mount, fields)
        result["scope"] = "mounted-root-only"
        return result
    finally:
        os.close(fd)
