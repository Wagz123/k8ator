"""Native ACL capture, replay and independent readback for isolated staging trees."""
import os
import stat
from pathlib import Path

from . import worker_labels, unix_nfs

NFS4_ACL = "system.nfs4_acl"
NFS4_EXTRA = {"system.nfs4_dacl", "system.nfs4_sacl"}
POSIX_ACLS = {"system.posix_acl_access", "system.posix_acl_default"}
# Positive lab qualification is intentionally closed. The readers remain, but a copy must not report them as faithful.
GATED_PROFILES = {"nfs4", "smb"}
QUALIFIED_PROFILES = {"posix", "fixture-content-only"}


def mount_type(path):
    info = Path("/proc/self/mountinfo")
    if not info.is_file():
        return ""
    path = path.resolve()
    match = (-1, "")
    for line in info.read_text().splitlines():
        left, _, right = line.partition(" - ")
        where = Path(left.split()[4].replace(r"\040", " ").replace(r"\011", "\t").replace(r"\134", "\\"))
        if where == path or where in path.parents:
            if len(where.parts) > match[0]:
                match = (len(where.parts), right.split()[0])
    return match[1]


def gated_profile(profile):
    if profile in GATED_PROFILES:
        raise ValueError(
            f"{profile} preservation is explicitly unqualified and is refused. "
            "Positive NFSv4 and SMB qualification is gated closed, so a byte match is not faithful security preservation."
        )


def application_xattrs(names):
    """Application-owned attributes, independent of the filesystem's security namespaces."""
    return {name for name in names if name.startswith("user.")}


def application_values(target):
    return {name: _get_xattr(target, name) for name in application_xattrs(_list_xattrs(target))}


def sync_xattr_values(target, current, wanted):
    for name in current.keys() - wanted.keys():
        os.removexattr(target, name)
    for name, value in wanted.items():
        if current.get(name) != value:
            os.setxattr(target, name, value)


def allowed_xattrs(profile):
    if profile == "posix":
        return set(POSIX_ACLS)
    if profile == "nfs4":
        return {NFS4_ACL} | set(NFS4_EXTRA)
    if profile == "fixture-content-only":
        return None
    return set()


def unqualified_xattrs(names, profile):
    names = set(names)
    if profile == "fixture-content-only":
        return {name for name in names if name.startswith(("security.", "trusted.", "system."))}
    if profile == "posix":
        return names - POSIX_ACLS - application_xattrs(names)
    return names - allowed_xattrs(profile)


def reject_unqualified_xattrs(names, profile):
    extra = sorted(unqualified_xattrs(names, profile))
    if extra:
        raise ValueError(
            "Unqualified security attributes (" + ", ".join(extra) + ") are not preserved by the "
            + profile + " profile. Refusing rather than declaring a faithful copy."
        )


def check_profile(profile, source, target):
    if profile not in {"nfs4", "smb", "posix", "fixture-content-only"}:
        raise ValueError("Filesystem plans must declare fidelity: nfs4, smb, posix or fixture-content-only")
    gated_profile(profile)
    if profile not in QUALIFIED_PROFILES:
        raise ValueError(f"{profile} is not a qualified preservation profile")
    for path in (source, target):
        fs = mount_type(path)
        if fs in {"cifs", "smb3"} and profile != "smb":
            raise ValueError("An SMB mount requires the native SMB security profile, which is gated unqualified")
        if fs in {"nfs", "nfs4"} and profile != "nfs4" and not (profile == "posix" and unix_nfs.active()):
            raise ValueError("NFS staging requires explicit NFSv4 ACL support, which is gated unqualified")
        if os.name == "nt" and str(path.resolve()).startswith(chr(92) * 2) and profile != "smb":
            raise ValueError("UNC paths require the native SMB security profile, which is gated unqualified")
    if profile == "smb" and os.name != "nt":
        raise ValueError("SMB ACLs require the Windows security descriptor adapter")
    if profile in {"nfs4", "posix"} and not hasattr(os, "listxattr"):
        raise ValueError("The selected profile requires Linux ownership and ACL APIs")


def _list_xattrs(target):
    if isinstance(target, int):
        return set(os.listxattr(target))
    return set(os.listxattr(target, follow_symlinks=False))


def _get_xattr(target, name):
    if isinstance(target, int):
        return os.getxattr(target, name)
    return os.getxattr(target, name, follow_symlinks=False)


def unix_security(path, profile):
    if not isinstance(path, int):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("Refusing to follow a symlink while reading security attributes")
    else:
        st = os.fstat(path)
    if profile == "posix" and stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
        raise ValueError("The mounted-volume POSIX handoff cannot verify hard-link topology")
    names = _list_xattrs(path)
    if profile == "posix" and unix_nfs.active():
        names = unix_nfs.check_attributes(path, names, st)
    label = worker_labels.check_inode(path, names) if profile == "posix" else None
    if label is not None:
        names = names - {worker_labels.LABEL}
    reject_unqualified_xattrs(names, profile)
    if profile == "nfs4":
        # Some Linux NFS clients support getxattr without listing this key.
        attrs = {NFS4_ACL: _get_xattr(path, NFS4_ACL)}
        attrs.update({name: _get_xattr(path, name) for name in names & NFS4_EXTRA})
    else:
        if NFS4_ACL in names:
            raise ValueError("NFSv4 ACLs require the nfs4 profile")
        kept = names & POSIX_ACLS
        if profile == "posix":
            kept |= application_xattrs(names)
        attrs = {name: _get_xattr(path, name) for name in kept}
    if label is not None:
        attrs[worker_labels.LABEL] = label
    return (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), attrs)


def capture(path, profile):
    if profile == "smb":
        from .windows_acl import descriptor
        return descriptor(path)
    return unix_security(path, profile)


# Ownership changes can clear special mode bits. Restore ownership before applying
# permissions and treat kernel labels as evidence to check, never labels to synthesize.
def apply_security(path, profile, snapshot):
    if profile == "smb":
        from .windows_acl import apply_descriptor
        apply_descriptor(path, snapshot)
        return
    uid, gid, mode, attrs = snapshot
    if worker_labels.LABEL in attrs or (profile == "posix" and worker_labels.active()):
        observed = worker_labels.check_inode(path, _list_xattrs(path))
        if observed != attrs.get(worker_labels.LABEL) or (observed is None and worker_labels.LABEL in attrs):
            raise ValueError("Refusing to change a destination SELinux label")
        attrs = {k: v for k, v in attrs.items() if k != worker_labels.LABEL}
    if isinstance(path, int):
        current = os.fstat(path)
        if (current.st_uid, current.st_gid) != (uid, gid):
            try:
                os.fchown(path, uid, gid)
            except PermissionError as error:
                raise PermissionError(f"Cannot preserve UID {uid} and GID {gid} with the current copy identity. No handoff is permitted.") from error
        if stat.S_IMODE(current.st_mode) != mode or (current.st_uid, current.st_gid) != (uid, gid):
            os.fchmod(path, mode)
        listed = _list_xattrs(path)
        managed = POSIX_ACLS | application_xattrs(listed) if profile == "posix" else NFS4_EXTRA
        for key in (listed & managed) - attrs.keys():
            os.removexattr(path, key)
        for key, value in attrs.items():
            os.setxattr(path, key, value)
        return
    current = os.lstat(path)
    if stat.S_ISLNK(current.st_mode):
        raise ValueError("Refusing to follow a symlink while applying security attributes")
    if (current.st_uid, current.st_gid) != (uid, gid):
        os.chown(path, uid, gid, follow_symlinks=False)
    if stat.S_IMODE(current.st_mode) != mode or (current.st_uid, current.st_gid) != (uid, gid):
        os.chmod(path, mode, follow_symlinks=False)
    listed = _list_xattrs(path)
    managed = POSIX_ACLS | application_xattrs(listed) if profile == "posix" else NFS4_EXTRA
    for key in (listed & managed) - attrs.keys():
        os.removexattr(path, key, follow_symlinks=False)
    for key, value in attrs.items():
        # Never synthesize an NFSv4 ACL from POSIX mode bits.
        os.setxattr(path, key, value, follow_symlinks=False)


def comparable(snapshot, profile):
    # Include the protection and auto-inheritance flags as well as SDDL.
    return (snapshot[0], snapshot[2] & 0x3F00) if profile == "smb" else snapshot


def file_owner_enabled(namespace):
    return namespace and namespace in os.environ.get("K8ATOR_FILE_OWNER_NAMESPACES", "").split(",")


def file_access(*, writing):
    # File access only in a fixed worker, with neither a service-account token nor a host mount.
    caps = ["DAC_OVERRIDE"]
    if writing:
        caps.extend(["CHOWN", "FOWNER", "FSETID"])
    return {"runAsUser": 0, "runAsNonRoot": False, "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"], "add": caps}}
