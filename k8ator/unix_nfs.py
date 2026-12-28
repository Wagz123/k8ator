"""Opt-in migration of Unix-mode CSI exports and disk filesystems in one direction.

The operator must confirm Unix modes or explicit POSIX ACLs, no native server ACLs or label-based
policy, and exclusive ownership. Native ACLs require a separate, explicit NFSv4 pair.
"""
import errno
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

from . import worker_labels

SIDES = ("source", "destination")
# "shared" reuses writer exclusion and the Unix archive contract. The
# kernel protocol is checked after publication even if CSI omits fsType.
# One immutable direction identifies the role of each mount. A worker must
# not infer a role from a driver name or accept a different export type.
MOUNT_ROLES = {
    "source": ("nfs", "disk"),
    "destination": ("disk", "nfs"),
    "both": ("nfs", "nfs"),
    "shared": ("shared", "shared"),
    "shared-nfs": ("shared", "nfs"),
    "nfs-shared": ("nfs", "shared"),
    "shared-disk": ("shared", "disk"),
    "disk-shared": ("disk", "shared"),
}
DIRECTIONS = tuple(MOUNT_ROLES)
SHARED_PAIRS = tuple(k for k, roles in MOUNT_ROLES.items() if "shared" in roles)
TWO_EXPORTS = tuple(k for k, roles in MOUNT_ROLES.items() if "disk" not in roles)
# Only accept additional kernel filesystem types explicitly qualified by the operator.
SHARED = frozenset(filter(None, os.getenv("K8ATOR_SHARED_FILESYSTEMS", "").split(",")))


def kernel_type(name):
    return (isinstance(name, str) and bool(re.fullmatch("[a-z0-9_-]{1,32}", name))
            and name not in {"ext4", "xfs", "nfs", "nfs4", "cifs", "smb", "smb3", "overlay", "tmpfs", "fuse"})


if any(not kernel_type(name) for name in SHARED):
    raise ValueError("Invalid shared kernel filesystem policy")
SHARED_DECLARATIONS = SHARED | {"", None}
NETWORK = {"nfs", "nfs4"}
LOCAL = {"ext4", "xfs"}
# A copy command has one tree pair. Its worker threads need the same read-only
# device map. Neither the web service nor the coordinator enters this scope.
_devices = None
_posix_acl = False
_native_acl = False
NATIVE = 'system.nfs4_acl'


def archive_policy(options):
    """Keep ordinary mode-only and explicitly requested POSIX ACL copies distinct."""
    acl = options.get("unixPosixAcl", False)
    native = options.get("nativeNfs4Acl", False)
    return (type(acl) is bool and type(native) is bool
            and (options.get("unixNfs") not in SHARED_PAIRS or acl and not native)
            and (not native or not acl and options.get("unixNfs") == "both")
            and options.get("unixModeOnly") is (not (acl or native))
            and (not (acl or native) or options.get("linkAware") is True))


def mount_role(direction, side):
    if direction not in DIRECTIONS or side not in SIDES:
        raise ValueError("Unknown Unix filesystem pair or side")
    return MOUNT_ROLES[direction][SIDES.index(side)]


def network_side(direction, side):
    return direction in DIRECTIONS and mount_role(direction, side) != "disk"


def plan_side(plan, members):
    choice = plan.get("unixNfs")
    if choice not in DIRECTIONS:
        return None
    if (not archive_policy(plan) or plan.get("externalWriterExclusion") != "operator-asserted"
            or plan.get("fileOwners") is not True or plan.get("cloneSeed")
            or plan.get("fidelity") != "posix" or plan.get("selinux") or plan.get("groupSnapshot")
            or plan.get("confirmOverwriteDestination") is not True or not plan.get("stateStorageClass")
            or not members or any(m["volumeMode"] != "Filesystem" or not all(
                m.get(k) for k in ("sourcePv", "destinationPv", "expected")) for m in members)
            or plan.get("parallelCopies", 1) not in (1, "auto")):
        return None
    for key in ("claimUid", "pvUid"):
        pins = [m["expected"][side][key] for m in members for side in SIDES]
        if len(set(pins)) != len(pins):
            return None
    return choice


def dashboard_settings(namespace):
    """Return only the scratch class configured by the administrator, never caller input."""
    from .fidelity import file_owner_enabled
    if (not os.getenv("K8ATOR_CONTROLLER") or not file_owner_enabled(namespace)
            or os.getenv("K8ATOR_VERIFY_VOLUME_LABELS") == "1"):
        return None
    return os.getenv("K8ATOR_STATE_STORAGE_CLASS") or None


def dashboard_request(payload, namespace, members, *, approval=None):
    """Validate operator assertions separately from the actual PV and mount checks."""
    if not {"unixNfs", "unixModeOnly", "unixPosixAcl", "nativeNfs4Acl", "externalWriterExclusion"}.intersection(payload):
        return {}
    scratch = approval["scratchClass"] if approval else dashboard_settings(namespace)
    if not scratch:
        raise ValueError("Unix NFS needs a managed file owner namespace, a scratch class and no required SELinux labels.")
    if (payload.get("unixNfs") not in DIRECTIONS or not archive_policy(payload)
            or payload.get("externalWriterExclusion") != "operator-asserted"):
        raise ValueError("Confirm Unix permissions and exclude every outside writer for this NFS pair.")
    # The group controller owns the start window and revalidates the claim pins.
    if "notBefore" in payload:
        from .schedule import group_time
        group_time(payload["notBefore"])
    if (not members or type(payload.get("stopFirst")) is not bool or type(payload.get("linkAware", False)) is not bool
            or payload.get("cloneSeed", False) is not False
            or any(k in payload for k in ("snapshotClass", "groupSnapshotClass", "stateStorageClass",
                                          "parallelCopies", "warm", "selinux"))):
        raise ValueError("Choose one or two stages for matching filesystem pairs without clones or snapshots.")
    return dict(unixNfs=payload["unixNfs"], unixModeOnly=payload["unixModeOnly"],
                **({"runSharedType": approval["sharedFilesystem"]} if approval and payload["unixNfs"] in SHARED_PAIRS else {}),
                **({"nativeNfs4Acl": True} if payload.get("nativeNfs4Acl") else {}),
                **({"unixPosixAcl": True} if payload.get("unixPosixAcl") else {}), externalWriterExclusion="operator-asserted",
                stateStorageClass=scratch, fileOwners=True, parallelCopies=1 if len(members) == 1 else "auto")


def dashboard_pair(options, source, destination, source_pv, destination_pv):
    """Refuse unsupported access or changed bindings before rendering any workload."""
    from .static_volume import pair_problems
    side = options.get("unixNfs")
    if not side:
        if any(((v.get("spec") or {}).get("csi") or {}).get("fsType") in NETWORK | SHARED
               for v in (source_pv, destination_pv)):
            raise ValueError("A shared filesystem requires explicit permission and writer checks.")
        return
    for claim, pv in ((source, source_pv), (destination, destination_pv)):
        spec, meta = claim.get("spec") or {}, claim.get("metadata") or {}
        ref = (pv.get("spec") or {}).get("claimRef") or {}
        if (not meta.get("uid") or meta.get("deletionTimestamp") or pv["metadata"].get("deletionTimestamp")
                or claim.get("status", {}).get("phase") != "Bound" or pv.get("status", {}).get("phase") != "Bound"
                or not spec.get("volumeName") or spec["volumeName"] != pv["metadata"].get("name")
                or any(not meta.get(k) or meta[k] != ref.get(k) for k in ("uid", "name", "namespace"))):
            raise ValueError("Both migration claims must still be bound to the reviewed volumes.")
    # Each mixed endpoint and every one-run shared approval needs a CSI declaration. Never
    # infer a filesystem from the driver name, access mode or the StorageClass.
    selected = options.get("runSharedType")
    problems = pair_problems(source_pv, destination_pv, source, destination, "posix",
                             unix_nfs=side, shared_type=selected)
    if problems:
        raise ValueError(" · ".join(problems))


def unique_volume(seen, pv):
    """A PV UID alone cannot distinguish two claims backed by one CSI volume."""
    csi = pv.get("spec", {}).get("csi") or {}
    identity = csi.get("driver"), csi.get("volumeHandle")
    if not all(identity) or identity in seen:
        raise ValueError("Every NFS group member needs distinct source and destination CSI volumes.")
    seen.add(identity)


def validate_pair(source, target, side, fidelity, *, shared_type=None):
    from .static_volume import classify
    if side not in DIRECTIONS or fidelity != "posix":
        return ["A Unix NFS pair requires an explicitly selected filesystem export"]
    access = (source.get("spec") or {}).get("accessModes")
    if access != ["ReadWriteOnce"] and not (side in TWO_EXPORTS and access == ["ReadWriteMany"]):
        return ["Select matching RWO claims, or RWX for two network shares"]
    if shared_type is not None and (side not in SHARED_PAIRS or not kernel_type(shared_type)):
        return ["Invalid approved shared filesystem type"]
    for name, pv in zip(SIDES, (source, target)):
        info = classify(pv)
        spec = pv.get("spec") or {}
        csi = spec.get("csi") or {}
        role = mount_role(side, name)
        if role == "shared":
            if shared_type is not None and csi.get("fsType") != shared_type:
                return ["Each shared CSI volume must declare the approved kernel filesystem type"]
            # With no declaration only a scoped installation can qualify the
            # mount. Mixed pairs always need an explicit role on each side.
            kinds = ({shared_type} if shared_type else
                     SHARED_DECLARATIONS if side == "shared" else SHARED)
        else:
            kinds = NETWORK if role == "nfs" else LOCAL
        if (info.get("classification") != "dynamic-csi" or not csi.get("driver")
                or info.get("provisionedBy") != csi["driver"] or csi.get("fsType") not in kinds
                or spec.get("volumeMode") != "Filesystem" or spec.get("accessModes") != access):
            return ["Check the direction, declared filesystem types, access modes and dynamic CSI provisioning"]
    return []


# A nested mount changes the set of files covered by the copy. Inspect the mounted
# hierarchy before treating the export as one migration unit.
def mount_policy(table, path, readonly, network, *, shared=False):
    lines = [row for row in table.splitlines() if row.split()[4:5] == [path]]
    if len(lines) != 1 or any(row.split()[4:5] and row.split()[4].startswith(path + "/")
                              for row in table.splitlines()):
        raise ValueError("Unix NFS needs one exact mount with no submounts")
    before, _, after = lines[0].partition(" - ")
    left, right = before.split(), after.split()
    if len(left) < 6 or len(right) < 3 or left[3] != "/":
        raise ValueError("Unix NFS requires a whole mounted volume")
    flags = set(left[5].split(","))
    opts = flags | set(right[2].split(","))
    if (flags & {"ro", "rw"} != {"ro" if readonly else "rw"}
            or right[0] not in (SHARED if shared else NETWORK if network else LOCAL)
            or any(t.startswith(("context=", "fscontext=", "defcontext=", "rootcontext=")) for t in opts)):
        raise ValueError("Unix NFS mount type, label policy or write access changed")
    if shared:
        if not network or "acl" not in opts or opts & {"noacl", "seclabel", "nosharecache", "norecovery"}:
            raise ValueError("A shared POSIX copy requires native Linux ACL support on a qualified kernel mount")
        return right[0], True
    if network:
        if (not opts.intersection({"vers=3", "vers=4", "vers=4.0", "vers=4.1", "vers=4.2"})
                or "sec=sys" not in opts or opts.intersection({"soft", "softerr", "softreval", "seclabel"})):
            raise ValueError("Unix NFS requires a hard-mounted, unlabeled AUTH_SYS export")
    return right[0], "vers=4.2" in opts


@contextmanager
def worker(mounts, *, posix_acl=False, native_acl=False):
    global _devices, _posix_acl, _native_acl
    if _devices is not None or worker_labels.active() or os.getenv("K8ATOR_CHECK_FILE_LABELS") == "1":
        raise ValueError("Unix NFS cannot transfer persistent SELinux policy")
    table = Path("/proc/self/mountinfo").read_text()
    devices, roots = {}, set()
    mounts = tuple(mounts)
    # Read-only grouped verification can mount sibling exports on one NFS
    # superblock. Never use inode differences to authorize a writable pair.
    read_group = all(ro and role != "disk" for _, ro, role in mounts)
    for path, ro, role in mounts:
        if role not in ("disk", "nfs", "shared"):
            raise ValueError("Unknown filesystem mount role")
        network, shared = role != "disk", role == "shared"
        if shared and (not posix_acl or native_acl):
            raise ValueError("Shared POSIX filesystems require the Linux ACL and link checks")
        policy = mount_policy(table, path, ro, network, shared=shared)
        if native_acl and (posix_acl or not network or policy[0] != "nfs4"):
            raise ValueError("Native ACL copy needs NFSv4 mounts on both sides")
        info = os.stat(path, follow_symlinks=False)
        dev, root = info.st_dev, (info.st_dev, info.st_ino)
        if not stat.S_ISDIR(info.st_mode) or not info.st_ino or root in roots:
            raise ValueError("Unix NFS requires distinct directory roots")
        if dev in devices and (not read_group or devices[dev] != policy):
            raise ValueError("Unix NFS volumes must be distinct")
        roots.add(root)
        devices[dev] = policy
    _devices = devices
    _posix_acl = posix_acl
    _native_acl = native_acl
    try:
        yield
    finally:
        _devices = None
        _posix_acl = False
        _native_acl = False


def active():
    return _devices is not None


def network_device(info):
    return active() and _devices.get(info.st_dev, (None,))[0] in NETWORK | SHARED


def native_permissions(fd):
    if not _native_acl:
        return {}
    from .nfs4_qualify import canonical_native_acl
    if not isinstance(fd, int):
        raise ValueError("Native NFSv4 ACLs on symbolic links are unsupported")
    return {NATIVE: canonical_native_acl(os.getxattr(fd, NATIVE))}


def check_attributes(path, names, info):
    """Do not translate between access models or silently drop extra rules."""
    kind, has_user = _devices.get(info.st_dev, (None, False))
    if not kind or info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        raise ValueError("Unix NFS refuses other devices or special mode bits")
    names = set(names)
    acl_keys = {"system.posix_acl_access", "system.posix_acl_default"} if _posix_acl else set()
    if _native_acl:
        if kind != "nfs4" or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise ValueError("Native NFSv4 ACLs require regular files and directories")
        names.discard(NATIVE)
    if names - acl_keys - {worker_labels.LABEL} - {k for k in names if k.startswith("user.")}:
        raise ValueError("Unix NFS cannot translate ACLs or privileged attributes")
    if any(k.startswith("user.") for k in names) and any(t in NETWORK and not x for t, x in _devices.values()):
        raise ValueError("Application attributes require an NFSv4.2 mount and exact readback")

    def read(key):
        try:
            if isinstance(path, int):
                return os.getxattr(path, key)
            return os.getxattr(path, key, follow_symlinks=False)
        except OSError as exc:
            if exc.errno not in (errno.ENOTSUP, errno.ENODATA):
                raise
            return None

    if _native_acl:
        if any(read(k) is not None for k in ("system.nfs4_dacl", "system.nfs4_sacl",
                                              "system.posix_acl_access", "system.posix_acl_default")):
            raise ValueError("Separate or mixed NFSv4 access and audit lists cannot be copied")
    elif kind in NETWORK and any(read(k) is not None for k in (NATIVE, "system.nfs4_dacl", "system.nfs4_sacl")):
        raise ValueError("Native NFS ACLs cannot be mapped to plain Unix permissions")
    if _posix_acl:
        # A readable ACL omitted by listxattr must never disappear from the proof.
        for key in acl_keys:
            if read(key) is not None and key not in names:
                raise ValueError("Incomplete POSIX ACL enumeration")
    # Default transport contexts have different meanings. This profile makes
    # no label-preservation claim. Categorized or custom labels always stop it.
    label = read(worker_labels.LABEL)
    # An unlabeled NFS superblock can report the general network filesystem
    # type or the NFS-specific type, depending on the host SELinux policy.
    expected = ((b"system_u:object_r:nfs_t:s0\0", b"system_u:object_r:network_fs_t:s0\0")
                if kind in NETWORK else (worker_labels.UNLABELED,))
    if label is not None or worker_labels.LABEL in names:
        # An isolated worker can have its own MCS categories even though
        # the kernel supplies only a default transport context on this export.
        # mount_policy already excluded seclabel and mount context overrides.
        # Never extend this exception to a stored label or a local device.
        process = Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n")
        pattern = rb"system_u:system_r:[A-Za-z0-9_]+_t:s0"
        if kind in NETWORK and worker_labels.LABEL not in names:
            pattern += rb"(?::c[0-9]+(?:,c[0-9]+)*)?"
        if kind in SHARED or label not in expected or not re.fullmatch(pattern, process):
            raise ValueError("Unix NFS cannot translate a custom SELinux context")
    return names - {worker_labels.LABEL}
