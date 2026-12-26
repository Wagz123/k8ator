"""Stage and independently fingerprint the supported subset of a mounted NFSv4 tree."""
from contextlib import contextmanager
import errno
import hashlib
import ipaddress
import json
import os
import stat

from .fidelity import application_xattrs, sync_xattr_values
from .fresh_read import application_attribute_lines, open_tree_entry
from .nfs4_labels import LABEL, inode_label, require_label_mount
from .nfs4_links import LinkIndex, StageLinks
from .nfs4_probe import descriptor_mount
from .nfs4_qualify import QualificationError, canonical_native_acl
from .scan_walk import manifest_tree
from .bounded_io import io_pool
from .transfer import _write_full

ACL = "system.nfs4_acl"
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
LEGACY_CONTRACT = "k8ator.nfs4-tree.v1"
CONTRACT = "k8ator.nfs4-tree.v2"
LABEL_CONTRACT = "k8ator.nfs4-tree.v3"
LINK_CONTRACT = "k8ator.nfs4-tree.v4"


@contextmanager
def _opened(path, flags, *, at=None, mode=0o600):
    fd = os.open(path, flags, mode, dir_fd=at)
    try:
        yield fd
    finally:
        os.close(fd)


def _can_read_user_attrs(fd, mount):
    if mount["version"] != "4.2":
        return False
    # A successful lookup or NFS4ERR_NOXATTR proves the interface answered this client.
    try:
        os.getxattr(fd, "user.k8ator.capability-probe")
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise QualificationError(["the NFSv4.2 client could not establish user attribute lookup"]) from error
    return True


def _paired_attr_scope(src, dst, source_mount, target_mount):
    source_scope = _can_read_user_attrs(src, source_mount)
    if source_scope != _can_read_user_attrs(dst, target_mount):
        raise QualificationError(["source and destination have different NFS application attribute visibility"])
    return source_scope


def _native_entry(fd, device, include_user=False, labels=False, hard_links=False):
    info = os.fstat(fd)
    if info.st_dev != device:
        raise QualificationError(["a nested filesystem is outside the selected export"])
    if stat.S_ISREG(info.st_mode):
        if info.st_nlink != 1 and not hard_links:
            raise QualificationError(["hard-linked files require topology-preserving NFS staging"])
    elif not stat.S_ISDIR(info.st_mode):
        raise QualificationError(["only regular files and directories are supported by NFS staging"])
    names = set(os.listxattr(fd))
    supported = application_xattrs(names) if include_user else set()
    permitted = {ACL, LABEL} if labels else {ACL}
    if names - supported - permitted:
        raise QualificationError(["additional visible file attributes require a different staging profile"])
    acl = os.getxattr(fd, ACL)
    if not acl:
        raise QualificationError(["no native ACL bytes were returned"])
    return info, canonical_native_acl(acl), {key: os.getxattr(fd, key) for key in supported}


def _tree_fingerprint(root_fd, include_user=False, labels=False, hard_links=False):
    # The scanner opens its own directory descriptor. /proc/self/fd/N/. stays anchored.
    manifest = manifest_tree(f"/proc/self/fd/{root_fd}/.", workers=4, batch=16)
    device = os.fstat(root_fd).st_dev
    metadata = hashlib.sha256()
    attributes = hashlib.sha256()
    contexts = hashlib.sha256()
    groups = LinkIndex()
    files = directories = total = 0

    def read(fd):
        info, acl, attrs = _native_entry(fd, device, include_user, labels, hard_links)
        return info, acl, attrs, inode_label(fd) if labels else None

    def inspect(item):
        path, kind, _, _, _, size, _ = item
        fd = open_tree_entry(root_fd, path)
        try:
            return path, kind, size, read(fd)
        finally:
            os.close(fd)

    def record(path, entry, kind):
        info, acl, attrs, label = entry
        if hard_links and kind == "file" and info.st_nlink > 1:
            groups.observe(info.st_ino, path, info.st_nlink)
        if labels:
            contexts.update(path.hex().encode() + b"\t" + label.hex().encode() + b"\n")
        for line in application_attribute_lines(path, attrs):
            attributes.update(line)
        fields = (path.hex(), kind, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid,
                  info.st_mtime_ns, hashlib.sha256(acl).hexdigest())
        metadata.update(json.dumps(fields, separators=(",", ":")).encode("ascii") + b"\n")

    try:
        # The content manifest enumerates descendants. Include the export root explicitly
        # because its ACL governs traversal and inheritance.
        record(b"", read(root_fd), "root")
        # Only the owner updates the digest and on-disk hard-link index, in manifest order.
        with io_pool(8) as ordered:
            for path, kind, size, entry in ordered(inspect, manifest.records()):
                record(path, entry, "dir" if kind == 2 else "file")
                if kind == 2:
                    directories += 1
                else:
                    files += 1
                    total += size
        proof = {"treeDigest": manifest.canonical_digest(), "nativeMetadataDigest": metadata.hexdigest(),
                 "files": files, "directories": directories, "bytes": total}
        if include_user:
            proof["applicationXattrDigest"] = attributes.hexdigest()
        if labels:
            proof["selinuxLabelDigest"] = contexts.hexdigest()
        if hard_links:
            proof.update(groups.topology())
        return proof
    finally:
        groups.close()
        manifest.close()


def _mount(fd, path, expected):
    mount = descriptor_mount(fd, os.path.abspath(path))
    if expected is not None and mount["source"] != expected:
        raise QualificationError(["mounted endpoint does not match the expected NFS export"])
    return mount


def _client_address(mount):
    options = mount["options"].split(",")
    addresses = [value.partition("=")[2] for value in options if value.startswith("clientaddr=")]
    if len(addresses) == 1:
        try:
            address = ipaddress.ip_address(addresses[0])
            if not address.is_unspecified:
                return str(address)
        except ValueError:
            pass
    raise QualificationError(["kernel mount has no unambiguous NFS client address"])


def _independent_mount(fd, mount, writer_client):
    if not os.fstatvfs(fd).f_flag & os.ST_RDONLY:
        raise QualificationError(["the verifier requires read-only mounts"])
    client = _client_address(mount)
    if client == writer_client:
        raise QualificationError(["independent verification requires a different NFS client"])
    options = set(mount["options"].split(","))
    if "noac" not in options and not {"acregmin=0", "acregmax=0", "acdirmin=0", "acdirmax=0"} <= options:
        raise QualificationError(["independent verification requires disabled NFS attribute caching"])
    return client


def verify_stage(source, target, receipt):
    """Reproduce the staged metadata scope on separate read-only NFS clients."""
    if not isinstance(receipt, dict) or receipt.get("contract") not in (CONTRACT, LEGACY_CONTRACT, LABEL_CONTRACT, LINK_CONTRACT) or receipt.get("staged") is not True:
        raise QualificationError(["expected a completed native NFSv4 staging receipt"])
    hard_links = receipt["contract"] == LINK_CONTRACT
    if hard_links:
        if not isinstance(receipt.get("selinuxLabelsAssessed"), bool):
            raise QualificationError(["the topology receipt is missing its SELinux scope"])
        link_digest = receipt.get("hardlinkDigest")
        if not isinstance(link_digest, str) or len(link_digest) != 64 or any(c not in "0123456789abcdef" for c in link_digest):
            raise QualificationError(["the topology receipt needs a complete hard-link digest"])
        if type(receipt.get("hardlinkAliases")) is not int or receipt["hardlinkAliases"] < 0:
            raise QualificationError(["the topology receipt needs a valid hard-link count"])
    elif "hardlinkDigest" in receipt or "hardlinkAliases" in receipt:
        raise QualificationError(["the staging receipt version cannot attest hard-link topology"])
    labeled = receipt["selinuxLabelsAssessed"] if hard_links else receipt["contract"] == LABEL_CONTRACT
    digest = receipt.get("selinuxLabelDigest")
    if labeled and (not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)):
        raise QualificationError(["the labeled staging receipt needs a complete SELinux label digest"])
    if not labeled and "selinuxLabelDigest" in receipt:
        raise QualificationError(["the staging receipt version cannot attest a SELinux label digest"])
    for key in ("source", "target", "sourceClient", "targetClient"):
        if not isinstance(receipt.get(key), str) or not receipt[key]:
            raise QualificationError(["staging receipt is missing export or client identity"])
    if receipt["source"] == receipt["target"]:
        raise QualificationError(["staging receipt identifies only one export"])
    try:
        writers = [str(ipaddress.ip_address(receipt[key])) for key in ("sourceClient", "targetClient")]
    except ValueError as error:
        raise QualificationError(["invalid staging client address"]) from error
    with _opened(source, FLAGS | os.O_DIRECTORY) as src, _opened(target, FLAGS | os.O_DIRECTORY) as dst:
        sm = _mount(src, source, receipt["source"])
        dm = _mount(dst, target, receipt["target"])
        source_client = _independent_mount(src, sm, writers[0])
        target_client = _independent_mount(dst, dm, writers[1])
        if {source_client, target_client}.intersection(writers):
            raise QualificationError(["the readback client overlaps the staging clients"])
        if labeled:
            require_label_mount(sm)
            require_label_mount(dm)
        include_user = _paired_attr_scope(src, dst, sm, dm) if receipt["contract"] != LEGACY_CONTRACT else False
        if receipt["contract"] != LEGACY_CONTRACT and receipt.get("applicationAttributes") != _scope_name(include_user):
            raise QualificationError(["the verification mounts cannot reproduce the staged application attribute scope"])
        source_proof = _tree_fingerprint(src, include_user, labeled, hard_links)
        target_proof = _tree_fingerprint(dst, include_user, labeled, hard_links)
    # The two exports could have changed in the same way since staging. Match each to the
    # saved proof independently.
    comparisons = {
        key: {"sourceMatchesStage": source_proof[key] == receipt.get(key),
              "targetMatchesStage": target_proof[key] == receipt.get(key)}
        for key in source_proof
    }
    matched = all(all(row.values()) for row in comparisons.values())
    return {"contract": receipt["contract"], "matched": matched, "selinuxLabelsAssessed": labeled,
            "applicationAttributes": _scope_name(include_user) if receipt["contract"] != LEGACY_CONTRACT else "unassessed in legacy receipt", "cutoverEligible": False,
            "sourceClient": source_client, "targetClient": target_client, "comparisons": comparisons}


def _scope_name(include_user):
    return "NFSv4.2 user.*" if include_user else "unobservable on this protocol version"


def _contract(labels, hard_links):
    if hard_links:
        return LINK_CONTRACT
    return LABEL_CONTRACT if labels else CONTRACT


def read_tree(path, expected=None, *, labels=False, hard_links=False):
    with _opened(path, FLAGS | os.O_DIRECTORY) as fd:
        mount = _mount(fd, path, expected)
        if labels:
            require_label_mount(mount)
        include_user = _can_read_user_attrs(fd, mount)
        proof = _tree_fingerprint(fd, include_user, labels, hard_links)
    return {"contract": _contract(labels, hard_links), "selinuxLabelsAssessed": labels, "mount": mount["source"], "version": mount["version"], **proof,
            "applicationAttributes": _scope_name(include_user), "cutoverEligible": False, "scope": "content, structure, numeric owners, modes, ordered native ACL entries and mtimes"}


def _copy_entry(source, target, source_device, target_device, include_user, labels, links, path=b""):
    info, acl, attrs = _native_entry(source, source_device, include_user, labels, links is not None)
    previous = os.fstat(target)
    if previous.st_dev != target_device:
        raise QualificationError(["destination entry is outside the selected filesystem"])
    if (previous.st_uid, previous.st_gid) != (info.st_uid, info.st_gid):
        os.fchown(target, info.st_uid, info.st_gid)
    if stat.S_ISDIR(info.st_mode):
        with os.scandir(source) as children:
            for entry in children:
                with _opened(entry.name, FLAGS, at=source) as child:
                    child_info, _, _ = _native_entry(child, source_device, include_user, labels, links is not None)
                    child_path = path + b"\0" + os.fsencode(entry.name) if path else os.fsencode(entry.name)
                    linked_file = links is not None and stat.S_ISREG(child_info.st_mode) and child_info.st_nlink > 1
                    if linked_file and links.link_existing(child_info.st_ino, target, entry.name):
                        continue
                    if stat.S_ISDIR(child_info.st_mode):
                        os.mkdir(entry.name, 0o700, dir_fd=target)
                        dest_flags = FLAGS | os.O_DIRECTORY
                    else:
                        dest_flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    with _opened(entry.name, dest_flags, at=target) as dest_child:
                        _copy_entry(child, dest_child, source_device, target_device, include_user, labels, links, child_path)
                        # Publish the target inode only after its contents and metadata
                        # are complete. Subsequent names will link to this exact inode.
                        if linked_file:
                            dest_info = os.fstat(dest_child)
                            links.remember(child_info.st_ino, child_path, dest_info.st_dev, dest_info.st_ino)
    else:
        while block := os.read(source, 1024 * 1024):
            _write_full(target, block)
        os.fsync(target)
    # Mode changes can replace named ACEs. Apply the native ACL last and verify both.
    if stat.S_IMODE(os.fstat(target).st_mode) != stat.S_IMODE(info.st_mode):
        os.fchmod(target, stat.S_IMODE(info.st_mode))
    if canonical_native_acl(os.getxattr(target, ACL)) != acl:
        os.setxattr(target, ACL, acl)
    if include_user:
        existing = {key: os.getxattr(target, key) for key in application_xattrs(os.listxattr(target))}
        if any(key not in attrs or attrs[key] != value for key, value in existing.items()):
            raise QualificationError(["a destination application attribute conflicts with the source"])
        sync_xattr_values(target, existing, attrs)
    if labels:
        source_label = inode_label(source)
        if os.getxattr(target, LABEL) != source_label:
            os.setxattr(target, LABEL, source_label)
        if inode_label(target) != source_label:
            raise QualificationError(["destination SELinux label failed readback"])
    if info.st_mtime_ns != os.fstat(target).st_mtime_ns:
        os.utime(target, ns=(previous.st_atime_ns, info.st_mtime_ns))
    actual, checked, checked_attrs = _native_entry(target, target_device, include_user, labels, links is not None)
    if checked_attrs != attrs:
        raise QualificationError(["destination application attributes failed readback"])
    if checked != acl or (actual.st_mode, actual.st_uid, actual.st_gid, actual.st_mtime_ns) != (
        info.st_mode, info.st_uid, info.st_gid, info.st_mtime_ns
    ):
        raise QualificationError(["destination did not retain the source ACL, mode, ownership or timestamp"])


def stage_tree(source, target, expected_source, expected_target, *, labels=False, hard_links=False):
    """Require an empty target and compare both final scans to the original tree."""
    if not expected_source or not expected_target or expected_source == expected_target:
        raise QualificationError(["two distinct expected export endpoints are required"])
    with _opened(source, FLAGS | os.O_DIRECTORY) as src, _opened(target, FLAGS | os.O_DIRECTORY) as dst:
        source_mount = _mount(src, source, expected_source)
        target_mount = _mount(dst, target, expected_target)
        source_client = _client_address(source_mount)
        target_client = _client_address(target_mount)
        if source_mount["source"] == target_mount["source"] or os.fstat(src).st_dev == os.fstat(dst).st_dev:
            raise QualificationError(["the mounts do not identify distinct filesystems"])
        if not os.fstatvfs(src).f_flag & os.ST_RDONLY:
            raise QualificationError(["the source mount must be read-only"])
        if os.fstatvfs(dst).f_flag & os.ST_RDONLY:
            raise QualificationError(["the target mount is read-only"])
        with os.scandir(dst) as existing:
            if next(existing, None) is not None:
                raise QualificationError(["the target export must be empty; its existing entries are preserved"])
        include_user = _paired_attr_scope(src, dst, source_mount, target_mount)
        if labels:
            require_label_mount(source_mount)
            require_label_mount(target_mount)
            if inode_label(src) != inode_label(dst):
                raise QualificationError(["the empty destination root must already have the source SELinux label"])
        # An empty export still has a preexisting root. Check its ownership, ACL and
        # attributes before creating any children that could inherit them.
        before = _tree_fingerprint(src, include_user, labels, hard_links)
        root, source_acl, source_attrs = _native_entry(src, os.fstat(src).st_dev, include_user, labels)
        target_root, target_acl, target_attrs = _native_entry(dst, os.fstat(dst).st_dev, include_user, labels)
        if any(key not in source_attrs or source_attrs[key] != value for key, value in target_attrs.items()):
            raise QualificationError(["the empty destination root contains a conflicting application attribute"])
        if (root.st_uid, root.st_gid) != (target_root.st_uid, target_root.st_gid):
            raise QualificationError(["the empty target root must already belong to the selected source owner and group"])
        if stat.S_IMODE(root.st_mode) != stat.S_IMODE(target_root.st_mode) or source_acl != target_acl:
            raise QualificationError(["the empty target root must start with the same mode and native ACL as the source"])
        with StageLinks(dst) as links:
            _copy_entry(src, dst, root.st_dev, target_root.st_dev, include_user, labels, links if hard_links else None)
        if _tree_fingerprint(dst, include_user, labels, hard_links) != before or _tree_fingerprint(src, include_user, labels, hard_links) != before:
            raise QualificationError(["the staged tree or fresh source read did not match the pre-copy manifest"])
    return {"contract": _contract(labels, hard_links), "selinuxLabelsAssessed": labels, "source": expected_source, "target": expected_target, **before,
            "sourceClient": source_client, "targetClient": target_client,
            "applicationAttributes": _scope_name(include_user), "staged": True, "cutoverEligible": False, "independentReadRequired": True}
