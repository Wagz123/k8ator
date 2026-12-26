"""Verified SMB3 tree staging for the fenced replica handoff."""
import argparse
import contextlib
import json
import struct
import sys
from pathlib import Path

from . import smb_file_security as acl, smb_tree
from .smb_binding import CONTRACT as SMB
from .smb_streams import (READ, copy_open_file, query, require, session, write_metadata)


# Earlier receipts did not establish whether inherited audit rules survive.
TREE_CONTRACT = "k8ator.smb-tree.v2"


def endpoints(binding, credentials):
    """Never let a plan redirect the mover or supply its credentials."""
    require(binding.get("contract") == SMB and binding["namespaceUid"], "Capture the SMB claims first")
    result = []
    for side in ("source", "destination"):
        pin = binding[side]["endpoint"]
        account = credentials[side]
        require(account["host"] == pin["host"] and account["share"] == pin["share"]
                and account.get("port", 445) == 445 and account["username"] and account["password"],
                "Trusted mover login does not match the selected SMB share")
        result.append(account)
    require(result[0]["host"] != result[1]["host"], "Use independently identified SMB endpoints")
    return result


def directory_metadata(left, right, path):
    from smbprotocol.file_info import FileBasicInformation
    descriptor, proof = acl.read_base(left, path, directory=True)
    with smb_tree.opened(left, path, True) as src:
        created, _, written, _, attrs = struct.unpack_from("<QQQQI", query(src, FileBasicInformation, raw=True))
    with smb_tree.opened(right, path, True, READ | 0x100) as dst:
        acl.apply_base(right, path, descriptor, proof, directory=True)
        write_metadata(dst, dict(creationTime=created, lastWriteTime=written, attributes=attrs))


def stage_tree(source, destination, *, index=None, defer_dirs=False, recovery=None):
    """Only the mover may write. A verified seed index can supply retained entries."""
    from smbprotocol.open import CreateDisposition
    from .smb_resume import FileProgress
    with smb_tree.survey_index() as db, contextlib.ExitStack() as connections:
        def connect():
            return connections.enter_context(session(source)), connections.enter_context(session(destination))

        left, right = connect()
        if recovery is not None and recovery.worker and hasattr(recovery, "check_target"):
            recovery.target_session = right[0].session_identity()
        db.execute("CREATE TABLE dirs(key BLOB PRIMARY KEY, path TEXT) WITHOUT ROWID")
        if index is None:
            with smb_tree.opened(right, "", True) as root:
                require(next(smb_tree.children(root), None) is None, "Staging share is not empty")
        for key, path, directory in smb_tree.visit_pending(db):
            # A retained directory still needs traversal. Its own presence tells us
            # nothing about additions and replacements beneath it.
            retained = index is not None and index.unchanged(key)
            if directory:
                if path and not retained:
                    client, share = right
                    created = client._open(share, path, READ, directory=True,
                                           disposition=CreateDisposition.FILE_CREATE, reparse=True)
                    created.close()
                with smb_tree.opened(left, path, True) as src:
                    smb_tree.add_children(db, key, smb_tree.children(src))
                if not defer_dirs:
                    db.execute("INSERT INTO dirs VALUES(?, ?)", (key, path))
            elif not retained:
                progress = None
                if recovery is not None:
                    progress = FileProgress()
                    if recovery.publish:
                        progress.publish = lambda pin: recovery.publish(key, pin)
                    if recovery.restore and recovery.restore.get("key") == key:
                        progress.restore = recovery.restore
                        progress.disconnected = True
                while True:
                    try:
                        copy_open_file(left, right, path, path, security=True, progress=progress)
                    except Exception:
                        if progress is None or not progress.disconnected or progress.restore:
                            raise
                        # A broken transport can refuse CLOSE. Require fresh proof
                        # of drained writers before each new connection pair.
                        with contextlib.suppress(ValueError):
                            connections.close()
                        recovery.authorize()
                        left, right = connect()
                    else:
                        if progress is not None:
                            recovery.verified += progress.verified
                        break
        # Creating a child changes its parent's timestamps. Restore parents last.
        for (path,) in db.execute("SELECT path FROM dirs ORDER BY key DESC"):
            directory_metadata(left, right, path)


def inheritance_warning(tree):
    files = tree.get("directoriesWithoutFileInheritance", 0)
    folders = tree.get("directoriesWithoutFolderInheritance", 0)
    require(all(type(n) is int and 0 <= n <= tree["directories"] for n in (files, folders)),
            "Invalid SMB inheritance counts")
    if files or folders:
        return (f"Permission rules for new files are missing in {files} of {tree['directories']} folders. "
                f"Rules for new subfolders are missing in {folders} of {tree['directories']} folders. "
                "The destination may apply different defaults. Test new files and folders "
                "with allowed and denied users on a disposable share before switching.")
    return None


def stage(binding, credentials, policy, *, live=False, seed=None, recovery=None):
    """Produce either a live seed for later reconciliation or a frozen tree proof."""
    from . import smb_delta
    require(type(live) is bool and (not live or seed is None and policy.get("sourceFrozen") is False),
            "Live SMB copy cannot issue a frozen receipt")
    source, destination = endpoints(binding, credentials)
    require(all(policy.get(k) is True for k in ("destinationExclusive", "sameSecurityDomain",
                                                "fullEnumeration", "distinctBacking")),
            "Confirm writer exclusion, independent backing, complete enumeration and compatible identities")
    require(live or policy.get("sourceFrozen") is True, "Freeze source writers before a final copy")
    domains = policy.get("excludeLocalDomains")
    require(isinstance(domains, list) and all(isinstance(s, str) and s for s in domains),
            "Specify the server-local SID domains to exclude")
    from . import smb_replacement
    changes = {}
    if recovery and recovery.restore:
        original, projection, changes = smb_replacement.resume(source, destination, domains, live, seed, recovery)
    elif seed is not None:
        original, changes = smb_delta.finish(binding, source, destination, domains, seed, recovery=recovery)
    else:
        if live:
            original, projection = smb_delta.seed_scan(source, domains)
        else:
            original = smb_tree.scan(source, domains, portable=True)
        # An empty target's initial root descriptor is replaced after the copy.
        # Exclude local identities on the source and BOTH final reads below.
        target = smb_tree.scan(destination, [], portable=True)
        require(target["files"] == target["streams"] == 0 and target["directories"] == 1,
                "Staging share must be empty including named streams")
        if original.get("directoriesWithAuditInheritance"):
            from .smb_audit_probe import check_audit_inheritance
            check_audit_inheritance(destination)
        smb_replacement.track(recovery, original, seed, changes)
        stage_tree(source, destination, defer_dirs=live, recovery=recovery)
    # Separate sessions after all writable handles have closed. Never relax the
    # comparison for servers that round timestamps or synthesize security.
    if live:
        staged, compared = smb_delta.seed_scan(destination, domains, staging=True)
        require(compared == projection, "SMB content or file metadata changed during live copy")
        # The projection compares file records and directory names. Seal the full target
        # digest as well so a later pass can detect changes to deferred directories.
        changes["sha256"] = staged["sha256"]
    else:
        require(smb_tree.scan(source, domains, portable=True) == original
                and smb_tree.scan(destination, domains, portable=True) == original,
                "SMB content, streams, timestamps or security changed during staging")
    from .nfs4_binding import receipt_digest
    receipt = {"contract": smb_delta.SEED if live else TREE_CONTRACT, "binding": receipt_digest(binding),
               "cutoverEligible": False, **original, **changes}
    if original.get("directoriesWithAuditInheritance"):
        receipt["auditInheritanceChecked"] = True
    if recovery is not None and (recovery.attempts or recovery.restore):
        receipt.update(reconnects=recovery.attempts, verifiedPrefixBytes=recovery.verified)
        if recovery.restore:
            receipt["workersReplaced"] = 1
            if getattr(recovery, "previous_session_requested", False):
                receipt["previousSessionRequested"] = True
    warning = inheritance_warning(original)
    if warning:
        receipt["warnings"] = [warning]
    return receipt


def prepare(read, binding, replicas, proof):
    """Pin the staged tree and claims. A separate observer must still verify both fences."""
    from . import replica_handoff
    from .nfs4_binding import receipt_digest
    from .smb_handoff import check_bindings

    require(binding.get("contract") == SMB and proof.get("contract") == TREE_CONTRACT
            and proof.get("cutoverEligible") is False and proof.get("binding") == receipt_digest(binding)
            and all(type(proof.get(k)) is int and proof[k] >= 0
                    for k in ("directories", "files", "streams", "bytes"))
            and proof["directories"] >= 1 and proof["streams"] >= proof["files"],
            "Expected a verified v2 portable SMB receipt for these claims. Use an empty target for a new stage.")
    audits = proof.get("directoriesWithAuditInheritance", 0)
    require(type(audits) is int and 0 <= audits <= proof["directories"]
            and (not audits or proof.get("auditInheritanceChecked") is True),
            "Missing destination audit inheritance check")
    check_bindings(read, binding)
    return replica_handoff.prepare(read, binding, replicas, proof["sha256"])


def main():
    from .block_cutover import in_cluster_execution
    require(in_cluster_execution(), "Run this operation in a Kubernetes coordinator Pod")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    copy = parser.add_argument_group("Copy into an empty staging share")
    copy.add_argument("--credentials", type=Path)
    copy.add_argument("--policy", type=Path)
    pin = parser.add_argument_group("Prepare an observer-backed handoff after staging")
    pin.add_argument("--replicas", type=Path)
    pin.add_argument("--proof", type=Path)
    args = parser.parse_args()
    binding = json.loads(args.binding.read_bytes())
    if args.replicas and args.proof and not (args.credentials or args.policy):
        from .smb_handoff import kubectl_read
        proof = json.loads(args.proof.read_bytes())
        result = prepare(kubectl_read, binding, json.loads(args.replicas.read_bytes()), proof)
    elif args.credentials and args.policy and not (args.replicas or args.proof):
        result = proof = stage(binding, json.loads(args.credentials.read_bytes()), json.loads(args.policy.read_bytes()))
    else:
        parser.error("Specify --credentials with --policy, or --replicas with --proof")
    warning = inheritance_warning(proof)
    if warning:
        print(warning, file=sys.stderr)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
