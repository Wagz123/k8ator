"""Reconcile only a sealed, run-owned SMB staging tree after writer exclusion."""

import hashlib

from .nfs4_binding import receipt_digest
from .smb_streams import require, session
from . import smb_tree

SEED = "k8ator.smb-seed.v2"


def seed_scan(credentials, domains, *, staging=False, record=None):
    # Directory ACLs applied before the last child can silently remove the
    # mover’s inherited WRITE_OWNER right. Keep the target's initial directory
    # defaults until final sync. Still pin every byte of those defaults.
    projection = hashlib.sha256()

    def collect(key, path, directory, encoded):
        if record:
            record(key, path, directory, encoded)
        projection.update(b"D" if directory else b"F")
        projection.update(hashlib.sha256(key if directory else encoded).digest())

    tree = smb_tree.scan(credentials, domains, portable=True, record=collect,
                         seed_dirs=staging, capture_seed=staging)
    return tree, projection.digest()


class Index:
    """One scratch-limited database for two complete portable inventories."""
    def __init__(self, db):
        self.db = db
        db.execute("""CREATE TABLE entries(
            side INTEGER, key BLOB, path TEXT, directory INTEGER, signature BLOB,
            PRIMARY KEY(side, key)) WITHOUT ROWID""")

    def collect(self, side):
        def record(key, path, directory, data):
            self.db.execute("INSERT INTO entries VALUES(?,?,?,?,?)",
                            (side, key, path, directory, hashlib.sha256(data).digest()))
        return record

    def unchanged(self, key):
        """Check for a target entry retained by reconciliation or recovery."""
        return self.db.execute("SELECT 1 FROM entries WHERE side=1 AND key=?", (key,)).fetchone() is not None

    def reconcile(self, remove):
        # Descendants sort after their parent. A same-name type change is
        # removed before exclusive creation, never followed through a link.
        deleted = replaced = kept = 0
        rows = self.db.execute("""SELECT old.key, old.path, old.directory, new.directory,
                                  old.signature = new.signature
            FROM entries old LEFT JOIN entries new ON new.side=0 AND new.key=old.key
            WHERE old.side=1 AND old.key != x'' ORDER BY old.key DESC""")
        for key, path, directory, new_kind, identical in rows:
            # Retain directories by type because final staging restores their metadata
            # after the children. A file must already match its complete signature.
            if new_kind == directory and (directory or identical):
                kept += int(not directory)
                continue
            remove(path, bool(directory))
            self.db.execute("DELETE FROM entries WHERE side=1 AND key=?", (key,))
            deleted += int(new_kind is None)
            replaced += int(new_kind is not None)
        return dict(filesReused=kept, entriesRemoved=deleted, entriesReplaced=replaced)


def validate(binding, seed):
    require(isinstance(seed, dict) and seed.get("contract") == SEED and seed.get("cutoverEligible") is False
            and seed.get("binding") == receipt_digest(binding) and len(seed.get("sha256", "")) == 64,
            "Invalid SMB seed or changed volume identities")


def finish(binding, source, destination, domains, seed, *, recovery=None):
    from .smb_portable import stage_tree
    from .smb_audit_probe import _remove_on_close
    validate(binding, seed)
    with smb_tree.survey_index() as db:
        index = Index(db)
        current = smb_tree.scan(source, domains, portable=True, record=index.collect(0))
        previous = smb_tree.scan(destination, domains, portable=True, record=index.collect(1), seed_dirs=True)
        # The old inventory determines what may be removed. Verify its entire digest,
        # including the deferred directory metadata, before opening a delete handle.
        require(seed["sha256"] == previous["sha256"], "SMB seed changed outside this run")
        require(not current.get("directoriesWithAuditInheritance") or seed.get("auditInheritanceChecked") is True,
                "New audit rules require a fresh empty destination inheritance check")
        with session(destination) as endpoint:
            def remove(path, directory):
                from smbprotocol.file_info import FileBasicInformation
                from .smb_streams import query
                # DELETE + FILE_READ_ATTRIBUTES. Open the object itself.
                with smb_tree.opened(endpoint, path, directory, 0x10080) as fd:
                    attrs = query(fd, FileBasicInformation)["file_attributes"].get_value()
                    require(not attrs & 0x400, "Unexpected SMB reparse point during reconciliation")
                    _remove_on_close(fd)
            changes = index.reconcile(remove)
        from .smb_replacement import track
        track(recovery, current, seed, changes)
        stage_tree(source, destination, index=index, recovery=recovery)
    return current, changes
