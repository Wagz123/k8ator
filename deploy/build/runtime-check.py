"""Run inside each core image as its unprivileged user during the offline build."""
import ctypes
from importlib.util import find_spec
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import ssl

from k8ator import file_replay, group_cutover, stage_replay

# Check the final root as the identity that performs transfers. These assertions also catch
# build tools or installers inadvertently left behind when runtime packages change.
assert os.geteuid() == 65532
assert not find_spec("pip") and not find_spec("ensurepip")
assert not any(Path("/usr/share/python-wheels").glob("*.whl"))
assert not any(shutil.which(name) for name in ("sh", "apk", "mount", "nsenter", "sqlite3"))
assert shutil.which("openssl") and ssl.create_default_context().get_ca_certs()
assert ctypes.CDLL(None).syncfs and ctypes.CDLL(None).statx
scanner = Path("/usr/local/bin/k8ator-scan")
with scanner.open("rb") as f:
    assert int.from_bytes(f.read(20)[18:20], "little") == {"x86_64": 62, "aarch64": 183}[platform.machine()]
for file in (*Path("k8ator").glob("*.py"), *Path("k8ator").glob("*.js"), Path("docs/k8ator-ui.html")):
    assert os.access(file, os.R_OK)
assert all(Path("k8ator", name).is_file() for name in ("live.js", "help.js", "progress-ui.js"))
assert sqlite3.sqlite_version == "3.55.0" and sqlite3.threadsafety
db = sqlite3.connect(":memory:")
try:
    options = {name for name, in db.execute("PRAGMA compile_options")}
    assert not any(name.startswith(("ENABLE_FTS", "ENABLE_SESSION")) for name in options)
    assert not any(name.startswith("fts") for name, in db.execute("PRAGMA module_list"))
    db.execute("CREATE TABLE links (name BLOB PRIMARY KEY, id INTEGER)")
    db.execute("INSERT INTO links VALUES (?, ?)", (b"a", 1))
    db.commit()
    assert db.execute("SELECT id FROM links WHERE name=?", (b"a",)).fetchone() == (1,)
    assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
finally:
    db.close()
