"""Use the exact distribution files selected by the platform-specific lock."""
from pathlib import Path
import hashlib
import json
import sys
from urllib.request import urlopen
from urllib.parse import urlsplit

lock, directory = map(Path, sys.argv[1:])
directory.mkdir()
for line in lock.read_text().splitlines():
    pin, digest = line.split(" --hash=sha256:")
    package, version = pin.split("==")
    with urlopen(f"https://pypi.org/pypi/{package}/{version}/json", timeout=60) as response:
        entries = json.load(response)["urls"]
    # Select by the reviewed digest, never by the order of platform wheels in the index.
    entry, = (item for item in entries if item["digests"]["sha256"] == digest)
    url, filename = entry["url"], entry["filename"]
    if (urlsplit(url).netloc != "files.pythonhosted.org" or not url.startswith("https://")
            or Path(filename).name != filename or not filename.endswith(".whl")):
        raise ValueError(f"Invalid wheel URL for {pin}")
    with urlopen(url, timeout=120) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Wheel mismatch for {pin}")
    (directory / filename).write_bytes(data)
    print(filename)
