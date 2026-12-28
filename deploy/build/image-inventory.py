"""Generate an SPDX 2.3 package inventory in the image being shipped."""
from datetime import datetime, timezone
from importlib import metadata
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

revision, image = sys.argv[1:]
# The image is the first entry. Each component links back to its specific platform image.
packages = []
relationships = []

def add(name, version, family, notices=()):
    identifier = "SPDXRef-" + family + "-" + str(len(packages))
    item = {"SPDXID": identifier, "name": name, "versionInfo": version,
            "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION"}
    if notices:
        item["comment"] = "License and copyright files in this image: " + ", ".join(notices)
    packages.append(item)
    if len(packages) > 1:
        relationships.append({"spdxElementId": packages[0]["SPDXID"], "relationshipType": "CONTAINS", "relatedSpdxElement": identifier})

add(image, revision, "image")
add("k8ator", revision, "app")
add("CPython", platform.python_version(), "runtime")
scanner = Path("/usr/local/bin/k8ator-scan")
if scanner.is_file():
    add("k8ator-scan", revision, "scanner")
    version = subprocess.check_output([str(scanner), "-version"], text=True).strip()
    add("Go runtime and standard library", version, "runtime", ["/usr/local/share/licenses/k8ator-scan/Go-LICENSE"])

# Keep the original APK database for package scanners. Record the two
# changes made when constructing the final root in the published inventory.
db = Path("/lib/apk/db/installed").read_text()
rows = []
for record in db.strip().split("\n\n"):
    fields = dict(line.split(":", 1) for line in record.splitlines() if line.startswith(("P:", "V:", "L:")))
    rows.append((fields["P"], fields["V"], fields.get("L")))
if not rows or len(rows) != len(Path("/usr/local/share/k8ator/runtime.lock").read_text().splitlines()):
    raise SystemExit("APK inventory does not match runtime lock")
for name, version, license_name in sorted(rows):
    add(name, version, "apk")
    item = packages[-1]
    if license_name:
        item["comment"] = "Package license metadata: " + license_name
    if name == "sqlite-libs":
        lib = Path("/usr/lib/libsqlite3.so.0").resolve(strict=True)
        item["comment"] = ("K8ator rebuild of upstream SQLite, without FTS or session support. "
                           "Replaces the APK library. Sources in sqlite-source.lock. "
                           "Installed library SHA256: " + hashlib.sha256(lib.read_bytes()).hexdigest())
    elif name == "py3-pip-wheel":
        item["comment"] = "Package provenance only. Wheel removed from runtime along with ensurepip."

client = Path("/usr/local/bin/kubectl")
if client.is_file():
    add("kubectl", "v1.36.8+k8ator.1", "client")
    packages[-1]["checksums"] = [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(client.read_bytes()).hexdigest()}]

for dist in sorted(metadata.distributions(), key=lambda d: d.metadata["Name"].lower()):
    notices = [str(dist.locate_file(p)) for p in (dist.files or ())
               if any(token in str(p).lower() for token in ("license", "copyright", "copying", "notice"))]
    add(dist.metadata["Name"], dist.version, "python", sorted(notices))
epoch = os.environ.get("SOURCE_DATE_EPOCH")
created = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch else datetime.now(timezone.utc)
document = {"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": image, "documentNamespace": "https://github.com/Wagz123/k8ator/spdx/" + revision + "/" + image,
            "documentDescribes": [packages[0]["SPDXID"]], "creationInfo": {
                "creators": ["Tool: k8ator-build"],
                "created": created.strftime("%Y-%m-%dT%H:%M:%SZ")},
            "packages": packages, "relationships": relationships}
print(json.dumps(document, indent=2))
