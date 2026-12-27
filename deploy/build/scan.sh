#!/usr/bin/env bash
# Scan the exact Docker archives distributed to offline users. Set TRIVY_CACHE_DIR
# to an isolated cache if concurrent processes also refresh the vulnerability DB.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "Usage: $0 archive-directory new-report-directory" >&2
    exit 2
fi
mkdir "$2"
trivy image --download-db-only
trivy version >"$2/scanner.txt"
version=0.2.1-beta.1
for item in k8ator{,-smb}-"$version"-{amd64,arm64} k8ator-coordinator-"$version"-amd64; do
    trivy image --skip-db-update --scanners vuln,secret --list-all-pkgs --format json \
        --timeout 10m --input "$1/$item.tar.gz" --output "$2/$item.json"
    python3 - "$2/$item.json" "$item" <<'PY'
from pathlib import Path
import json
import sys

data = json.loads(Path(sys.argv[1]).read_text())
name = sys.argv[2]
results = data["Results"]
packages = [package for result in results if result["Type"] == "wolfi" for package in result.get("Packages", [])]
if data["Metadata"]["OS"]["Family"] != "wolfi" or len(packages) != 35:
    raise SystemExit(f"{name} failed OS detection")
scanned = {result["Target"] for result in results}
for tool in ["k8ator-scan"] + (["kubectl"] if "coordinator" in name else []):
    if not any(target.endswith("/" + tool) for target in scanned):
        raise SystemExit(f"{name} failed binary detection for {tool}")
if "smb" in name or "coordinator" in name:
    modules = {package["Name"].lower() for result in results for package in result.get("Packages", [])}
    if not {"smbprotocol", "pyspnego", "cryptography", "cffi", "pycparser"} <= modules:
        raise SystemExit(f"{name} failed Python component detection")
secrets = sum(len(result.get("Secrets", [])) for result in results)
vulnerabilities = sum(len(result.get("Vulnerabilities", [])) for result in results)
print(f"{name}  OS packages {len(packages)}  vulnerabilities {vulnerabilities}  secrets {secrets}")
if vulnerabilities or secrets:
    with open(Path(sys.argv[1]).parent / "review-required", "a") as report:
        print(name, file=report)
PY
done
test ! -e "$2/review-required"
