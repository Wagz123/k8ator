#!/usr/bin/env bash
# Online preparation only. Builds consume the resulting directory offline.
set -euo pipefail
if [[ $# != 2 || ! $1 =~ ^(amd64|arm64)$ ]]; then
    echo "Usage: $0 amd64|arm64 new-package-directory" >&2
    exit 2
fi
arch=$1
case "$arch" in amd64) machine=x86_64 ;; arm64) machine=aarch64 ;; esac
here=$(cd "$(dirname "$0")" && pwd)
base=$(cat "$here/runtime-linux-$arch.image")
compiler=$(cat "$here/runtime-linux-$arch.compiler")
builder=$(awk '$NF=="scanner" && $1=="FROM" {print $(NF-2)}' "$here/../../Dockerfile")
for ref in "$base" "$builder" "$compiler"; do [[ $ref =~ @sha256:[a-f0-9]{64}$ ]]; done
# Only the scanner can cross-compile. SQLite and Python need the target ABI.
podman pull "$builder"
podman pull --arch "$arch" "$compiler"
podman pull --arch "$arch" "$base"
mkdir "$2"
cd "$2"
source_url="https://packages.wolfi.dev/os/$machine"
fetch() { curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "$1" -o "$2"; }
# The index rotates. apk verifies it with keys from the pinned image at install.
index=APKINDEX-$arch.tar.gz
fetch "https://github.com/Wagz123/k8ator/releases/download/v0.2.0/$index" "$index"
grep -F "  $index" "$here/index.lock" | sha256sum -c -
mv "$index" APKINDEX.tar.gz
while read -r hash file; do
    [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^[A-Za-z0-9+_.-]+\.apk$ ]]
    fetch "$source_url/$file" "$file"
done < "$here/runtime-linux-$arch.lock"
sha256sum -c "$here/runtime-linux-$arch.lock"
read -r hash file < "$here/sqlite-source.lock"
[[ $file =~ ^sqlite-amalgamation-[0-9]+\.zip$ ]]
fetch "https://sqlite.org/2026/$file" "$file"
printf '%s  %s\n' "$hash" "$file" | sha256sum -c -

python3 "$here/fetch-wheels.py" "$here/smb-linux-$arch.lock" wheels
if [[ $arch == amd64 ]]; then
    "$here/build-client.sh" "$PWD"
fi
