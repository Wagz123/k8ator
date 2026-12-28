#!/usr/bin/env bash
# Build from a clean source archive with verified, previously downloaded inputs.
set -euo pipefail
if [[ $# != 4 || ! $1 =~ ^(amd64|arm64)$ || ! $4 =~ ^[0-9a-f]{40}$ ]]; then
    echo "Usage: $0 amd64|arm64 inputs output full-git-revision" >&2
    exit 2
fi
arch=$1
version=0.2.1-beta.2
updates=$(cd "$2" && pwd)
mkdir -p "$3"
out=$(cd "$3" && pwd)
revision=$4
# Podman already uses --timestamp 0. Only pass the source date to SPDX.
inventory_epoch=${SOURCE_DATE_EPOCH:-}
unset SOURCE_DATE_EPOCH
repo=$(cd "$(dirname "$0")/../.." && pwd)
src=$(mktemp -d)
trap 'rm -rf -- "$src"' EXIT
cp -r "$repo"/{k8ator,cmd,docs,Dockerfile,.dockerignore,LICENSE,third_party,THIRD_PARTY_NOTICES.md} "$src/"
mkdir "$src/deploy"
cp -r "$repo/deploy/build" "$src/deploy/"
runtime=$(cat "$src/deploy/build/runtime-linux-$arch.image")
mkdir "$src/patches"
while read -r checksum filename; do
    [[ "$checksum" =~ ^[0-9a-f]{64}$ && "$filename" =~ ^[a-zA-Z0-9+_.-]+\.apk$ ]]
    cp "$updates/$filename" "$src/patches/"
done < "$src/deploy/build/runtime-linux-$arch.lock"
(cd "$src/patches" && sha256sum -c "../deploy/build/runtime-linux-$arch.lock")
cp "$updates/APKINDEX.tar.gz" "$src/patches/"
compiler=$(cat "$src/deploy/build/runtime-linux-$arch.compiler")
[[ $compiler =~ @sha256:[a-f0-9]{64}$ && $runtime =~ @sha256:[a-f0-9]{64}$ ]]
(
    cd "$src/patches"
    read -r hash file < ../deploy/build/sqlite-source.lock
    [[ $file =~ ^sqlite-amalgamation-[0-9]+\.zip$ ]]
    cp "$updates/$file" .
    printf '%s  %s\n' "$hash" "$file" | sha256sum -c -
    python3 - "$file" <<'ZIP'
from pathlib import Path
import sys
from zipfile import ZipFile
archive = Path(sys.argv[1])
with ZipFile(archive) as z:
    Path("sqlite3.c").write_bytes(z.read(archive.stem + "/sqlite3.c"))
ZIP
    sha256sum -c ../deploy/build/sqlite-source.lock
)
hash=$(awk -v name="APKINDEX-$arch.tar.gz" '$2==name {print $1}' "$src/deploy/build/index.lock")
printf '%s  %s\n' "$hash" "$src/patches/APKINDEX.tar.gz" | sha256sum -c -
common=(--network=none --pull=never --platform "linux/$arch"
    --timestamp 0 --omit-history --identity-label=false
    --label "org.opencontainers.image.revision=$revision"
    --label "org.opencontainers.image.version=$version"
    --label "org.opencontainers.image.source=https://github.com/Wagz123/k8ator"
    --label "org.opencontainers.image.licenses=MPL-2.0")
archive() {
    local name=$1 ref=$2 asset=$1-$version-$arch
    [[ $(podman image inspect --format '{{.Os}}/{{.Architecture}}' "$ref") == "linux/$arch" ]]
    podman run --rm --arch "$arch" --pull=never --network=none --read-only -i --env "SOURCE_DATE_EPOCH=$inventory_epoch" --entrypoint python "$ref" - "$revision" "$asset" \
        < "$src/deploy/build/image-inventory.py" > "$out/$asset.spdx.json"
    skopeo --override-arch "$arch" copy "containers-storage:$ref" "docker-archive:$src/$asset.tar:ghcr.io/wagz123/$name:$version"
    gzip -n -1 -c "$src/$asset.tar" > "$out/$asset.tar.gz"
}
image=localhost/k8ator-core:$version-$revision-$arch
podman build "${common[@]}" --build-arg "BUILDPLATFORM=linux/$(podman info --format '{{.Host.Arch}}')" \
    --build-arg "TARGETARCH=$arch" --build-arg "SQLITE_BUILDER=$compiler" \
    --build-arg "RUNTIME_IMAGE=$runtime" -t "$image" -f "$src/Dockerfile" "$src"
archive k8ator "$image"

# Only the SMB image and its coordinator need the Python SMB dependencies.
smb_image=localhost/k8ator-smb:$version-$revision-$arch
wheels=$updates/wheels
mkdir -p "$src/smb/wheels"
cp "$src/deploy/build/smb-linux-$arch.lock" "$src/smb/"
cp "$wheels"/*.whl "$src/smb/wheels/"
# Extract pip from the verified package into the builder bind mount.
# No installer or package manager is copied to either runtime.
python3 - "$src/deploy/build/runtime-linux-$arch.lock" "$updates" "$src/smb/pip.whl" <<'PIP'
import hashlib
from pathlib import Path
import sys
import tarfile
lock, cache, wheel = map(Path, sys.argv[1:])
(digest, name), = (line.split() for line in lock.read_text().splitlines() if "  py3-pip-wheel-" in line)
file = cache / name
if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
    raise SystemExit("Unexpected pip package checksum")
with tarfile.open(file, "r:gz") as package:
    item, = (m for m in package if m.isfile() and m.name.startswith("usr/share/python-wheels/pip-") and m.name.endswith(".whl"))
    wheel.write_bytes(package.extractfile(item).read())
PIP
podman build "${common[@]}" --build-arg "TARGETARCH=$arch" --build-arg "BASE_IMAGE=$image" \
    -t "$smb_image" -f "$src/deploy/build/smb.Dockerfile" "$src/smb"
archive k8ator-smb "$smb_image"
if [[ $arch == amd64 ]]; then
    mkdir "$src/coordinator"
    cp "$updates/kubectl" "$src/coordinator/"
    (cd "$src/coordinator" && grep '  kubectl$' "$src/deploy/build/kubectl/checksums" | sha256sum -c -)
    coordinator=localhost/k8ator-coordinator:$version-$revision-$arch
    podman build "${common[@]}" --build-arg "BASE_IMAGE=$smb_image" \
        -t "$coordinator" -f "$src/deploy/build/coordinator.Dockerfile" "$src/coordinator"
    archive k8ator-coordinator "$coordinator"
fi
