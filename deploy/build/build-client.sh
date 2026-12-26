#!/usr/bin/env bash
# This one-time, online build uses the original Kubernetes 1.36.8 CLI entry
# point with pinned Go module replacements. Verify the resulting binary too.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
builder=$(awk '$NF=="scanner" && $1=="FROM" {print $(NF-2)}' "$here/../../Dockerfile")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "$here/kubectl/"{main.go,go.mod,go.sum,checksums} "$work/"
podman run --rm --pull=never -v "$work:/work:Z" -w /work -e CGO_ENABLED=0 -e GOTOOLCHAIN=local "$builder" sh -ec '
    go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w -X k8s.io/component-base/version.gitVersion=v1.36.8+k8ator.1 -X k8s.io/component-base/version.gitMajor=1 -X k8s.io/component-base/version.gitMinor=36" -o kubectl .
    go mod verify
    sha256sum -c checksums
'
install -m 0555 "$work/kubectl" "$1/kubectl"
