# Building the Linux images

These steps are for contributors rebuilding images. To try K8ator, follow the [first Helm installation](README.md#install-020) using the published chart and images. Building locally does not reproduce the signed release verification.

Start from a clean v0.2.0 checkout on Linux AMD64 with Bash, Git, Python
3.11+, curl, GNU coreutils, gzip, Podman 5, Skopeo and Trivy. Enable AArch64
binfmt emulation before building ARM64. Run all steps under the same
account on an isolated builder. No cluster access is needed.

## Prepare inputs online

```bash
set -euo pipefail
revision=$(git rev-parse 'v0.2.0^{commit}')
work=$(mktemp -d)
echo "$work"
mkdir "$work/source"
git archive "$revision" | tar -x -C "$work/source"
cd "$work/source"
for arch in amd64 arm64; do
    deploy/build/fetch-runtime.sh "$arch" "../inputs-$arch"
done
```

The script checks the signed Wolfi index snapshots attached to the GitHub
release against deploy/build/index.lock. APK verifies their signatures
during installation. Packages come from Wolfi, SQLite from sqlite.org
and Python wheels from PyPI. Preserve the input directories and pinned
builder images to repeat builds if upstream files become unavailable.

AMD64 preparation builds kubectl v1.36.8+k8ator.1 from the original
Kubernetes v1.36.8 entry point (cmd/kubectl/kubectl.go), the pinned Go
modules and custom linker flags. It verifies the module cache and the
client digest. Check API version compatibility before using the coordinator.

## Build offline and scan online

Continue in the same shell. The container builds run without network access.

```bash
for arch in amd64 arm64; do
    deploy/build/build.sh "$arch" "../inputs-$arch" ../images "$revision"
done
deploy/build/scan.sh ../images ../reports
```

The output contains compressed Docker archives and SPDX 2.3 inventories
for core and SMB on both platforms and the AMD64 coordinator. The tags
match the public GHCR names. Import the correct architecture on each node.
Build tools and inventory timestamps can affect output hashes.

Scanning needs network access to refresh the Trivy database. It checks
component detection, vulnerabilities and secrets. Review any findings
before distribution. Treat scan output as sensitive. A clear report
cannot exclude all vulnerabilities. In particular, check upstream SQLite
advisories separately. The SQLite library replaces the Wolfi version
with a rebuild omitting full-text search and session support. The SPDX
inventory records its digest alongside original OS package metadata.

For [build issues](https://github.com/Wagz123/k8ator/issues), include
the source revision, platform and sanitized error output.

## Package and verify

Use GNU tar, gzip and Helm 3 or 4 from the same clean source tree.
`deploy/build/chart.sh ../chart` validates the chart and creates
`../chart/k8ator-0.2.0.tgz` with normalized timestamps and ownership.
Run the [unit tests](tests/README.md) on an unprivileged Linux account.
Use `go test cmd/k8ator-scan/main.go cmd/k8ator-scan/main_test.go` for
the scanner.

For a downloaded release, put its assets in one directory and run
`sha256sum --check SHA256SUMS` there. For a subset, use
`sha256sum --check --ignore-missing SHA256SUMS` and verify that every
file you intend to install is explicitly reported as OK. Compare the
digest of the checksum file with the one in the release notes. Never
run untrusted archives to verify their contents.
