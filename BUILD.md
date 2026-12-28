# Building K8ator 0.2.1-beta.2 for local testing

These contributor steps produce local archives. The [installation guide](README.md) explains the chart. A local build does not publish a tag, push images or carry the signed verification of an earlier release.

Start from a clean checkout of the `v0.2.1-beta.2` tag on Linux AMD64 with Bash, Git, Python
3.11+, curl, GNU coreutils, gzip, Podman 5, Skopeo and Trivy. Enable AArch64
binfmt emulation before building ARM64. Run all steps under the same
account on an isolated builder. No cluster access is needed.

## Prepare inputs online

```bash
set -euo pipefail
test -z "$(git status --porcelain)"
revision=$(git rev-parse 'HEAD^{commit}')
git show HEAD:deploy/helm/k8ator/Chart.yaml | grep -Fx 'version: 0.2.1-beta.2'
# Keep the source revision timestamp for repeatable SPDX creation dates.
export SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$revision")
# Make extracted runtime checks readable by the unprivileged image user.
umask 022
work=$(mktemp -d)
echo "$work"
mkdir "$work/source"
git archive "$revision" | tar -x -C "$work/source"
cd "$work/source"
for arch in amd64 arm64; do
    deploy/build/fetch-runtime.sh "$arch" "../inputs-$arch"
done
```

The script reuses the signed Wolfi index snapshots attached to the
v0.2.0 release. It checks them against deploy/build/index.lock. APK verifies their signatures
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
for core and SMB on both platforms and the AMD64 coordinator. Each archive
uses the image name under `ghcr.io/wagz123/` with tag `0.2.1-beta.2`.
Import the correct architecture on each node. For an isolated AMD64 Kind
cluster, set `CLUSTER` to the exact disposable cluster name and verify its
nodes before loading the local images. Use the same provider and account
that created the cluster.

```bash
kind get nodes --name "${CLUSTER:?Set the disposable Kind cluster name}"
for name in k8ator k8ator-smb k8ator-coordinator; do
    gzip -dc "../images/$name-0.2.1-beta.2-amd64.tar.gz" > "../images/$name.tar"
    kind load image-archive "../images/$name.tar" --name "$CLUSTER"
done
```

Check each node for the imported names and tags. For offline tests use
the local chart archive and `--set image.pullPolicy=Never` to prevent a
registry fallback. A missing image must be loaded on the affected node.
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
`../chart/k8ator-0.2.1-beta.2.tgz` with normalized timestamps and ownership.
Check both the default install and the explicit namespace configuration
before using the package. Keep local build checksums separate from the published ones.
Run the [unit tests](tests/README.md) on an unprivileged Linux account.
Use `go test cmd/k8ator-scan/main.go cmd/k8ator-scan/main_test.go` for
the scanner.

For a downloaded release, put its assets in one directory and run
`sha256sum --check SHA256SUMS` there. For a subset, use
`sha256sum --check --ignore-missing SHA256SUMS` and verify that every
file you intend to install is explicitly reported as OK. Compare the
digest of the checksum file with the one in the release notes. Never
run untrusted archives to verify their contents.
