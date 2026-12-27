#!/usr/bin/env bash
# Package only the chart and normalize file metadata so the same source and
# toolchain produce identical bytes across builds, independent of checkout time.
set -euo pipefail
if [[ $# != 1 ]]; then echo "Usage: $0 output-directory" >&2; exit 2; fi
repo=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$repo/deploy/helm"
version=0.2.1-beta.1
helm lint --strict k8ator
helm lint --strict k8ator --set 'watchNamespaces[0]=ledger'
package="$out/k8ator-$version.tgz"
[[ ! -e "$package" ]] || { echo "Output file already exists" >&2; exit 1; }
# A source archive contains only tracked files. Refuse symbolic links so the
# release never follows a reference outside its chart directory.
[[ -z $(find k8ator -type l -print -quit) ]]
LC_ALL=C tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --mode='u=rwX,go=rX' --format=ustar -cf - k8ator | gzip -n -9 > "$package"
metadata=$(helm show chart "$package")
grep -Fx "version: $version" <<< "$metadata"
grep -Fx "appVersion: $version" <<< "$metadata"
helm template k8ator "$package" -n k8ator-system >/dev/null
helm template k8ator "$package" -n k8ator-system --set 'watchNamespaces[0]=ledger' >/dev/null
