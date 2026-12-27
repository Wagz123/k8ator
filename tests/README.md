# Running the unit tests

These checks are for contributors. For a first installation, use the [Helm guide](../deploy/helm/k8ator/README.md#install). Passing these tests does not confirm that a particular cluster can mount or migrate your storage.

Run from the repository root as a regular Linux user. The suite uses Python's standard library, local temporary files, simulated storage devices and Kubernetes API responses, and a loopback HTTP server. No Kubernetes credentials or storage backend are required.

Use a local ext4 directory for temporary files. The POSIX tests exercise real extended attributes, hard links, inode flags and access control lists. Install `setfacl` and `getfacl` (the `acl` package on Ubuntu). A memory-backed `/tmp` or a container overlay filesystem can fail these checks.

With the checkout on ext4, run the following in Bash. The temporary directory is removed on exit.

```bash
(
  set -eu
  export TMPDIR
  TMPDIR=$(mktemp -d "$PWD/.unit-tests-XXXXXXXX")
  trap 'rm -rf -- "$TMPDIR"' EXIT
  KUBECONFIG=/dev/null python3 -B -m unittest discover -s tests
)
```

The suite covers migration planning, file and block transfers, SMB descriptors, identity checks, recovery and cutover safeguards. Verify storage-specific behavior, permissions, backups and recovery in a disposable environment before any production migration.

## Optional in-app Help regression

Run this from the repository root on Linux with Node.js 24, npm and Google Chrome installed. Set `CHROME_PATH` to another compatible Chromium executable if needed. Playwright intercepts browser requests and serves the local UI with synthetic API responses. The check covers Help links, keyboard navigation, narrow screens and preservation of form state.

```bash
(
  set -eu
  deps=$(mktemp -d)
  trap 'rm -rf -- "$deps"' EXIT
  npm install --prefix "$deps" --ignore-scripts --no-audit --no-fund playwright-core@1.66.0
  export CHROME_PATH="${CHROME_PATH:-$(command -v google-chrome)}"
  NODE_PATH="$deps/node_modules" node tests/help_browser_check.mjs
)
```

[Report test issues](https://github.com/Wagz123/k8ator/issues) with private data removed.
