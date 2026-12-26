# Release history

[Documentation](https://k8ator.deduplicated.space/) · [Issues](https://github.com/Wagz123/k8ator/issues)

## 0.2.0

First public release. Move supported filesystem and block claims between StorageClasses in one Kubernetes cluster. Review application ownership and placement before copying. Verify the destination and preserve the original PVC name during cutover.

- Inspect plans and watch transfer and recovery progress in the local web console.
- Schedule application stops and coordinate groups of claims. Eligible filesystems support staged transfers.
- Install the Helm chart from GHCR or use offline archives. The optional SMB coordinator requires separate administrator preparation and Linux amd64.
- The release includes per-image software inventories and download checksums.

### Limits

Storage driver, filesystem, access mode and workload ownership determine which operations are available. External writers must be excluded independently. Plan for variable downtime, especially when recovery jobs compete for storage. No fixed downtime target is guaranteed. Physical ARM64, AKS and GKE remain unverified for this release.
