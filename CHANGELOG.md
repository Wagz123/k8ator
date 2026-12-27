# Release history

[Documentation](https://k8ator.deduplicated.space/) · [Issues](https://github.com/Wagz123/k8ator/issues)

## 0.2.1-beta.1

This prerelease changes how a new Helm installation selects application namespaces. Start with disposable data in an isolated test cluster. Review access before installing or upgrading.

- With no namespace list, Quickstart discovers existing and future application namespaces. You can select an eligible claim in a new namespace without another installation or Helm upgrade. Each migration plan still uses one namespace.
- **The default controller has cluster-wide migration permissions.** It can create Pods, change claims and stop workloads. The application prevents migration in protected namespaces. Those checks do not narrow the controller’s Kubernetes permissions. Restrict access to the controller, its namespace and the dashboard connection.
- To limit where the controller can act, set `watchNamespaces` to a nonempty list of trusted application namespaces. For inventory only, set `quickstart: false` and leave the list empty.
- Use the [chart guide](deploy/helm/k8ator/README.md) to review settings and preserve your intended scope. Finish or recover active work before making changes. Avoid installing another controller for the same applications.

Before the final copy, stop apps or Pods that can change data on the volume. Prevent scheduled jobs, automatic restarts and clients outside the cluster from making changes. Check the new binding and data before restarting.

## 0.2.0

First public release. Move supported filesystem and block claims between StorageClasses in one Kubernetes cluster. Review application ownership and placement before copying. Verify the destination and preserve the original PVC name during cutover.

- Inspect plans and watch transfer and recovery progress in the local web console.
- Schedule application stops and coordinate groups of claims. Eligible filesystems support staged transfers.
- Install the Helm chart from GHCR or use offline archives. The optional SMB coordinator requires separate administrator preparation and Linux amd64.
- The release includes per-image software inventories and download checksums.

### Limits

Storage driver, filesystem, access mode and workload ownership determine which operations are available. External writers must be excluded independently. Plan for variable downtime, especially when recovery jobs compete for storage. No fixed downtime target is guaranteed. Physical ARM64, AKS and GKE remain unverified for this release.
