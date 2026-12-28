# Release history

[Documentation](https://k8ator.deduplicated.space/) · [Issues](https://github.com/Wagz123/k8ator/issues)

## 0.2.1-beta.2

K8ator remains a prerelease. Start with disposable data and verify that you can restore your application before moving production storage.

- **Review access before upgrading.** Quickstart still covers existing and future application namespaces. Its controller can now list all persistent volumes, including storage outside the current plan. Use an explicit namespace list to narrow access. In scoped mode, bulk inventory remains opt-in. Protect dashboard access and review [Helm permissions](deploy/helm/k8ator/README.md).
- **Approve access for the current run.** Bind the destination first and check the identities of both claims and volumes. Only grant file owner access when required. Check the actual device group for an eligible immediate raw copy. Claim selection alone does not grant these permissions.
- **Check shared filesystems before copying.** Eligible pairs can include different filesystem types. Both volume roots need exactly the same `user.*` names and byte values. If either tree has these attributes, every NFS mount in the pair needs negotiated NFSv4.2 and exact readback. Keep the attributes intact if a check fails.
- **Check workload ownership.** StatefulSet matching distinguishes a numbered claim from a staging name with an extra suffix. Explicit claim references and retained ordinals still count. Review the workload and GitOps compatibility table in Help before stopping applications.
- **Plan up to 200 source PVCs per plan.** Direct group commands now enforce the same limit as the dashboard. Use smaller plans for new work. Saved access and explicit recovery for older oversized plans still require matching identities and journal checks.
- **Review recovery before restarting.** Updated scheduling, copy admission and cutover checks accompany new Help for metadata, access and verification. After a write or flush error, keep applications stopped and establish device health and exclusive access before deciding how to recover.

Finish or recover pending operations and preserve evidence before changing the controller. Keep the chart, controller and worker versions together. Earlier test results describe the builds and configurations identified in the [test evidence](https://k8ator.deduplicated.space/docs/evidence/).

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
