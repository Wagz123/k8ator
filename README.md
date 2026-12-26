# K8ator

**K8ator 0.2.0 Beta 1** is still undergoing testing. Start with disposable data in an isolated environment. This build has not been qualified for production use.

Use [GitHub tag `v0.2.0`](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0) and version `0.2.0` for the Helm chart and container images. Beta 1 describes the testing stage. The artifact versions are unchanged.

**Vendor-independent storage migration for Kubernetes.** Move application data between compatible StorageClasses or manually provisioned persistent volumes (PVs) and persistent volume claims (PVCs) within one cluster. The source and destination can use different storage vendors.

K8ator 0.2.0 supports up to **200 PVCs per migration plan**. This enforced limit reflects how many claims we can currently validate together in the lab. We plan to raise it as testing expands.

K8ator focuses on **container workloads**. We haven’t tested K8ator with KubeVirt virtual machines. KubeVirt provides its own [volume migration mechanisms](https://kubevirt.io/user-guide/storage/volume_migration/). Check the requirements for your KubeVirt version and storage configuration.

Choose a target StorageClass to provision new storage, select an existing empty PVC, or reserve an available, retained PV for a new staging claim. Keep both claims in the same namespace. Check [storage compatibility](https://k8ator.deduplicated.space/docs/limits/) and [manual volume requirements](https://k8ator.deduplicated.space/docs/manual/) before you start.

Choose a [migration method](https://k8ator.deduplicated.space/docs/cutover/) based on your storage and how long the application can stay offline.

- **Single-pass migration (One-pass copy)**. Stop writers before copying any data. Copy the full contents, verify the result and switch the claim to the new storage in one planned outage. Check the new binding and data before restarting.
- **Two-stage migration (Two-stage copy)**. For eligible volumes, make the first copy in advance while the application keeps using the source. You can refresh that copy where supported while waiting for your chosen cutover window. At cutover, stop writers, sync the final changes, verify the result and switch the claim. Check the new binding and data before restarting.

Two-stage copying still requires downtime. Changes made after a pass stay on the source until the next pass.

K8ator coordinates the copy, checks the destination and switches the application's original claim name to the new volume. **The replacement PVC has a new UID.** Review any application or controller that depends on the old UID.

**Install for the migration window, then remove it.** K8ator is designed to run temporarily. Keep it available while you verify application reads and writes, decide whether to accept the migration or recover, and finish any remaining operations. The migrated application uses its Kubernetes storage directly after handoff. [Follow the removal checklist](deploy/helm/k8ator/README.md#safe-removal) before uninstalling.

[Documentation](https://k8ator.deduplicated.space/) · [Downloads](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0) · [Issues](https://github.com/Wagz123/k8ator/issues)

## Before you move data

Use a disposable workload for your first migration. Verify a restorable backup and a rollback plan before any production cutover. Give each migration an exclusive target. Stop all writers before final synchronization, including clients outside Kubernetes. The controller cannot fence those clients. A successful inventory scan alone does not establish that a volume or application can be migrated.

The web console lets you inspect claims and their owners, review storage capabilities, select a transfer method, schedule a stop and follow verification. Eligible volumes support an initial copy while the application runs. The final handoff requires downtime. Recovery can stop for operator intervention when isolation or data integrity is uncertain.

## Install 0.2.0

Use Helm 3 or 4 and kubectl with a verified cluster context. Review [chart permissions and options](deploy/helm/k8ator/README.md) first. Replace `ledger` with a trusted, existing workload namespace and `storage-operator` with the exact Kubernetes username. Use a dedicated controller namespace. Anyone authorized to forward the controller port may have administrative control over watched workloads.

```sh
kubectl config current-context
helm upgrade --install k8ator oci://ghcr.io/wagz123/charts/k8ator \
  --version 0.2.0 --namespace k8ator-system --create-namespace \
  --set 'watchNamespaces[0]=ledger' \
  --set 'operators[0].kind=User' \
  --set-string 'operators[0].name=storage-operator' --wait
kubectl -n k8ator-system port-forward deploy/k8ator-controller 18082:8080
```

Open [the local console](http://127.0.0.1:18082/) on that workstation. Keep the forward on loopback and stop it after use.

| Image | Linux platforms | Role |
| --- | --- | --- |
| `ghcr.io/wagz123/k8ator:0.2.0` | amd64, arm64 | Controller and standard workers |
| `ghcr.io/wagz123/k8ator-smb:0.2.0` | amd64, arm64 | SMB workers |
| `ghcr.io/wagz123/k8ator-coordinator:0.2.0` | amd64 | Optional SMB coordinator |

For offline use, download the [release assets](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0), verify the files against `SHA256SUMS`, and import the appropriate image archives on every eligible node under the same names and tags. Substitute `./k8ator-0.2.0.tgz` for the OCI reference and add `--set image.pullPolicy=Never`. Keep the coordinator on amd64. ARM64 testing used emulation.

## Development and support

See [build instructions](BUILD.md) and [release history](CHANGELOG.md). K8ator is an independent community project with one maintainer, so responses to issues may take time. [Report a problem](https://github.com/Wagz123/k8ator/issues) with a minimal reproduction and sanitized diagnostics. Keep credentials, infrastructure identities, customer information and sensitive vulnerability details out of public reports.

Original K8ator source is available under the [Mozilla Public License 2.0](LICENSE). Third-party components retain their respective licenses.

### License notice

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.

This notice covers original files in this repository. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies and source availability.
