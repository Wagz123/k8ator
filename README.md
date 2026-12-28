# K8ator

**Vendor-independent storage migration for Kubernetes.** Move application data between compatible StorageClasses or manually provisioned persistent volumes (PVs) and persistent volume claims (PVCs) within one cluster. The source and destination can use different storage vendors. K8ator works through Kubernetes and compatible storage drivers (CSI). It cannot configure the underlying storage, isolate a failed host or stop clients outside the cluster.

**K8ator 0.2.1-beta.2** is still undergoing testing. Try it in your test cluster before using it with production workloads.

Use [GitHub tag `v0.2.1-beta.2`](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) and version `0.2.1-beta.2` for the Helm chart and container images. [Start with one Helm command](#quickstart) or [choose limited access](#choose-access-before-installing).

**Your app keeps using the same PVC name after migration.** K8ator copies [eligible labels and annotations](https://k8ator.deduplicated.space/docs/cutover/#pvc-and-pv-metadata-preservation) from the original PVC to its replacement in the same namespace. It also merges eligible labels and annotations from the source PV into the destination PV.

K8ator 0.2.1-beta.2 supports up to **200 PVCs per migration plan**. Count source claims only, including any hidden by a filter. This maximum reflects the number of claims we can currently validate together in the lab. We plan to raise the limit as testing expands. The dashboard, controller API and direct group command check new plans. Rendering a plan only generates a file. It does not run a migration.

K8ator focuses on **container workloads**. This beta has no verified KubeVirt VM migration path. KubeVirt provides its own [volume migration mechanisms](https://kubevirt.io/user-guide/storage/volume_migration/). Check the requirements for your KubeVirt version and storage configuration.

An app asks for storage by the name of a **claim** (PVC). Kubernetes connects that claim to a **volume** (PV), which points to the disk or shared folder. A **StorageClass** tells Kubernetes how to request new storage. A **namespace** groups resources such as an app and its claims.

Choose a target StorageClass to provision new storage, select an existing empty PVC, or reserve an available, retained PV for a new staging claim. Keep both claims in the same namespace. Check [storage compatibility](https://k8ator.deduplicated.space/docs/limits/) and [manual volume requirements](https://k8ator.deduplicated.space/docs/manual/) before you start.

Identify all **apps or Pods that can change data on the volume**. A Pod runs one or more containers. Check background jobs, scheduled tasks and clients outside Kubernetes that use the same storage. A controller can start a replacement Pod after you stop one. Arrange with each owner to prevent restarts and new jobs during the final copy and checks. K8ator cannot block outside clients. A late change on the old volume can be missing from the new one.

Choose a [migration method](https://k8ator.deduplicated.space/docs/cutover/) based on your storage and how long the application can stay offline.

- **Single-pass migration (One-pass copy)**. Stop apps, jobs and other clients that can change the data before copying. Copy the full contents, verify the result and switch the claim to the new storage in one planned outage. Check the new binding and data before restarting.
- **Two-stage migration (Two-stage copy)**. For eligible volumes, make the first copy in advance while the application keeps using the source. You can refresh that copy where supported while waiting for your chosen cutover window. At cutover, stop those apps and other clients, sync the final changes, verify the result and switch the claim. Check the new binding and data before restarting.

Two-stage copying still requires downtime. Changes made after a pass stay on the source until the next pass.

K8ator coordinates the copy, checks the destination and switches the application's original claim name to the new volume. **The replacement PVC has a new UID.** The UID is the unique identifier Kubernetes assigns to an object. Review any application or controller that depends on the old UID.

**Install for the migration window, then remove it.** K8ator is designed to run temporarily. Keep it available while you verify application reads and writes, decide whether to accept the migration or recover, and finish any remaining operations. The migrated application uses its Kubernetes storage directly after handoff. [Follow the removal checklist](deploy/helm/k8ator/README.md#safe-removal) before uninstalling.

[Documentation](https://k8ator.deduplicated.space/) · [Downloads](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) · [Issues](https://github.com/Wagz123/k8ator/issues)

## Before you move data

Use a disposable workload for your first migration. Verify a restorable backup and a rollback plan before any production cutover. Give each migration an exclusive target. Stop every app or job that can write before final synchronization, including clients outside Kubernetes. Keep them stopped until you verify the replacement data. A successful inventory scan alone does not establish that a volume or application can be migrated.

The web console lets you inspect claims and their owners, review storage capabilities, select a transfer method, schedule a stop and follow verification. Eligible volumes support an initial copy while the application runs. The final handoff requires downtime. Recovery can stop for operator intervention when isolation or data integrity is uncertain.

## Quickstart

**Install once for the cluster.** A cluster administrator can use one Helm command. With the defaults, K8ator discovers current and future application namespaces automatically. Each migration plan stays in one namespace. When an app adds a claim, refresh **Inventory** to see it. New namespaces need no Helm upgrade, permissions change or separate K8ator installation.

> **Check who you trust first.** The default gives the controller broad Kubernetes permissions across the cluster. It can list **all PVs**, including unrelated storage, change workloads, create and delete Pods and claims, update volumes and grant access for a run. K8ator treats protected namespaces as read-only in the application. Kubernetes role-based access control (RBAC) does **not** enforce those exclusions. Anyone who can operate the console shares the controller’s authority. Restrict access to the controller namespace and the port forward. For a shared cluster or limited access, [choose a narrower mode](#choose-access-before-installing) before installing.

**What a namespace list limits.** `watchNamespaces` restricts workload operations to the named namespaces. In both Quickstart and scoped migration modes, the controller can still get, update and patch PVs across the cluster and get and create ClusterRoles and ClusterRoleBindings. Those controller permissions have no object-name restriction. A run’s permission to change PVs is limited to its named volumes. Inventory-only mode grants no PV or migration permissions.

### Install the published version

Use an isolated test cluster, a trusted workstation, Helm with OCI support and `kubectl`. Check `kubectl config current-context` and `helm list -A` before proceeding. Stop if the cluster is wrong, an installation already manages these apps or the permissions are unsuitable. For a **fresh installation** with the defaults, run once.

```bash
helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.2 -n k8ator-system --create-namespace
```

Helm installs the temporary controller in `k8ator-system` and starts the Deployment. Wait for the controller Pod to become Ready. Check with `kubectl -n k8ator-system rollout status deploy/k8ator-controller`. If installation fails, inspect `helm status k8ator -n k8ator-system` and the controller Pod events. Do not reinstall over a failure. With permission to forward the port, use your existing administrator login. No values file or new operator account is required.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deploy/k8ator-controller 18082:8080
```

Leave the terminal open. When it prints `Forwarding from 127.0.0.1:18082`, open <http://127.0.0.1:18082/> on this computer. Keep this connection private. The default console has no separate login prompt.

1. Run `kubectl get pvc -A` in another terminal. Find your app’s storage claim (PVC) and read **NAMESPACE** and **NAME** on the same row. Use your actual names. Stop if the claim is unfamiliar or its status is not `Bound`.
2. In **Inventory**, find that namespace and claim. Open the claim to check the volume and access. Read-only claims omit workload details even when an app uses them. Stop on **Read-only**, **Need review**, unexpected permissions or a changed identity. New eligible app namespaces appear on refresh.
3. Select that one claim and choose **Plan migration (1)**. Set **Destination type** to **StorageClass**. Choose an approved **Target StorageClass** and an unused **Staging PVC** name. Stop if you cannot confirm the destination.
4. Choose **Review 1 PVC**. Check the app, source and destination. **Stop at review.** This preview leaves the data in place. Do not approve, provision, schedule or start a move during this exercise. Press Ctrl+C in the forwarding terminal to disconnect. The installation remains in the cluster.

[Illustrated Quickstart](https://k8ator.deduplicated.space/docs/quickstart/) · [Check your storage](https://k8ator.deduplicated.space/docs/requirements/) · [Safe removal](https://k8ator.deduplicated.space/docs/retirement/)

### Check access before a migration

For a first look, stop at review. For a real move in Quickstart, bind the empty destination before approving access. Check the namespace, run ID, and the UIDs of both claims and both volumes. A UID identifies one object even if its name is reused. Stop and review again if any identity changes. Claim approval and permission to read or change the data are separate decisions.

- **Files.** Leave owner access off when ordinary access works. If needed and authorized, the copy Pod can run as user 0 for this run. It can read private files, including an empty `lost+found`, and change the destination. The source stays read-only. Stop for unexpected data. Never remove files to pass a check. Shared filesystem copies need owner access and a writable disk StorageClass for transfer records. In a scoped installation, use the approved namespace settings instead of Quickstart permissions.
- **Shared POSIX storage.** Check the exact mount type, Linux access lists and links. A mixed pair needs two bound claims and one direction per plan. Match RWO with ext4 or XFS. Two shares can also use matching RWX. Confirm compatible permissions and control every outside client.
  - **Compare the volume roots.** The top folder of a volume can have extended attributes even when it contains no files. For every shared POSIX pair, both roots must have exactly the same `user.*` names and byte-for-byte values. An empty value differs from a missing key. Stop on any mismatch and leave the attributes intact.
  - **Check each NFS mount.** Check for `user.*` attributes anywhere on either volume, including the root. If you find any and the pair includes NFS, every NFS mount in the pair must show the negotiated option `vers=4.2` (NFSv4.2). Exact readback is also required. The destination must return the same bytes for each value. The version alone cannot make different roots match.
  - **Rehearse the move.** Selecting a pair asks K8ator to check it. In a pre-release EKS test, two claims moved from CephFS to CephFS. Four mixed plans between CephFS and either NFSv4.1 or an ext4 disk stopped on the first copy. The apps stayed online and no claim switched. Test your own pair with disposable data.
- **Raw devices.** For one immediate raw pair, use only the verified numeric group that can read the source and write the destination. Stop if you cannot verify it on both. No per-run group on a schedule.
- **16 or more filesystem pairs.** Quickstart gives the controller PV list access at installation. Leave the run’s checkbox clear for named reads. In explicit scope, setting `bulkVolumeInventory: true` grants the controller list access at installation and enables it for eligible groups without the Quickstart checkbox. With list access, the coordinator and restore account can list all PVs until the run’s binding is removed, even after the Job ends. Anyone using the account shares this access. Run writes stay limited to selected PVs. Data Pods have no Kubernetes API token.

Select only the Deployment you intend to stop. Shut down other apps and clients yourself. Wait for the mounts to be released. After a managed filesystem switch, choose **Verify data** before **Restart workloads**. For raw block, wait for **Disk check passed** on every claim. If K8ator offers **Restart workloads**, choosing it repeats the disk check before restarting. If you stopped the app yourself, restart it outside K8ator after all disk checks pass. Check the replica count and read a recent record through the app. Earlier tests with selected Deployments exercised the managed filesystem sequence. Test your own app before relying on it. A StatefulSet still needs a reviewed policy in explicit scope. A test that restores an app after Cancel does not verify a successful storage switch.

**If a write or flush fails, stop.** A flush asks storage to finish saving earlier writes. A successful write alone does not prove those bytes are safe. Keep apps stopped and block other access. Preserve the source, failed staging volume, run record, events and logs. Check whether a recovery worker is still active. Have the storage owner establish that the previous client cannot write and confirm device health and attachment state. Do not force a detach, start a second copy or reuse either device. Require a verified recovery, a complete independent read and matching identities before any switch or restart. There is no established safe byte count or number of overwrites.

### Choose access before installing

Choose **one** of these modes. For an alternative to the default, append the indicated setting to the same install command before running it.

| Intended access | Helm setting for a new installation | What the controller can do |
| --- | --- | --- |
| Quickstart for trusted administrators | No extra setting | Discover current and future namespaces and manage eligible apps across the cluster. |
| Inventory only | `--set quickstart=false` with an empty watch list | List namespaces, PVCs and StorageClasses. No migrations or background processing of runs. |
| Specific app namespaces | `--set 'watchNamespaces[0]=YOUR_NAMESPACE'` | Limit workload access to the listed apps’ namespaces. A nonempty list takes precedence over `quickstart`. There is no automatic discovery outside it. |

For explicit scope, substitute the **NAMESPACE** value from `kubectl get pvc -A` for `YOUR_NAMESPACE`. To restrict a single release to several namespaces, use the full list. The following **invented examples** `ledger` and `invoices` stand for two existing app namespaces. Replace both with approved names. There is no K8ator component, namespace or custom resource definition (CRD) you need to create for either name.

```yaml
watchNamespaces: [ledger, invoices]
```

Save the adjusted list in `base.yaml` and use `-f base.yaml` instead of the single-namespace setting. Keep the controller namespace separate. Adding an app namespace to an explicit list requires a reviewed upgrade of the same release. Keep all existing names and other required settings. Avoid overlapping controllers. See the [chart settings and upgrade checks](deploy/helm/k8ator/README.md#helm-values-reference) for optional operator access, advanced storage features and changes to an existing release.

For explicit scope, [keep the namespace list current](deploy/helm/k8ator/README.md#retiring-a-watched-namespace). A listed namespace that has been deleted can pause work elsewhere. Preserve the run and review recovery before changing a live installation.

### Troubleshoot the first installation

| What you see | What to check |
| --- | --- |
| Chart pull fails or checksum differs | Confirm GHCR connectivity, the exact version and the download directory. Stop on a mismatch. |
| Helm reports Forbidden or a name already in use | Confirm installer permissions and run `helm status k8ator -n k8ator-system`. Ask the release owner before changing anything. |
| Controller stays Pending or shows ImagePullBackOff | Run `kubectl -n k8ator-system describe pods`. Read Events for scheduling, policy or image download errors. Check node architecture and registry access. |
| Permission check says no | Check your Kubernetes identity and permission to forward ports in the controller namespace. Review optional operator grants only for trusted people. |
| Local port is busy | Change only the local number to `18083:8080` and browse to port 18083. Keep the address on loopback. |
| Inventory looks wrong | Clear filters and check the cluster, watched namespaces and controller permissions. Do not start a copy until the expected claim and volume match. |

Keep logs, identities and rendered files private. For your first disposable exercise, follow the [dashboard walkthrough](https://k8ator.deduplicated.space/docs/walkthrough/).

### Images and offline use

| Image | Linux platforms | Role |
| --- | --- | --- |
| `ghcr.io/wagz123/k8ator:0.2.1-beta.2` | amd64, arm64 | Controller and standard workers |
| `ghcr.io/wagz123/k8ator-smb:0.2.1-beta.2` | amd64, arm64 | SMB workers |
| `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.2` | amd64 | Optional SMB coordinator |

For offline use, download the [release assets](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2), verify the files against `SHA256SUMS`, and import the appropriate image archives on every eligible node under the same names and tags. Skip the online pull. Use the verified local archive and add `--set image.pullPolicy=Never` to lint, template and install. Keep the coordinator on amd64. Image availability alone does not establish native ARM64 migration testing.

## Development and support

See [build instructions](BUILD.md) and [release history](CHANGELOG.md). K8ator is an independent community project with one maintainer, so responses to issues may take time. [Report a problem](https://github.com/Wagz123/k8ator/issues) with a minimal reproduction and sanitized diagnostics. Keep credentials, infrastructure identities, customer information and sensitive vulnerability details out of public reports.

Original K8ator source is available under the [Mozilla Public License 2.0](LICENSE). Third-party components retain their respective licenses.

### License notice

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.

This notice covers original files in this repository. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies and source availability.
