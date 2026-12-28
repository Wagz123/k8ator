# K8ator

**K8ator is a vendor-independent tool for moving app data within one Kubernetes cluster.** You can move data between compatible StorageClasses or use manually provisioned persistent volumes (PVs) and persistent volume claims (PVCs). The two storage systems can come from different vendors.

**Your app keeps using the same PVC name after migration.** K8ator copies [eligible labels and annotations](https://k8ator.deduplicated.space/docs/cutover/#pvc-and-pv-metadata-preservation) from the original PVC to its replacement in the same namespace. It also merges eligible labels and annotations from the source PV into the destination PV.

**You can migrate up to 200 PVCs per plan.** Each plan covers one namespace. Only the source PVCs count. For example, moving 100 PVCs to 100 new volumes uses half the limit.

I set the limit at 200 because that’s the largest plan I can test in my lab today. I’ll raise it as I verify larger migrations.

**K8ator 0.2.1-beta.2** is still undergoing testing. Try it in your test cluster before using it with production workloads.

K8ator focuses on **container workloads**. I haven’t tested this release with KubeVirt virtual machines. KubeVirt has its own [volume migration mechanisms](https://kubevirt.io/user-guide/storage/volume_migration/). Check the requirements for your KubeVirt version and storage.

[Quickstart](#quickstart) · [Choose access before installing](#choose-access-before-installing) · [Documentation](https://k8ator.deduplicated.space/) · [Downloads](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) · [Issues](https://github.com/Wagz123/k8ator/issues)

## How a migration works

Suppose a shop app stores its orders on a PVC named `orders`. A Pod runs one or more containers. The shop’s Pod asks for storage by that name. Kubernetes connects the PVC to a PV, which points to the actual disk or shared folder. A StorageClass tells Kubernetes how to request new storage.

To move `orders`, choose a compatible StorageClass, an existing empty PVC or an available PV with the `Retain` policy for a new staging claim. A namespace groups related resources. Keep the source and destination claims in the same namespace. K8ator copies the data, checks the result and connects a replacement PVC named `orders` to the new volume.

**The replacement PVC has a new UID.** Kubernetes assigns this unique identifier to each object. Before the move, check whether any app or controller depends on the old UID.

### Choose when to stop the app

Use the dashboard to inspect claims and their owners, choose a copy method, schedule an eligible move and follow its progress. Both [migration methods](https://k8ator.deduplicated.space/docs/cutover/) need downtime. The difference is how much data you copy while the app is stopped.

- **Single-pass migration (One-pass copy)** — Stop the app and every other client that can change the data. K8ator copies everything, verifies the copy and switches the claim during one planned outage.
- **Two-stage migration (Two-stage copy)** — On eligible storage, make the first copy while the app still uses the source. Refresh that copy if the storage supports it. Changes stay on the source between passes. At the time you choose for the switch, stop the app and other clients. K8ator copies the remaining changes, verifies the result and switches the claim.

Check the new volume and its data before restarting. For the shop, that means checking where `orders` points, verifying the copy, then restarting the app and reading a recent order.

**Install K8ator for the migration, then remove it.** Keep it available through verification and any recovery work. Once the app is using the new storage and no work remains, [remove K8ator](#when-to-remove-k8ator). The app uses Kubernetes storage directly.

## Quickstart

Install K8ator once, find an existing claim and preview a move. **Stop at review.** This exercise installs the controller in your test cluster and leaves the app’s data in place.

### Choose access before installing

**Install once for the cluster.** The default installation discovers current and future app namespaces. You don’t need a second installation or a Helm upgrade when someone adds a namespace. Each migration plan still covers just one namespace.

> **Use Quickstart only with trusted administrators.** Anyone who can operate the dashboard shares the controller’s authority. The controller can change workloads, create and delete Pods and claims, update volumes and grant access for a run. It can list every PV, including unrelated storage. K8ator treats protected namespaces as read-only in the app. Kubernetes role-based access control (RBAC) does **not** enforce those exclusions. Restrict access to the controller namespace and the port forward.

Choose one mode before running the install command below. For limited access, append the setting in the second column to that command.

| Access mode | Helm setting for a new installation | What it allows |
| --- | --- | --- |
| Quickstart | No extra setting | Discover all namespaces and manage eligible apps across the cluster. |
| Inventory only | `--set quickstart=false` with an empty watch list | List namespaces, PVCs and StorageClasses. No PV access, migrations or background processing of runs. |
| Specific app namespaces | `--set 'watchNamespaces[0]=YOUR_NAMESPACE'` | Manage workloads in the listed namespaces. A nonempty list overrides `quickstart` and disables automatic discovery. |

For specific namespaces, run `kubectl get pvc -A`. Replace `YOUR_NAMESPACE` with the **NAMESPACE** on your app’s PVC row. To cover several namespaces, [use a list](#watch-several-namespaces).

**What the list limits.** `watchNamespaces` restricts workload operations to the namespaces you name. In both Quickstart and scoped mode, the controller can still read, update and patch PVs across the cluster. It can also read and create ClusterRoles and ClusterRoleBindings. Those permissions have no object-name restriction. An individual run can change only its named PVs.

### Install the published version

Use [GitHub tag `v0.2.1-beta.2`](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) and version `0.2.1-beta.2` for the chart and images. On a trusted workstation with Helm, OCI registry support and `kubectl`, check `kubectl config current-context` and `helm list -A`.

Stop if you’re on the wrong cluster, another installation manages these apps or the permissions are unsuitable. For a fresh Quickstart installation, run this once.

```bash
helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.2 -n k8ator-system --create-namespace
```

Helm installs the temporary controller in its own namespace, `k8ator-system`. Run `kubectl -n k8ator-system rollout status deploy/k8ator-controller` and wait for a successful rollout. If it fails, check `helm status k8ator -n k8ator-system` and the controller Pod’s events. Resolve the cause of the failure before attempting to reinstall.

### Open the dashboard

If your administrator account can forward ports, use it to open a connection on this computer. Quickstart needs no values file or separate operator account.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deploy/k8ator-controller 18082:8080
```

Leave the terminal open. When you see `Forwarding from 127.0.0.1:18082`, open <http://127.0.0.1:18082/> on this computer. Keep the connection private. The default dashboard has no separate login prompt.

### Preview one claim

1. In a second terminal, run `kubectl get pvc -A`. Find your app’s row and note **NAMESPACE** and **NAME**. Stop if the claim is unfamiliar or its status is not `Bound`.
2. Refresh **Inventory** and open that claim. Check the volume and access. Read-only rows can omit details about apps using the claim. Stop on **Read-only**, **Need review**, unexpected permissions or a changed identity.
3. Select only that claim and choose **Plan migration (1)**. Check the selection count. A filter can hide claims you’ve already selected without removing them from the plan.
4. Set **Destination type** to **StorageClass**. Choose an approved **Target StorageClass** and an unused **Staging PVC** name. Stop if you can’t confirm the destination.
5. Choose **Review 1 PVC**. Check the app, source and destination. **Stop here.** Don’t approve, provision, schedule or start a migration during this exercise.

Press Ctrl+C in the forwarding terminal to disconnect. K8ator remains installed.

[Illustrated Quickstart](https://k8ator.deduplicated.space/docs/quickstart/) · [Check your storage](https://k8ator.deduplicated.space/docs/requirements/) · [Safe removal](https://k8ator.deduplicated.space/docs/retirement/)

### Watch several namespaces

The names `ledger` and `invoices` are invented examples of app namespaces. Replace both with names from `kubectl get pvc -A`. You don’t need to create either namespace or install a custom resource definition (CRD).

```yaml
watchNamespaces: [ledger, invoices]
```

For a new installation, save your list in `base.yaml` and append `-f base.yaml` to the install command in place of the single-namespace setting. Keep the controller in a separate namespace.

For an existing scoped installation, [review the chart settings and upgrade the same release](deploy/helm/k8ator/README.md#helm-values-reference). Preserve all required settings and the full watch list. Avoid overlapping controllers. [Remove a namespace from the list before deleting it](deploy/helm/k8ator/README.md#retiring-a-watched-namespace). A missing namespace can pause other work. If that happens, preserve the run and review recovery before changing the installation.

## Before you move data

1. **Rehearse with a disposable app.** Test your backup and rollback plan. Confirm that you can restore the app and read its data.
2. **Check both volumes.** Review [storage compatibility](https://k8ator.deduplicated.space/docs/limits/) and [manual volume requirements](https://k8ator.deduplicated.space/docs/manual/). Reserve the destination exclusively for this move. An entry in Inventory means the controller can see the claim. It still needs to check whether the move is possible.
3. **Identify everything that can change the data.** Include other Pods, scheduled jobs and clients outside Kubernetes. A controller may replace a stopped Pod. Suspending a CronJob leaves existing Jobs running. Prevent restarts and new jobs during the final copy and checks. A late change on the old volume can be missing from the new one.
4. **Review the plan.** The dashboard, controller API and direct group command enforce the 200-source limit for new plans. Rendering a plan locally generates a file without starting a migration.

K8ator works through Kubernetes and compatible Container Storage Interface (CSI) drivers. You’re responsible for configuring storage, isolating failed hosts and stopping outside clients. If K8ator can’t confirm exclusive access or data integrity, recovery may need your intervention.

### Check access before a migration

In Quickstart, bind the empty destination before approving extra access. Check the namespace, run ID and UIDs of both claims and both PVs. If any identity changes, stop and review the plan again. Approving a claim and granting extra access are separate decisions.

**Files.** Leave owner access off when ordinary permissions suffice. With approval, the copy Pod can run as user 0 for this run. It can read private files and change the destination. It mounts the source read-only. If `lost+found` contains data, stop and investigate. Never delete files to pass a check.

Shared filesystem copies need owner access and a writable disk StorageClass for transfer records. In scoped mode, use the approved namespace settings.

**Raw devices.** For a single raw device pair that you’re moving immediately, specify a numeric group ID only if that group can read the source and write the destination. Stop if you can’t verify both. You can’t add a per-run device group to a scheduled migration.

**Filesystem plans with 16 or more pairs.** The controller and the accounts used by a run have different permissions.

- Quickstart grants the controller permission to list all PVs at installation. Leave the run’s checkbox clear to read only named PVs.
- In scoped mode, `bulkVolumeInventory: true` lets the controller list all PVs at installation. It enables listing for eligible groups without the Quickstart checkbox.
- With that grant, the coordinator and restore account can list every PV until the run’s binding is removed, even after the Job ends. Anyone using the account shares that access. The run can still change only its selected PVs. Data Pods receive no Kubernetes API token.

### Check shared POSIX storage

For a mixed pair, bind both claims first and use one direction per plan. A share paired with an ext4 or XFS disk requires matching ReadWriteOnce (RWO) claims. Two shares can also use matching ReadWriteMany (RWX) claims. Check mount types, Linux access control lists, links and permissions. Confirm you can stop every outside client.

- **Compare the top folders.** Even an empty volume can have extended attributes on its root directory. Both roots must have exactly the same `user.*` names and byte-for-byte values. An empty value differs from a missing key. Stop on any mismatch and leave the attributes intact.
- **Check NFS mounts.** If either volume has `user.*` attributes anywhere, including at the root, every NFS mount in the pair must show the negotiated option `vers=4.2` (NFSv4.2). The destination must return the same bytes for each value. NFSv4.2 alone cannot resolve a mismatch.
- **Test your own pair.** Selecting a pair asks K8ator to check it. In a pre-release EKS trial, two claims moved from CephFS to CephFS. Four mixed plans between CephFS and either NFSv4.1 or an ext4 disk stopped on the first copy. The apps stayed online and no claim switched.

### Verify the move before restarting

Select only the Deployment you want K8ator to stop. A StatefulSet requires explicit namespace scope and a reviewed policy. Stop other apps and clients yourself. Wait for Kubernetes to release their mounts. Keep them stopped through verification.

After the switch, confirm that each original PVC name points to the expected new volume. Then use the check for your storage.

- **Managed filesystem** — Choose **Verify data**. Wait for every claim to pass before choosing **Restart workloads**.
- **Raw block** — Wait for **Disk check passed** on every claim. If K8ator offers **Restart workloads**, choosing it repeats the disk check before restarting.

If you stopped the app yourself, restart it outside K8ator after all checks pass. Confirm the replica count and read a recent record through the app before allowing normal traffic. Earlier tests exercised the managed filesystem sequence with selected Deployments. Restoring an app after **Cancel** demonstrates recovery only. Test the full switch with your own workload.

### If a write or flush fails

**Stop and protect both copies.** A flush asks storage to finish saving earlier writes. A successful write alone cannot prove those bytes are safe. There’s no established safe byte count or number of overwrites.

1. Keep apps stopped and block other access. Preserve the source, failed staging volume, run record, events and logs.
2. Check whether a recovery worker is still active. Confirm with the storage owner that the previous client cannot write. Check device health and attachments. Do not force a detach, launch a second copy or reuse either device.
3. Before switching or restarting, require a verified recovery, a complete independent read and matching identities.

## When to remove K8ator

Verify application reads and writes. Keep the original volumes, recovery records and rollback plan until you accept the result. Resolve any remaining work, confirm no migrations are running or scheduled and save the evidence you need. Follow the [removal checklist](deploy/helm/k8ator/README.md#safe-removal). Removing K8ator and retiring old application storage are separate decisions.

## Troubleshoot the first installation

| What you see | What to check |
| --- | --- |
| Chart pull fails or checksum differs | Confirm registry access, version and download directory. Stop on a checksum mismatch. |
| Helm reports Forbidden or a name already in use | Check installer permissions and `helm status k8ator -n k8ator-system`. Confirm who owns the release before changing it. |
| Controller stays Pending or shows ImagePullBackOff | Run `kubectl -n k8ator-system describe pods`. Read Events for scheduling, policy and download errors. Check node architecture and registry access. |
| Permission check says no | Check your Kubernetes identity and port-forwarding rights in the controller namespace. Grant dashboard access only to trusted people. |
| Local port is busy | Change only the local number to `18083:8080` and browse to port 18083. Keep the address on loopback. |
| Inventory looks wrong | Clear filters. Check the cluster, namespaces and controller permissions. Stop until the expected claim and volume match. |

Keep logs, identities and rendered files private. For a practice run, follow the [dashboard walkthrough](https://k8ator.deduplicated.space/docs/walkthrough/).

## Images and offline use

| Image | Linux platforms | Role |
| --- | --- | --- |
| `ghcr.io/wagz123/k8ator:0.2.1-beta.2` | amd64, arm64 | Controller and standard workers |
| `ghcr.io/wagz123/k8ator-smb:0.2.1-beta.2` | amd64, arm64 | SMB workers |
| `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.2` | amd64 | Optional SMB coordinator |

1. Download the [release assets](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) and verify them against `SHA256SUMS`.
2. Import the matching image archives on every eligible node. Preserve the names and tags above. Keep the coordinator on amd64. An arm64 image alone does not establish native ARM64 migration testing.
3. Skip the online pull. Use the verified local chart archive and add `--set image.pullPolicy=Never` to lint, template and install.

## Development and support

I’m the only maintainer of K8ator, so it may take me a while to respond to issues. When you [report a problem](https://github.com/Wagz123/k8ator/issues), include the smallest example that reproduces it and remove sensitive details from diagnostics. Keep credentials, infrastructure identities, customer information and sensitive vulnerability details out of public reports.

See the [build instructions](BUILD.md) and [release history](CHANGELOG.md).

Original K8ator source is available under the [Mozilla Public License 2.0](LICENSE). Third-party components retain their respective licenses.

### License notice

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.

This notice covers original files in this repository. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies and source availability.
