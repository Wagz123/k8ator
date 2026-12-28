# K8ator Helm chart

**K8ator 0.2.1-beta.2** is still undergoing testing. Try it in your test cluster before using it with production workloads. Use the [matching release](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2). Install K8ator for a migration project and [remove it safely](#safe-removal) after verification and recovery decisions. Keep the chart and settings for the entire project.

K8ator uses Kubernetes and compatible storage drivers (CSI) for vendor-independent migration. Move data between compatible StorageClasses or manually provisioned PVs and PVCs in one Kubernetes cluster. Check the Kubernetes storage driver, mount and security policies at both ends. The limit is 200 source PVCs per plan in one app namespace.

A claim (PVC) is the named request for storage an app uses. Kubernetes connects it to a volume (PV) backed by a disk or shared folder. A StorageClass tells Kubernetes how to request new storage. A namespace groups Kubernetes objects such as the app and its claims.

[Install](#install) · [Images](#images) · [Helm values reference](#helm-values-reference) · [Safe removal](#safe-removal) · [Operator guide](https://k8ator.deduplicated.space/)

## Install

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

Save the adjusted list in `base.yaml` and use `-f base.yaml` instead of the single-namespace setting. Keep the controller namespace separate. Adding an app namespace to an explicit list requires a reviewed upgrade of the same release. Keep all existing names and other required settings. Avoid overlapping controllers.

### Retiring a watched namespace

**Keep the watch list current.** With explicit `watchNamespaces`, every listed app namespace must exist. Before retiring one, finish or recover active work across the release, resolve schedules and preserve the records. Review an upgrade that removes the retiring name and its policies while keeping the complete remaining list. An empty list with `quickstart: true` expands access across the cluster. If you need no migration access, plan inventory-only mode or retire the controller.

**If a listed namespace has already disappeared**, work in another namespace can pause. Preserve the current release, Job UID and journal. Check all remaining namespaces, access grants and run identities with the administrator. Do not recreate the namespace under the old name, resubmit the job or upgrade over active work as a routine fix. Agree on recovery first. Confirm the status and identity of the original Job before taking any further action.

In an earlier scoped preview, the controller endpoint returned HTTP 200 while inventory returned HTTP 502. An administrator removed only the vanished entry from `watchNamespaces`, `fileOwnerNamespaces` and `workloadPolicies`. The same Job resumed with the same claims. A separate naming check then refused the move. Review recovery for the actual installation before changing anything.

### StatefulSet permissions and earlier tests

An earlier preview passed two one-pass ext4 moves with two replicas each in explicit scope. They used a named StatefulSet policy, both retention settings at `Retain`, `fileOwnerNamespaces`, a dedicated tokenless `fileWorkerServiceAccount`, `stateStorageClass` and `verifySELinuxLabels: true`. The stopped StatefulSet was replaced. Only the StorageClass in the claim template changed in its specification. Both replicas read the expected data after requested restart. These settings do not authorize default Quickstart to scale a StatefulSet.

**Earlier online refusal.** In a scoped trial on the preceding build, K8ator mistook a staging name ending in `-0-new` for a numbered StatefulSet claim. It stopped before app shutdown or data writes. If review reports an unexpected member, compare every source, template and staging UID. Preserve both claims and stop. Never add the staging claim as a source, change retention or remove a claim to bypass the check. This build checks the complete claim name for a decimal ordinal suffix. It still counts explicit references and retained numbered claims. In a later scoped EKS test before Beta 2 packaging, two-stage moves between Ceph RBD disks and NFS shares passed in both directions using ordinary Unix permissions. After both finished, enabling SELinux label verification for the disk-only tests allowed a separate check of one-pass EBS gp3 to RBD and RBD to gp3. Both passed. The reverse move used replicas 7 and 8. All eight new Pods read the correct data after verification and a requested restart. This required the named policy and does not enable StatefulSet control in default Quickstart.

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

### Before the first copy

Identify all **apps or Pods that can change data on the volume**. A Pod runs one or more containers. Check background jobs, scheduled tasks and clients outside Kubernetes that use the same storage. A controller can start a replacement Pod after you stop one. Arrange with each owner to prevent restarts and new jobs during the final copy and checks. K8ator cannot block outside clients. A late change on the old volume can be missing from the new one.

Test a backup and agree on a recovery plan before moving data. Stop every app and client that can write before a one-pass copy. For an eligible two-stage copy the app can continue using the source during the first pass. Stop those apps and clients before the final synchronization and keep them stopped through verification. Confirm the new binding and data before restarting. The replacement claim keeps the name but gets a new unique identifier (UID).

## Images

The controller and core workers use `ghcr.io/wagz123/k8ator:0.2.1-beta.2`. SMB workers use `ghcr.io/wagz123/k8ator-smb:0.2.1-beta.2`. Both support Linux AMD64 and ARM64. The default pull policy is `IfNotPresent`.

- For a registry mirror, set `image.repository` and `image.smbRepository` without tags. Both use `image.tag`, which defaults to the chart app version.
- To pin by digest, use `image.digest` and `image.smbDigest` with the corresponding manifest digests, each starting with `sha256:`. Use multi-platform index digests for mixed architectures. Each digest takes precedence over the shared tag.
- For a restricted registry, pre-create read-only pull Secrets with identical names in the controller namespace and every namespace where workers can run. Set `image.pullSecrets` to the list of Secret names. Keep credentials out of Helm values.
- For offline use, import matching images into the Kubernetes runtime on every eligible node. Preserve the complete references or override them to match local names. Confirm that a test Pod using each exact reference starts on each intended node with pulling disabled. Transfer a verified chart archive and install from the local file.

```bash
helm install k8ator ./k8ator-0.2.1-beta.2.tgz -n k8ator-system \
  --create-namespace -f base.yaml --set image.pullPolicy=Never --wait
```

This offline example uses the explicit list in your reviewed base.yaml. Omit the file only for the broad Quickstart default after reviewing the risks. Use the same pull policy for lint and template.

## Optional settings

Use explicit namespace scope for SMB. The SMB coordinator is disabled by default. It needs an eligible Linux AMD64 node. Its full image reference is `smbCoordinator.image`, defaulting to `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.2`. Override it separately for a mirror or digest. Before enabling both `privateHandoffs` and `smbCoordinator.enabled`, provision a dedicated authorized ServiceAccount, an immutable Secret containing `site.json`, and an exclusive writable PVC in the release namespace. Set their names in `smbCoordinator.serviceAccount`, `smbCoordinator.siteSecret`, and `smbCoordinator.stateClaim`. Match the worker image references inside the site policy to the reviewed install. The chart does not create these external resources.

Leave `workloadPolicies` empty unless a named Deployment or StatefulSet needs explicit management. Review any manager configuration and reconcile Git-backed desired state independently. The chart refuses automatic Git updates. See [all defaults](values.yaml) for copy budgets, approved storage drivers and additional worker permissions.

## Helm values reference

This reference covers the public K8ator 0.2.1-beta.2 chart. Start with the [installation guide](https://k8ator.deduplicated.space/docs/helm/) or jump to [configuration recipes](https://k8ator.deduplicated.space/docs/helm-profiles/). An empty watch list enables cluster discovery. Review quickstart before installing. An empty string defers a choice or leaves a feature unconfigured as described below. Dotted names represent nested YAML keys.

Inspect the exact chart you are about to use. Verify the downloaded archive against the [release checksums](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.2) before proceeding. The examples use the scoped `base.yaml` above. Omit both `-f base.yaml` options to review Quickstart instead. A successful render verifies only part of the contract. Kubernetes admission, storage topology, service account access and actual worker mounts still need checking.

```bash
helm pull oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.2
helm show values ./k8ator-0.2.1-beta.2.tgz
helm template k8ator ./k8ator-0.2.1-beta.2.tgz -n k8ator-system \
  -f base.yaml --show-only templates/controller.yaml
helm template k8ator ./k8ator-0.2.1-beta.2.tgz -n k8ator-system \
  -f base.yaml --show-only templates/rbac.yaml
```

### Namespaces and operator access

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `watchNamespaces` | List of unique DNS labels, 1–63 characters each. Use existing trusted app namespaces. | A nonempty list limits migration to those namespaces and disables cluster discovery. Keep the controller namespace separate. | `[]` uses `quickstart` to choose the discovery mode. |
| `quickstart` | Boolean `true` or `false`. | With an empty namespace list, true enables migration in eligible current and future app namespaces. False gives read-only cluster inventory. An explicit namespace list takes precedence. | `true` |
| `confirmScopeChangeForRevision` | Integer of 2 or greater matching the intended Helm upgrade revision. | For upgrades into Quickstart or inventory only, confirm the exact revision Helm requests after resolving active work and reviewing the grants. Omit on later upgrades. | Unset. Required when entering either discovery mode from a different mode or when the previous Deployment is missing. |
| `operators` | List of objects with `kind` and `name`. | Grants console discovery and port forwarding in the release namespace. | `[]`. Supply access separately. |
| `operators[].kind` | Case-sensitive `User` or `Group`. | Selects the Kubernetes RBAC subject type. | Required per entry. |
| `operators[].name` | Nonempty Kubernetes principal string. Excludes `system:anonymous`, `system:authenticated`, `system:unauthenticated` and `system:serviceaccounts`. | Names the exact user or group. Avoid broad groups. | Required per entry. |
| `consoleUsers` | Unique lowercase DNS labels, 1–49 characters each, in a list. Each must match a direct `User` in `operators`. | Enables named console sign-in. Group membership alone cannot authorize a login. | `[]`. No in-browser login prompt. |

For an explicit list, use distinct DNS labels of 1–63 characters. Exclude the controller namespace, `default`, `kube-system`, `kube-node-lease` and `kube-public`. Use a dedicated namespace for the controller. Quickstart’s protected namespaces are a separate application policy.

Use a nonempty `watchNamespaces` list before enabling or populating any of these settings, including `privateHandoffs`, `smbCoordinator.enabled`, `workloadPolicies`, `fileOwnerNamespaces`, `rawDeviceOwnerNamespaces`, `fileWorkerServiceAccount`, `probeWorkerServiceAccount`, `verifySELinuxLabels`, `bulkVolumeInventory`, `cloneDrivers`, `parallelDrivers` and `sharedFilesystems`.

The console Role allows reading the controller Deployment, reading and watching Pods and opening Pod port forwards in the release namespace. Keep that namespace dedicated. With `consoleUsers` empty, anyone who can reach the open forward can use the dashboard. With named logins, each approved user can request a token for their own `k8ator-login-<name>` account. The controller needs permission to create TokenReviews. Named logins identify submissions but share one controller's operational scope.

### Registry references

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `image` | Mapping of repository, version and pull settings below. | Configures the core and SMB worker images. Each nested override changes only that setting. | Packaged settings below. |
| `image.repository` | Image repository string without tag or digest. | Selects the controller and general workers. | `ghcr.io/wagz123/k8ator` |
| `image.smbRepository` | Image repository string without tag or digest. | Selects the SMB worker image separately. | `ghcr.io/wagz123/k8ator-smb` |
| `image.tag` | Quoted string up to 128 characters. First character is a letter, digit or underscore. Remaining characters may also include dots and hyphens. | Selects the tag for both repositories unless that image has a digest. | `""` resolves to chart appVersion `0.2.1-beta.2`. |
| `image.digest` | Empty string or `sha256:` plus exactly 64 lowercase hexadecimal digits. | Pins the core image and overrides its tag. | `""`. Use the effective tag. |
| `image.smbDigest` | Empty string or `sha256:` plus exactly 64 lowercase hexadecimal digits. | Pins the SMB worker independently. Use its own digest. | `""`. Use the effective tag. |
| `image.pullPolicy` | `Always`, `IfNotPresent` or `Never`. | Controls registry lookup and cache use for the controller, coordinator and workers. With `Never`, preload each image on every eligible node. | `IfNotPresent` |
| `image.pullSecrets` | List of unique registry Secret names. Use lowercase DNS subdomains up to 253 characters. | References existing Secrets by name. Supply each Secret in every namespace in which the Pod may run. | `[]`. The chart adds no pull Secrets. |

Core and SMB worker images support Linux AMD64 and ARM64. For a mixed-architecture cluster, pin a verified multi-platform index covering the intended nodes or restrict deployment to compatible nodes. The optional SMB coordinator uses its own complete image reference and runs on Linux AMD64. A core or SMB worker digest does not pin that coordinator.

The controller passes pull settings to K8ator's own workload Pods. The SMB coordinator also needs matching references in its site policy. Account for its separate executor namespaces. Kubernetes resolves pull Secrets locally in each Pod's namespace. The chart does not provision or copy credentials. See [Kubernetes image handling](https://kubernetes.io/docs/concepts/containers/images/).

### Storage, placement and retries

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `cloneDrivers` | List of exact CSI driver names, for example `["disk.example.org"]`. | Approves temporary copies for qualified driver and class combinations. Validate live cloning, quota and cleanup first. | `[]`. No approved clone driver. |
| `parallelDrivers` | List of exact CSI driver names. | Approves parallel work on independent dynamic volumes. Enables CSINode reads. Clone approval is separate. | `[]`. No driver approval for parallelism. |
| `sharedFilesystems` | List of kernel filesystem names with 1–32 lowercase letters, digits, underscores or hyphens. See exclusions below. | Approves additional shared POSIX paths. Use kernel mount types, not class or driver names. | `[]`. No additional types. |
| `stateStorageClass` | StorageClass name string or `""`. Require filesystem support and immediate binding for SMB ledgers. | Selects run-state or resume-ledger storage. Configure it for classless destinations and Unix network moves. | `""`. Ordinary groups use the first filesystem target class or classless state. SMB ledger provisioning uses the cluster default if available. |
| `filesystemStartupRecovery` | `auto`, `true` or `false`. | Controls POSIX startup write permits. Auto tests admission, true requires the permit and false disables this mechanism. | `auto` |
| `bulkVolumeInventory` | Boolean `true` or `false`. | With explicit scope this enables PV listing for groups of 16 or more pairs. Quickstart grants the controller list access at install. For a Quickstart run, listing also needs separate approval. Run writes stay limited to named PVs. | `false` |
| `copyNode` | Kubernetes Node name string or `""`. | Places eligible workers on a common node. Verify topology and capacity. Fixed placement can restrict recovery. | `""`. No chart-selected node. |
| `parallelCopies` | `auto` or integer 1–200 pairs. Fixed values above 1 require `copyNode`. | Limits active pairs in one plan. Use 1 to serialize. Dashboard and placement limits can lower the actual count. | `auto`. Computed from placement, capacity and pressure. |

#### Filesystem startup behavior

With `auto`, K8ator submits an admission dry run for a worker with a read-only downward API volume. A 403 or 422 response can trigger a separate check of an ordinary worker. The ordinary worker must pass its own checks. An API outage, an unsafe mutation or a second refusal blocks the action. Set `true` if your policy requires the permit and should block on refusal. Set `false` to skip this optional startup mechanism.

The worker must receive its own write approval. A pending worker that never started can be eligible for bounded replacement after identity and attachment checks. This option does not authorize replaying an arbitrary interrupted write. Preserve both copies and consult [recovery](https://k8ator.deduplicated.space/docs/recovery/) when a run stops.

#### Shared filesystems

Do not add built-in or unsupported types to `sharedFilesystems`. The runtime rejects `ext4`, `xfs`, `nfs`, `nfs4`, `cifs`, `smb`, `smb3`, `overlay`, `tmpfs` and `fuse` in this list. Additional approved kernel mounts require Linux ACL support on both sides, whole volumes, checked root identities and controls that prevent other apps and clients from changing the files. A list entry alone does not enable native NFSv4 ACLs or Windows security descriptors.

### Controller-wide admission limits

The optional `copyBudget` object defaults to `{}`. Without it the controller still adapts to node capacity, API latency and storage progress. A budget limits admission across participating plans under this controller. Separate controllers and standalone workers can consume additional resources.

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `copyBudget` | Object with only `maxCopies`, `maxSwitches` and `businessHours` as optional keys. | Shares admission limits across this controller's plans. | `{}`. No extra budget cap. |
| `copyBudget.maxCopies` | Integer 1–100000 active copy pairs. | Caps simultaneous copies across plans. Smaller capacity and plan limits still apply. | Absent. No configured all-day copy ceiling. |
| `copyBudget.maxSwitches` | Integer 1–100000 concurrent switches. | Caps claim switches across plans. Eligible raw groups also use slots for independent checks. | Absent. No configured shared switch ceiling. |
| `copyBudget.businessHours` | Object containing exactly the four fields below. | Applies a time-dependent copy ceiling. Does not change the switch ceiling. | Absent. No time-based cap. |
| `copyBudget.businessHours.days` | Nonempty list of unique ISO weekday integers, Monday `1` through Sunday `7`. | Sets the UTC start days. Overnight intervals belong to the start day. | Required with `businessHours`. |
| `copyBudget.businessHours.startUTC` | Quoted 24-hour UTC string `"HH:MM"`, `"00:00"`–`"23:59"`. | Includes the specified starting minute. | Required with `businessHours`. |
| `copyBudget.businessHours.endUTC` | Quoted 24-hour UTC string `"HH:MM"`, distinct from `startUTC`. | Excludes this ending minute. An earlier time crosses midnight. | Required with `businessHours`. |
| `copyBudget.businessHours.maxCopies` | Integer 1–100000 active pairs. | Limits new copy admissions inside the interval. The smaller configured ceiling wins. | Required with `businessHours`. |

A limit changes new admissions. Running helpers can finish and a partially switched claim must be reconciled. A ceiling of 1 for switches does not ensure that only one application stops at a time. An eligible group switches at most eight names concurrently. Storage and API pressure can lower the effective number. To prevent new work entirely, coordinate submissions and schedules with the operator. Zero is not a valid budget.

### Worker identities and metadata

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `fileOwnerNamespaces` | List of names in `watchNamespaces`. | Approves owner-preserving file workers running as UID 0 only in these trusted namespaces. | `[]`. No namespace authorized. |
| `fileWorkerServiceAccount` | Existing dedicated DNS label up to 63 characters or `""`. A name requires approved file owner namespaces. | Selects a tokenless file worker identity. The chart does not create or authorize it. | `""`. No dedicated file account selected. |
| `probeWorkerServiceAccount` | Existing dedicated DNS label up to 63 characters or `""`. Must differ from the file account when set. | Selects a tokenless non-root account for probes, placement and applicable raw helpers. | `""`. No dedicated probe account selected. |
| `rawDeviceOwnerNamespaces` | Unique list of names in `watchNamespaces`. | Creates a tokenless `k8ator-device-owner` account without role grants in each listed namespace. Allows eligible raw workers to open root-owned devices as UID 0. | `[]`. No raw owner exception. |
| `verifySELinuxLabels` | Boolean `true` or `false`. Enabling requires `fileWorkerServiceAccount`. | Checks uniform visible inode labels for eligible ext4 or XFS moves. Does not set labels. Incompatible with the Unix network path. | `false` |

Use different DNS labels up to 63 characters for the probe and file accounts. Neither can be `default`. Keep `k8ator-device-owner` separate when raw ownership is enabled. The file and probe accounts and their admission rules are site responsibilities. An approved account does not guarantee that the worker can read or reproduce every inode. Test data access independently.

**Can a worker run?** Controller permissions let K8ator request a Pod. The app namespace’s admission policy decides whether to accept its account, Linux user ID (UID) and capabilities. A Quickstart approval cannot override policy. A dry run cannot test a mount.

- With `fileOwnerNamespaces`, `fileWorkerServiceAccount` selects the owner-preserving workers. The read-only verifier runs as UID 0 with `DAC_OVERRIDE`. The copy container runs as UID 0 with the same capability plus `CHOWN`, `FOWNER` and `FSETID` to restore ownership and modes. The optional `state-access` initializer uses UID 0 with `CHOWN`, `DAC_OVERRIDE` and `FOWNER` on scratch storage.
- `probeWorkerServiceAccount` selects non-root probes, placement and ordinary raw workers. A raw probe normally reads one device as UID 65532 with all capabilities dropped, `RuntimeDefault` seccomp and no `fsGroup`. Check actual device access before copying. A supplemental group must already have the required permissions. The scoped `rawDeviceOwnerNamespaces` exception uses its own account.
- Keep SMB driver mount privileges, share credentials and the non-root coordinator’s `smbCoordinator.serviceAccount` API rights separate from these tokenless workers.

A refusal can leave no Pod. Check the request error and Job events for missing API rights or a security rule. For an admitted Pod, inspect `FailedMount` in events or `Permission denied` in the running worker’s logs. Check the driver or the file and device permissions respectively. Stop if the required worker cannot run under site policy.

### Workload owners and reconcilers

`workloadPolicies` defaults to `[]`. Each entry authorizes one named workload in a watched namespace. Use one migration per managed workload. Repeated entries for the same workload are ambiguous. See [policy examples](https://k8ator.deduplicated.space/docs/helm-profiles/).

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `workloadPolicies` | List of objects, one per approved workload. | Authorizes specific workload or manager changes. Repeated entries for one owner are ambiguous. | `[]`. No policy entries. |
| `workloadPolicies[].namespace` | Name from `watchNamespaces`. | Identifies the namespace shared by the workload and its manager. | Required per entry. |
| `workloadPolicies[].kind` | `Deployment` or `StatefulSet`. | Selects the workload type. StatefulSet policy grants additional template replacement permissions. | Required per entry. |
| `workloadPolicies[].name` | Exact workload name, a DNS subdomain up to 253 characters with labels up to 63 characters. | Scopes the operation to the intended workload. | Required per entry. |
| `workloadPolicies[].manager` | Object describing a supported manager. | Authorizes the named reconciler. Coordinate external repositories separately. | Absent. No manager authorized by this entry. |
| `workloadPolicies[].manager.kind` | `HelmRelease` or a compatible alphanumeric custom kind. `Application` and `Kustomization` are rejected. | Chooses the manager API profile. | Required with `manager`. |
| `workloadPolicies[].manager.name` | Exact resource name, a DNS subdomain up to 253 characters with labels up to 63 characters. | Scopes additional read and patch rights to this manager. | Required with `manager`. |
| `workloadPolicies[].manager.classPath` | Dotted path under `spec`. Segments contain letters, digits, underscores or hyphens. Exclude roots `suspend` and `paused`. HelmRelease requires `values.` followed by the path. | Identifies an existing storage class field. Omit the `spec.` prefix. | Required with `manager`. |
| `workloadPolicies[].manager.group` | Dotted DNS API group outside reserved groups. No `.k8s.io` suffix for custom groups. | Identifies the API group for a custom manager. | Required for custom managers. HelmRelease uses `helm.toolkit.fluxcd.io`. |
| `workloadPolicies[].manager.version` | Served API version such as `v1`, `v1alpha1` or `v2beta3`. Use digits after `v` and after an optional `alpha` or `beta`. | Selects the served manager API version. | Required for custom managers. HelmRelease uses `v2`. |
| `workloadPolicies[].manager.plural` | Lowercase plural, at least two characters, starting with a letter and continuing with letters or digits. | Names the API resource for manager RBAC and requests. | Required for custom managers. HelmRelease uses `helmreleases`. |

For HelmRelease, K8ator uses `helm.toolkit.fluxcd.io/v2` and the `helmreleases` resource. Custom managers must support the expected pause and observed-generation behavior. No path in this chart grants Git repository access. Resolve external reconciliation outside K8ator.

### SMB coordination

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `privateHandoffs` | Boolean `true` or `false`. | Creates the handoff queue ConfigMap and scoped Role and RoleBinding. A queue alone cannot move a share. | `false` |
| `smbCoordinator` | Mapping of the fields below. | Configures the optional coordinator, separate from the SMB worker. | Packaged settings below, disabled. |
| `smbCoordinator.enabled` | Boolean `true` or `false`. Requires `privateHandoffs: true` when enabled. | Deploys one Linux AMD64 coordinator replica. | `false` |
| `smbCoordinator.image` | Nonempty image reference string with approved tag or digest. | Chooses the coordinator independently of `image.tag` and worker digests. | `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.2` |
| `smbCoordinator.serviceAccount` | Existing dedicated ServiceAccount name in the release namespace. Exclude `default` and `k8ator-controller`. | Supplies the separately authorized coordinator identity. | `""`. Required when enabled. |
| `smbCoordinator.siteSecret` | Name of an existing immutable Secret in the release namespace. | Supplies the `site.json` policy. Enter only the resource name. | `""`. Required when enabled. |
| `smbCoordinator.stateClaim` | Name of an existing dedicated writable PVC in the release namespace. | Persists private state. The non-root coordinator must create and reopen a mode `0700` directory. | `""`. Required when enabled. |

This workflow assumes that the selected application in this cluster is the only application that can change the data. The administrator must exclude direct clients and other clusters. Worker and verifier identities are separate from storage administration accounts. Verify controller, executor, storage and network access before submitting an action.

### Removed and unsupported settings

Start upgrades with reviewed values. Omit former node helper options such as `mountRecoveryIntervalSeconds`, `mountRecoveryNodes`, `mountRecoveryMonitor`, `mountRecoveryStandby`, `nvmeNamespaceRescan` and `kubeletRootDir`. Remove `applicationMountRecovery` as well. Do not supply `lab.clusterAdmin` or `git` in a workload policy. The controller does not administer hosts, storage servers or source repositories. Retire older components separately after their runs have finished.

The chart's JSON schema validates the budget structure. Templates check additional dependencies and the runtime checks storage and workload policies. Unknown top-level keys can remain unused. Verify changes by inspecting both the rendered objects and a disposable run.

## Upgrades and removal

Finish or recover all active runs before upgrading or uninstalling. Save the original worker image references and retain the images for recovery. Review the full values and permissions with the release owner. Repeat the preview with the intended archive and all values files. For an existing release, use [the upgrade steps](https://k8ator.deduplicated.space/docs/helm/) instead of running the first install again. Preserve the full watch list when upgrading an existing scoped installation. Dropping it can expand access across the cluster. A live upgrade into a different discovery mode can require `confirmScopeChangeForRevision`. Review the requested revision and permissions before supplying that value for one upgrade only. Offline rendering cannot inspect the previous live Deployment. Helm rollback does not reverse a storage migration.

## Safe removal

1. Cancel future schedules and check all namespaces with migrations or scheduled work, including newly discovered ones. Finish or recover active runs, including SMB handoffs and verification. Do not uninstall during a paused transfer or leave a stopped application waiting for a cutover.
2. Confirm that application Pods are healthy, the expected claims are bound, and application reads and writes work. Resume any paused reconciliation and verify that the desired state matches the new storage. Decide whether to accept or roll back each move before removing recovery tools.
3. Save the release manifest securely for comparison. Retain the original image references, journals, backups, retained volumes and access required by your recovery plan. Stop the port forward. If GitOps manages this release, change its desired state to avoid reinstalling it.
4. Confirm the context, then remove only the Helm release. The following commands assume the example release and controller namespace. In the last application check, replace `YOUR_NAMESPACE` with each actual namespace recorded for your runs. Confirm the names with `kubectl get pvc -A` before removal.

```bash
kubectl config current-context
umask 077
helm get manifest k8ator -n k8ator-system > k8ator-installed.yaml
helm uninstall k8ator -n k8ator-system --wait
kubectl get deployment,serviceaccount,role,rolebinding -n k8ator-system
kubectl get pods,jobs,pvc,configmaps,role,rolebinding -n YOUR_NAMESPACE
kubectl get clusterrole,clusterrolebinding,pv
```

Compare the results with your saved manifest and run records. Helm removes the chart-managed controller, accounts and role bindings, including chart-managed cluster RBAC. It also removes optional chart resources such as the coordinator Deployment when installed. Uninstalling does not undo a migration.

The namespace created with `--create-namespace` remains. Application claims, external Secrets, pre-existing identities and the administrator-provisioned coordinator state PVC are outside the release. Run-created objects such as journals, Jobs, temporary claims, access grants and retained PVs may also remain. Review each by owner and purpose before cleanup. Deleting a claim can destroy backing storage. Never bulk-delete watched namespaces or use label-wide deletion as an uninstall procedure.

Report reproducible problems through [GitHub Issues](https://github.com/Wagz123/k8ator/issues). Remove sensitive information from reports and logs.
