# K8ator Helm chart

**K8ator 0.2.1-beta.1 is still in testing.** Use disposable data in an isolated cluster. Use the [matching release](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.1). Install K8ator for a migration project and [remove it safely](#safe-removal) after verification and recovery decisions. Keep the chart and settings for the entire project.

A claim (PVC) is the named request for storage an app uses. Kubernetes connects it to a volume (PV) backed by a disk or shared folder. A StorageClass tells Kubernetes how to request new storage. A namespace groups Kubernetes objects such as the app and its claims.

[Install](#install) · [Images](#images) · [Helm values reference](#helm-values-reference) · [Safe removal](#safe-removal) · [Operator guide](https://k8ator.deduplicated.space/)

## Install

**Install once for the cluster.** A cluster administrator can use one Helm command. With the defaults, K8ator discovers current and future application namespaces automatically. Each migration plan stays in one namespace. When an app adds a claim, refresh **Inventory** to see it. New namespaces need no Helm upgrade, permissions change or separate K8ator installation.

> **Check who you trust first.** The default gives the controller broad Kubernetes permissions across the cluster. It can change workloads, create and delete Pods and claims, update volumes and grant access for a run. K8ator treats protected namespaces as read-only in the application. Kubernetes role-based access control (RBAC) does **not** enforce those exclusions. Anyone who can operate the console shares the controller’s authority. Restrict access to the controller namespace and the port forward. For a shared cluster or limited access, [choose a narrower mode](#choose-access-before-installing) before installing.

Use an isolated test cluster, a trusted workstation, Helm with OCI support and `kubectl`. Check `kubectl config current-context` and `helm list -A` before proceeding. Stop if the cluster is wrong, an installation already manages these apps or the permissions are unsuitable. For a **fresh installation** with the defaults, run once.

```bash
helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.1 -n k8ator-system --create-namespace
```

Helm installs the temporary controller in `k8ator-system` and starts the Deployment. Wait for the controller Pod to become Ready. Check with `kubectl -n k8ator-system get pods`. If installation fails, inspect `helm status k8ator -n k8ator-system` and the controller Pod events. Do not reinstall over a failure. With permission to forward the port, use your existing administrator login. No values file or new operator account is required.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deploy/k8ator-controller 18082:8080
```

Leave the terminal open. When it prints `Forwarding from 127.0.0.1:18082`, open <http://127.0.0.1:18082/> on this computer. Keep this connection private. The default console has no separate login prompt.

1. Run `kubectl get pvc -A` in another terminal. Find your app’s storage claim (PVC) and read **NAMESPACE** and **NAME** on the same row. Use your actual names. Stop if the claim is unfamiliar or its status is not `Bound`.
2. In **Inventory**, find that namespace and claim. Open the claim to check the volume and access. Read-only claims omit workload details even when an app uses them. Stop on **Read-only**, **Need review**, unexpected permissions or a changed identity. New eligible app namespaces appear on refresh.
3. Select that one claim and choose **Plan migration (1)**. Set **Destination type** to **StorageClass**. Choose an approved **Target StorageClass** and an unused **Staging PVC** name. Stop if you cannot confirm the destination.
4. Choose **Review 1 PVC**. Check the app, source and destination. **Stop at review.** This preview leaves the data in place. Do not approve, provision, schedule or start a move during this exercise. Press Ctrl+C in the forwarding terminal to disconnect. The installation remains in the cluster.

[Illustrated Quickstart](https://k8ator.deduplicated.space/docs/quickstart/) · [Check your storage](https://k8ator.deduplicated.space/docs/requirements/) · [Safe removal](https://k8ator.deduplicated.space/docs/retirement/)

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

Identify all **apps or Pods that can change data on the volume**. These are called **writers**. A Pod runs one or more containers. Check background jobs, scheduled tasks and clients outside Kubernetes that use the same storage. A controller can start a replacement Pod after you stop one. Arrange with each owner to prevent restarts and new jobs during the final copy and checks. K8ator cannot block outside clients. A late change on the old volume can be missing from the new one.

Test a backup and agree on a recovery plan before moving data. Stop every app and client that can write before a one-pass copy. For an eligible two-stage copy the app can continue using the source during the first pass. Stop those apps and clients before the final synchronization and keep them stopped through verification. Confirm the new binding and data before restarting. The replacement claim keeps the name but gets a new unique identifier (UID).

## Images

The controller and core workers use `ghcr.io/wagz123/k8ator:0.2.1-beta.1`. SMB workers use `ghcr.io/wagz123/k8ator-smb:0.2.1-beta.1`. Both support Linux AMD64 and ARM64. The default pull policy is `IfNotPresent`.

- For a registry mirror, set `image.repository` and `image.smbRepository` without tags. Both use `image.tag`, which defaults to the chart app version.
- To pin by digest, use `image.digest` and `image.smbDigest` with the corresponding manifest digests, each starting with `sha256:`. Use multi-platform index digests for mixed architectures. Each digest takes precedence over the shared tag.
- For a restricted registry, pre-create read-only pull Secrets with identical names in the controller namespace and every namespace where workers can run. Set `image.pullSecrets` to the list of Secret names. Keep credentials out of Helm values.
- For offline use, import matching images into the Kubernetes runtime on every eligible node. Preserve the complete references or override them to match local names. Confirm that a test Pod using each exact reference starts on each intended node with pulling disabled. Transfer a verified chart archive and install from the local file.

```bash
helm install k8ator ./k8ator-0.2.1-beta.1.tgz -n k8ator-system \
  --create-namespace -f base.yaml --set image.pullPolicy=Never --wait
```

This offline example uses the explicit list in your reviewed base.yaml. Omit the file only for the broad Quickstart default after reviewing the risks. Use the same pull policy for lint and template.

## Optional settings

Use explicit namespace scope for SMB. The SMB coordinator is disabled by default. It needs an eligible Linux AMD64 node. Its full image reference is `smbCoordinator.image`, defaulting to `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.1`. Override it separately for a mirror or digest. Before enabling both `privateHandoffs` and `smbCoordinator.enabled`, provision a dedicated authorized ServiceAccount, an immutable Secret containing `site.json`, and an exclusive writable PVC in the release namespace. Set their names in `smbCoordinator.serviceAccount`, `smbCoordinator.siteSecret`, and `smbCoordinator.stateClaim`. Match the worker image references inside the site policy to the reviewed install. The chart does not create these external resources.

Leave `workloadPolicies` empty unless a named Deployment or StatefulSet needs explicit management. Review any manager configuration and reconcile Git-backed desired state independently. The chart refuses automatic Git updates. See [all defaults](values.yaml) for copy budgets, approved storage drivers and additional worker permissions.

## Helm values reference

This reference covers the public K8ator 0.2.1-beta.1 chart. Start with the [installation guide](https://k8ator.deduplicated.space/docs/helm/) or jump to [configuration recipes](https://k8ator.deduplicated.space/docs/helm-profiles/). An empty watch list enables cluster discovery. Review quickstart before installing. An empty string defers a choice or leaves a feature unconfigured as described below. Dotted names represent nested YAML keys.

Inspect the exact chart you are about to use. Verify the downloaded archive against the [release checksums](https://github.com/Wagz123/k8ator/releases/tag/v0.2.1-beta.1) before proceeding. The examples use the scoped `base.yaml` above. Omit both `-f base.yaml` options to review Quickstart instead. A successful render verifies only part of the contract. Kubernetes admission, storage topology, service account access and actual worker mounts still need checking.

```bash
helm pull oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.1
helm show values ./k8ator-0.2.1-beta.1.tgz
helm template k8ator ./k8ator-0.2.1-beta.1.tgz -n k8ator-system \
  -f base.yaml --show-only templates/controller.yaml
helm template k8ator ./k8ator-0.2.1-beta.1.tgz -n k8ator-system \
  -f base.yaml --show-only templates/rbac.yaml
```

### Namespaces and operator access

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `watchNamespaces` | List of distinct existing trusted app namespace names. | A nonempty list restricts the controller to the listed namespaces and overrides Quickstart. Use explicit scope for optional elevated worker policies, extra driver approvals, private handoffs, SMB coordination and bulk volume inventory. | `[]` uses `quickstart` to choose the discovery mode. |
| `quickstart` | Boolean `true` or `false`. | With an empty namespace list, true enables migration for eligible apps in current and future namespaces. False gives read-only cluster inventory. | `true` |
| `confirmScopeChangeForRevision` | Integer matching the intended Helm revision when a live upgrade requires confirmation. | Confirm an intentional change into a different discovery mode after reviewing permissions and resolving active work. Keep it out of saved values. | Absent. A guarded mode change stops for review. |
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
| `image.tag` | Quoted string up to 128 characters. First character is a letter, digit or underscore. Remaining characters may also include dots and hyphens. | Selects the tag for both repositories unless that image has a digest. | `""` resolves to chart appVersion `0.2.1-beta.1`. |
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
| `bulkVolumeInventory` | Boolean `true` or `false`. | Grants cluster-wide PV listing for fresh inventory on groups of at least 16 pairs. Writes remain name-scoped. | `false` |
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
| `smbCoordinator.image` | Nonempty image reference string with approved tag or digest. | Chooses the coordinator independently of `image.tag` and worker digests. | `ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.1` |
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
