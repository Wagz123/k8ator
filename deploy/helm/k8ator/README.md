# K8ator Helm chart

**K8ator 0.2.0 Beta 1 is still in testing.** Use disposable data in an isolated cluster. Install K8ator for a migration project and [remove it safely](#safe-removal) after verification and recovery decisions. Keep the chart and settings for the entire project.

A claim (PVC) is the named request for storage an app uses. Kubernetes connects it to a volume (PV) backed by a disk or shared folder. A StorageClass tells Kubernetes how to request new storage. A namespace groups Kubernetes objects such as the app and its claims.

[Quickstart](#quickstart-for-an-administrator) · [Install](#install) · [Images](#images) · [Helm values reference](#helm-values-reference) · [Safe removal](#safe-removal) · [Operator guide](https://k8ator.deduplicated.space/)

## Quickstart for an administrator

Try a read-only plan preview with K8ator 0.2.0 Beta 1. Use disposable data, a trusted workstation, Helm with OCI support and `kubectl`. Run `kubectl config current-context` and confirm the intended test cluster first. You need permission to install the chart and forward the controller port.

**Find your app's namespace.** Run `kubectl get pvc -A`. Find a storage claim (PVC) your app uses with status `Bound`. Read the **NAMESPACE** column on that row. Stop if you cannot identify it.

**The names `ledger` and `invoices` are made-up examples of application namespaces.** Neither is a K8ator component or a custom resource definition (CRD). Do not create them for this guide. Replace every `ledger` in commands and YAML with your actual namespace. If you add a second namespace, replace `invoices` with its real name too. Keep `k8ator-system` separate for the controller.

**Install once.** Already have K8ator? Skip the install command and [add namespaces to the same release](https://k8ator.deduplicated.space/docs/helm/#8-change-values-or-upgrade) with an upgrade that keeps the full list and other settings. One controller can watch many trusted app namespaces. Each plan uses one.

The preview does not move data. Installing the controller grants it permission to change storage and workloads. Use only a trusted application namespace and review the permissions below before installing.

```bash
helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version 0.2.0 --namespace k8ator-system --create-namespace --set 'watchNamespaces[0]=ledger' --wait
```

This installs the temporary controller in `k8ator-system`. Your app stays in its own existing namespace. Your administrator access is enough. No values file, extra login or `operators` entry is needed.

Once Helm reports success, keep this second command running on your workstation.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deployment/k8ator-controller 18082:8080
```

Open <http://127.0.0.1:18082/> on the same machine. Keep this private. Anyone who can reach this connection can operate the controller.

In **Inventory**, select one known source PVC and choose **Plan migration (1)**. Set **Destination type** to **StorageClass**, choose an approved **Target StorageClass** and enter an unused staging name. Choose **Review 1 PVC**. **Stop at review.** Check the source, destination and app. Do not approve, provision, schedule or start anything in this exercise. Press Ctrl+C to close the connection. The installation stays in the cluster.

[Illustrated Quickstart](https://k8ator.deduplicated.space/docs/quickstart/) · [Restricted operator access](https://k8ator.deduplicated.space/docs/helm/) · [Safe removal](https://k8ator.deduplicated.space/docs/retirement/)

## Install

**Alternative first install with a values file.** Use this path if you want to review a local package or name a dashboard operator. If you used the Quickstart, skip this installation. To change an existing release, use the [upgrade guide](https://k8ator.deduplicated.space/docs/helm/#8-change-values-or-upgrade).

### 1. Check the cluster and the people who need access

Use a trusted workstation with Bash, Helm 3 with OCI registry support or Helm 4, a compatible `kubectl` and GNU `sha256sum`. Use a new private working directory. Keep the same directory throughout. You need access to GitHub Container Registry (GHCR) to download the chart, and the cluster needs to pull the images. For an isolated network, see [offline installation](https://k8ator.deduplicated.space/docs/disconnected/).

A Helm **chart** is the installation package. A **release** is one installation of it. Run `kubectl get pvc -A`. Find your app’s Bound claim and read its **NAMESPACE** column. The sample names `ledger` and `invoices` stand for existing app namespaces. Replace them throughout the examples.

This example installs one release named `k8ator` in a dedicated namespace called `k8ator-system`. Its controller coordinates migrations in `ledger`, an **existing** namespace containing a disposable app and its storage. Your app stays there. Replace `ledger` throughout with your test namespace. Check with the cluster owner that no other controller manages it.

As the installer, check where commands will run. Stop if the context points at the wrong cluster or if you cannot confirm the namespace and storage.

```bash
kubectl config current-context
kubectl auth whoami
helm version --short
kubectl get namespace ledger
kubectl -n ledger get pvc
kubectl get storageclass
kubectl get nodes -L kubernetes.io/os,kubernetes.io/arch
helm list -A --all --filter '^k8ator$'
```

Look for an Active namespace, a familiar Bound claim and a Ready Linux node (AMD64 or ARM64 for the core image). Identify a compatible destination class or arrange dedicated manual storage. If a release already exists, check its configuration with its owner before continuing.

### 2. Choose the dashboard operator

The installer needs permission to create the release and grant its roles. The **operator** is the person opening the dashboard. For a first test, one trusted administrator can do both jobs with the same login. If you split the roles, the installer runs steps 3 and 4 and the operator runs step 5. Have the operator run these commands with their own Kubernetes login on the same cluster.

```bash
kubectl config current-context
kubectl auth whoami
```

Copy the exact **Username** from the output. If the command is unavailable, ask the cluster administrator for the authenticated username. A local context nickname can be different. Never copy a password, token or kubeconfig into the file.

As the installer, save this as `base.yaml`. Replace `storage-admin` with that username, keeping the quotes. Use spaces for indentation. Each dash starts a list entry.

```yaml
watchNamespaces:
  - ledger
operators:
  - kind: User
    name: "storage-admin"
```

To include another existing namespace such as `invoices`, add `- invoices` on the next line with the same indentation as `- ledger`. Use one controller for both only if the same operators may manage both. Keep system namespaces and `k8ator-system` off the list. Never let two controllers manage the same namespace.

For optional overrides, save a separate `site.yaml` and use `-f base.yaml -f site.yaml` in that order for every lint, template, install and upgrade. Later lists replace earlier lists, so repeat the complete list if you change it. The first installation below needs only `base.yaml`.

### 3. Check the package and permissions

Download the exact Beta 1 chart. Compare the archive to the [signed release checksums](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0). Stop unless the checksum command prints `k8ator-0.2.0.tgz: OK`.

```bash
umask 077
helm pull oci://ghcr.io/wagz123/charts/k8ator --version 0.2.0
echo '109974958d1cf577b25a906a660a2cb71961cf547d3677e9ffb36481e177c04c  k8ator-0.2.0.tgz' | sha256sum -c -
```

Check the settings and preview the Kubernetes objects without installing them. Stop on any lint or render error.

```bash
helm lint ./k8ator-0.2.0.tgz --strict -n k8ator-system -f base.yaml
helm template k8ator ./k8ator-0.2.0.tgz -n k8ator-system -f base.yaml > review.yaml
```

Open `review.yaml` privately. Check each namespace, image and permission. Kubernetes uses role-based access control (RBAC). A Role lists allowed actions in a namespace. A binding assigns those actions to an identity. The chart creates the following grants.

- The controller runs as the `k8ator-controller` ServiceAccount. In each watched namespace it can create Pods and Jobs, change claims and scale applications.
- A ClusterRole grants access beyond those namespaces, including permission to update persistent volumes and create roles and bindings for individual runs.
- The `k8ator-console` Role lets the named operator find the controller and open a connection. Through the dashboard the operator can use the controller’s power across **all** watched namespaces.

Have an authorized administrator review these grants. Keep the normal chart permissions. Do not grant cluster-admin to solve an access error. A successful preview cannot prove that the cluster will admit the Pods or mount the storage.

### 4. Install and check the result

Once approved, use the same file and archive. `--create-namespace` creates the controller namespace if needed. It does not create the watched namespaces. Installing the controller does not start a migration.

```bash
helm install k8ator ./k8ator-0.2.0.tgz -n k8ator-system \
  --create-namespace -f base.yaml --wait --timeout 5m
helm status k8ator -n k8ator-system
kubectl -n k8ator-system rollout status deployment/k8ator-controller --timeout=2m
kubectl -n k8ator-system get pods
```

Look for `deployed`, a successful rollout and a Running controller Pod with all containers ready. If a command fails, check the release before retrying. A timeout can leave resources installed.

### 5. Open the dashboard and inspect one claim

As the **operator**, confirm the cluster and identity again. Each permission check should return `yes`.

```bash
kubectl config current-context
kubectl auth whoami
kubectl -n k8ator-system auth can-i get deployment/k8ator-controller
kubectl -n k8ator-system auth can-i list pods
kubectl -n k8ator-system auth can-i create pods --subresource=portforward
```

Open a temporary connection from your workstation to the controller. Leave the terminal open.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deployment/k8ator-controller 18082:8080
```

Open [http://127.0.0.1:18082/](http://127.0.0.1:18082/) on the same machine. By default anyone who can reach this connection can operate the dashboard. Never expose it to the network. In **Inventory**, find the expected namespace and compare a claim name and volume with the installer’s `kubectl get pvc` output. Stop here for an installation check. Press **Ctrl+C** to close the connection. Closing it does not cancel a running migration.

### Troubleshoot the first installation

| What you see | What to check |
| --- | --- |
| Chart pull fails or checksum differs | Confirm GHCR connectivity, the exact version and the download directory. Stop on a mismatch. |
| Helm reports Forbidden or a name already in use | Confirm installer permissions and run `helm status k8ator -n k8ator-system`. Ask the release owner before changing anything. |
| Controller stays Pending or shows ImagePullBackOff | Run `kubectl -n k8ator-system describe pods`. Read Events for scheduling, policy or image download errors. Check node architecture and registry access. |
| Permission check says no | Compare the operator’s exact username and cluster with the reviewed binding. Ask the installer to correct the values. |
| Local port is busy | Change only the local number to `18083:8080` and browse to port 18083. Keep the address on loopback. |
| Inventory looks wrong | Clear filters and check the cluster, watched namespaces and controller permissions. Do not start a copy until the expected claim and volume match. |

Keep logs, identities and rendered files private. For your first disposable exercise, follow the [dashboard walkthrough](https://k8ator.deduplicated.space/docs/walkthrough/).

### Before the first copy

Identify all **apps or Pods that can change data on the volume**. These are called **writers**. A Pod runs one or more containers. Check background jobs, scheduled tasks and clients outside Kubernetes that use the same storage. A controller can start a replacement Pod after you stop one. Arrange with each owner to prevent restarts and new jobs during the final copy and checks. K8ator cannot block outside clients. A late change on the old volume can be missing from the new one.

Test a backup and agree on a recovery plan before moving data. Stop all writers before a one-pass copy. For an eligible two-stage copy the app can continue using the source during the first pass. Stop writers before the final synchronization and keep them stopped through verification. Confirm the new binding and data before restarting. The replacement claim keeps the name but gets a new unique identifier (UID).

## Images

The controller and core workers use `ghcr.io/wagz123/k8ator:0.2.0`. SMB workers use `ghcr.io/wagz123/k8ator-smb:0.2.0`. Both support Linux AMD64 and ARM64. The default pull policy is `IfNotPresent`.

- For a registry mirror, set `image.repository` and `image.smbRepository` without tags. Both use `image.tag`, which defaults to the chart app version.
- To pin by digest, use `image.digest` and `image.smbDigest` with the corresponding manifest digests, each starting with `sha256:`. Use multi-platform index digests for mixed architectures. Each digest takes precedence over the shared tag.
- For a restricted registry, pre-create read-only pull Secrets with identical names in the controller namespace and every namespace where workers can run. Set `image.pullSecrets` to the list of Secret names. Keep credentials out of Helm values.
- For offline use, import matching images into the Kubernetes runtime on every eligible node. Preserve the complete references or override them to match local names. Confirm that a test Pod using each exact reference starts on each intended node with pulling disabled. Transfer a verified chart archive and install from the local file.

```bash
helm install k8ator ./k8ator-0.2.0.tgz -n k8ator-system \
  --create-namespace -f base.yaml --set image.pullPolicy=Never --wait
```

Use the same pull policy for lint and template when previewing this offline installation.

## Optional settings

The SMB coordinator is disabled by default. It needs an eligible Linux AMD64 node. Its full image reference is `smbCoordinator.image`, defaulting to `ghcr.io/wagz123/k8ator-coordinator:0.2.0`. Override it separately for a mirror or digest. Before enabling both `privateHandoffs` and `smbCoordinator.enabled`, provision a dedicated authorized ServiceAccount, an immutable Secret containing `site.json`, and an exclusive writable PVC in the release namespace. Set their names in `smbCoordinator.serviceAccount`, `smbCoordinator.siteSecret`, and `smbCoordinator.stateClaim`. Match the worker image references inside the site policy to the reviewed install. The chart does not create these external resources.

Leave `workloadPolicies` empty unless a named Deployment or StatefulSet needs explicit management. Review any manager configuration and reconcile Git-backed desired state independently. The chart refuses automatic Git updates. See [all defaults](values.yaml) for copy budgets, approved storage drivers and additional worker permissions.

## Helm values reference

This reference covers the public K8ator 0.2.0 chart. Start with the [installation guide](https://k8ator.deduplicated.space/docs/helm/) or jump to [configuration recipes](https://k8ator.deduplicated.space/docs/helm-profiles/). Empty lists grant no extra permissions through that option. An empty string defers a choice or leaves a feature unconfigured as described below. Dotted names represent nested YAML keys.

Inspect the exact chart you are about to use. These examples use the local archive and `base.yaml` from the installation steps above. A successful render verifies only part of the contract. Kubernetes admission, storage topology, service account access and actual worker mounts still need checking.

```bash
helm show values ./k8ator-0.2.0.tgz
helm template k8ator ./k8ator-0.2.0.tgz -n k8ator-system \
  -f base.yaml --show-only templates/controller.yaml
helm template k8ator ./k8ator-0.2.0.tgz -n k8ator-system \
  -f base.yaml --show-only templates/rbac.yaml
```

### Namespaces and operator access

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `watchNamespaces` | List of unique DNS labels, 1–63 characters each. Use existing trusted workload namespaces. | Selects where the controller may work. Excludes the release namespace, `default`, `kube-system`, `kube-node-lease` and `kube-public`. | **Required.** The packaged `[]` fails rendering. |
| `operators` | List of objects with `kind` and `name`. | Grants console discovery and port forwarding in the release namespace. | `[]`. Supply access separately. |
| `operators[].kind` | Case-sensitive `User` or `Group`. | Selects the Kubernetes RBAC subject type. | Required per entry. |
| `operators[].name` | Nonempty Kubernetes principal string. Excludes `system:anonymous`, `system:authenticated`, `system:unauthenticated` and `system:serviceaccounts`. | Names the exact user or group. Avoid broad groups. | Required per entry. |
| `consoleUsers` | Unique lowercase DNS labels, 1–49 characters each, in a list. Each must match a direct `User` in `operators`. | Enables named console sign-in. Group membership alone cannot authorize a login. | `[]`. No in-browser login prompt. |

The console Role allows reading the controller Deployment, reading and watching Pods and opening Pod port forwards in the release namespace. Keep that namespace dedicated. With `consoleUsers` empty, anyone who can reach the open forward can use the dashboard. With named logins, each approved user can request a token for their own `k8ator-login-<name>` account. The controller needs permission to create TokenReviews. Named logins identify submissions but share one controller's operational scope.

### Registry references

| Parameter | Input format and possible inputs | Description | Default if omitted |
| --- | --- | --- | --- |
| `image` | Mapping of repository, version and pull settings below. | Configures the core and SMB worker images. Each nested override changes only that setting. | Packaged settings below. |
| `image.repository` | Image repository string without tag or digest. | Selects the controller and general workers. | `ghcr.io/wagz123/k8ator` |
| `image.smbRepository` | Image repository string without tag or digest. | Selects the SMB worker image separately. | `ghcr.io/wagz123/k8ator-smb` |
| `image.tag` | Quoted string up to 128 characters. First character is a letter, digit or underscore. Remaining characters may also include dots and hyphens. | Selects the tag for both repositories unless that image has a digest. | `""` resolves to chart appVersion `0.2.0`. |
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
| `smbCoordinator.image` | Nonempty image reference string with approved tag or digest. | Chooses the coordinator independently of `image.tag` and worker digests. | `ghcr.io/wagz123/k8ator-coordinator:0.2.0` |
| `smbCoordinator.serviceAccount` | Existing dedicated ServiceAccount name in the release namespace. Exclude `default` and `k8ator-controller`. | Supplies the separately authorized coordinator identity. | `""`. Required when enabled. |
| `smbCoordinator.siteSecret` | Name of an existing immutable Secret in the release namespace. | Supplies the `site.json` policy. Enter only the resource name. | `""`. Required when enabled. |
| `smbCoordinator.stateClaim` | Name of an existing dedicated writable PVC in the release namespace. | Persists private state. The non-root coordinator must create and reopen a mode `0700` directory. | `""`. Required when enabled. |

This workflow assumes that the selected application in this cluster is the only application that can change the data. The administrator must exclude direct clients and other clusters. Worker and verifier identities are separate from storage administration accounts. Verify controller, executor, storage and network access before submitting an action.

### Removed and unsupported settings

Start upgrades with reviewed values. Omit former node helper options such as `mountRecoveryIntervalSeconds`, `mountRecoveryNodes`, `mountRecoveryMonitor`, `mountRecoveryStandby`, `nvmeNamespaceRescan` and `kubeletRootDir`. Remove `applicationMountRecovery` as well. Do not supply `lab.clusterAdmin` or `git` in a workload policy. The controller does not administer hosts, storage servers or source repositories. Retire older components separately after their runs have finished.

The chart's JSON schema validates the budget structure. Templates check additional dependencies and the runtime checks storage and workload policies. Unknown top-level keys can remain unused. Verify changes by inspecting both the rendered objects and a disposable run.

## Upgrades and removal

Finish or recover all active runs before upgrading or uninstalling. Save the original worker image references and retain the images for recovery. Review the full values and permissions with the release owner. Repeat the preview with the intended archive and all values files. For an existing release, use [the upgrade steps](https://k8ator.deduplicated.space/docs/helm/) instead of running the first install again. Helm rollback does not reverse a storage migration.

## Safe removal

1. Cancel future schedules and check every watched namespace. Finish or recover active runs, including SMB handoffs and verification. Do not uninstall during a paused transfer or leave a stopped application waiting for a cutover.
2. Confirm that application Pods are healthy, the expected claims are bound, and application reads and writes work. Resume any paused reconciliation and verify that the desired state matches the new storage. Decide whether to accept or roll back each move before removing recovery tools.
3. Save the release manifest securely for comparison. Retain the original image references, journals, backups, retained volumes and access required by your recovery plan. Stop the port forward. If GitOps manages this release, change its desired state to avoid reinstalling it.
4. Confirm the context, then remove only the Helm release. Use the actual release name and controller namespace. Replace `ledger` in the last namespaced check with each real watched namespace in turn. Find the names in the NAMESPACE column of `kubectl get pvc -A` and compare them with the saved release settings.

```bash
kubectl config current-context
umask 077
helm get manifest k8ator -n k8ator-system > k8ator-installed.yaml
helm uninstall k8ator -n k8ator-system --wait
kubectl get deployment,serviceaccount,role,rolebinding -n k8ator-system
kubectl get pods,jobs,pvc,configmaps,role,rolebinding -n ledger
kubectl get clusterrole,clusterrolebinding,pv
```

Compare the results with your saved manifest and run records. Helm removes the chart-managed controller, accounts and role bindings, including chart-managed cluster RBAC. It also removes optional chart resources such as the coordinator Deployment when installed. Uninstalling does not undo a migration.

The namespace created with `--create-namespace` remains. Application claims, external Secrets, pre-existing identities and the administrator-provisioned coordinator state PVC are outside the release. Run-created objects such as journals, Jobs, temporary claims, access grants and retained PVs may also remain. Review each by owner and purpose before cleanup. Deleting a claim can destroy backing storage. Never bulk-delete watched namespaces or use label-wide deletion as an uninstall procedure.

Report reproducible problems through [GitHub Issues](https://github.com/Wagz123/k8ator/issues). Remove sensitive information from reports and logs.
