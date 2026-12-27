# K8ator

**K8ator 0.2.0 Beta 1** is still undergoing testing. Start with disposable data in an isolated environment. This build has not been qualified for production use.

Use [GitHub tag `v0.2.0`](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0) and version `0.2.0` for the Helm chart and container images. Beta 1 describes the testing stage. The artifact versions are unchanged.

**Vendor-independent storage migration for Kubernetes.** Move application data between compatible StorageClasses or manually provisioned persistent volumes (PVs) and persistent volume claims (PVCs) within one cluster. The source and destination can use different storage vendors.

K8ator 0.2.0 supports up to **200 PVCs per migration plan**. This enforced limit reflects how many claims we can currently validate together in the lab. We plan to raise it as testing expands.

K8ator focuses on **container workloads**. We haven’t tested K8ator with KubeVirt virtual machines. KubeVirt provides its own [volume migration mechanisms](https://kubevirt.io/user-guide/storage/volume_migration/). Check the requirements for your KubeVirt version and storage configuration.

An app asks for storage by the name of a **claim** (PVC). Kubernetes connects that claim to a **volume** (PV), which points to the disk or shared folder. A **StorageClass** tells Kubernetes how to request new storage. A **namespace** groups resources such as an app and its claims.

Choose a target StorageClass to provision new storage, select an existing empty PVC, or reserve an available, retained PV for a new staging claim. Keep both claims in the same namespace. Check [storage compatibility](https://k8ator.deduplicated.space/docs/limits/) and [manual volume requirements](https://k8ator.deduplicated.space/docs/manual/) before you start.

Identify all **apps or Pods that can change data on the volume**. These are called **writers**. A Pod runs one or more containers. Check background jobs, scheduled tasks and clients outside Kubernetes that use the same storage. A controller can start a replacement Pod after you stop one. Arrange with each owner to prevent restarts and new jobs during the final copy and checks. K8ator cannot block outside clients. A late change on the old volume can be missing from the new one.

Choose a [migration method](https://k8ator.deduplicated.space/docs/cutover/) based on your storage and how long the application can stay offline.

- **Single-pass migration (One-pass copy)**. Stop writers before copying any data. Copy the full contents, verify the result and switch the claim to the new storage in one planned outage. Check the new binding and data before restarting.
- **Two-stage migration (Two-stage copy)**. For eligible volumes, make the first copy in advance while the application keeps using the source. You can refresh that copy where supported while waiting for your chosen cutover window. At cutover, stop writers, sync the final changes, verify the result and switch the claim. Check the new binding and data before restarting.

Two-stage copying still requires downtime. Changes made after a pass stay on the source until the next pass.

K8ator coordinates the copy, checks the destination and switches the application's original claim name to the new volume. **The replacement PVC has a new UID.** The UID is the unique identifier Kubernetes assigns to an object. Review any application or controller that depends on the old UID.

**Install for the migration window, then remove it.** K8ator is designed to run temporarily. Keep it available while you verify application reads and writes, decide whether to accept the migration or recover, and finish any remaining operations. The migrated application uses its Kubernetes storage directly after handoff. [Follow the removal checklist](deploy/helm/k8ator/README.md#safe-removal) before uninstalling.

[Quickstart](#quickstart-for-an-administrator) · [Documentation](https://k8ator.deduplicated.space/) · [Downloads](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0) · [Issues](https://github.com/Wagz123/k8ator/issues)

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

## Before you move data

Use a disposable workload for your first migration. Verify a restorable backup and a rollback plan before any production cutover. Give each migration an exclusive target. Stop all writers before final synchronization, including clients outside Kubernetes. Keep them stopped until you verify the replacement data. A successful inventory scan alone does not establish that a volume or application can be migrated.

The web console lets you inspect claims and their owners, review storage capabilities, select a transfer method, schedule a stop and follow verification. Eligible volumes support an initial copy while the application runs. The final handoff requires downtime. Recovery can stop for operator intervention when isolation or data integrity is uncertain.

## Install 0.2.0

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

### Images and offline use

| Image | Linux platforms | Role |
| --- | --- | --- |
| `ghcr.io/wagz123/k8ator:0.2.0` | amd64, arm64 | Controller and standard workers |
| `ghcr.io/wagz123/k8ator-smb:0.2.0` | amd64, arm64 | SMB workers |
| `ghcr.io/wagz123/k8ator-coordinator:0.2.0` | amd64 | Optional SMB coordinator |

For offline use, download the [release assets](https://github.com/Wagz123/k8ator/releases/tag/v0.2.0), verify the files against `SHA256SUMS`, and import the appropriate image archives on every eligible node under the same names and tags. Skip the online pull. Use the verified local archive and add `--set image.pullPolicy=Never` to lint, template and install. Keep the coordinator on amd64. ARM64 testing used emulation.

## Development and support

See [build instructions](BUILD.md) and [release history](CHANGELOG.md). K8ator is an independent community project with one maintainer, so responses to issues may take time. [Report a problem](https://github.com/Wagz123/k8ator/issues) with a minimal reproduction and sanitized diagnostics. Keep credentials, infrastructure identities, customer information and sensitive vulnerability details out of public reports.

Original K8ator source is available under the [Mozilla Public License 2.0](LICENSE). Third-party components retain their respective licenses.

### License notice

This Source Code Form is subject to the terms of the Mozilla Public
License, v. 2.0. If a copy of the MPL was not distributed with this
file, You can obtain one at https://mozilla.org/MPL/2.0/.

This notice covers original files in this repository. See [third-party notices](THIRD_PARTY_NOTICES.md) for dependencies and source availability.
