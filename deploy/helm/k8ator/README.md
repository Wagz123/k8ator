# K8ator Helm chart

Plan a temporary installation for your migration project. Install one migration controller per dedicated namespace. Choose an existing, trusted workload namespace. Only one controller should schedule work in each workload namespace. Review the [operator guide](https://k8ator.deduplicated.space/) and test in an isolated environment before moving data.

## Install

Use an administrator identity authorized to create the chart's RBAC objects. Inspect the rendered permissions first. The controller can create Pods and change claims in watched namespaces. Its cluster permissions include reading and updating persistent volumes and creating per-run cluster roles and bindings. Keep other workloads out of the controller namespace.

Replace `ledger` with your workload namespace and `storage-operator` with a trusted Kubernetes username. Save as `site.yaml`.

```yaml
watchNamespaces:
  - ledger
operators:
  - kind: User
    name: storage-operator
```

```bash
chart=oci://ghcr.io/wagz123/charts/k8ator
helm template k8ator "$chart" --version 0.2.0 -n k8ator-system -f site.yaml
helm upgrade --install k8ator "$chart" --version 0.2.0 \
  -n k8ator-system --create-namespace -f site.yaml --wait
kubectl -n k8ator-system rollout status deploy/k8ator-controller
```

As the named operator, run this on a trusted workstation.

```bash
kubectl -n k8ator-system port-forward --address 127.0.0.1 deploy/k8ator-controller 18082:8080
```

Open <http://127.0.0.1:18082/> locally. Anyone able to use this tunnel has administrative console access by default. Stop the forward when done. Never expose it on a shared network. Check the watched inventory and the source and destination storage classes before planning a migration.

## Images

The controller and core workers use `ghcr.io/wagz123/k8ator:0.2.0`. SMB workers use `ghcr.io/wagz123/k8ator-smb:0.2.0`. Both support Linux AMD64 and ARM64. The default pull policy is `IfNotPresent`.

- For a registry mirror, set `image.repository` and `image.smbRepository` without tags. Both use `image.tag`, which defaults to the chart app version.
- To pin by digest, use `image.digest` and `image.smbDigest` with the corresponding manifest digests, each starting with `sha256:`. Use multi-platform index digests for mixed architectures. Each digest takes precedence over the shared tag.
- For a restricted registry, pre-create read-only pull Secrets with identical names in the controller namespace and every namespace where workers can run. Set `image.pullSecrets` to the list of Secret names. Keep credentials out of Helm values.
- For offline use, import matching images into the Kubernetes runtime on every eligible node. Preserve the complete references or override them to match local names. Confirm that a test Pod using each exact reference starts on each intended node with pulling disabled. Transfer a verified chart archive and install from the local file.

```bash
helm upgrade --install k8ator ./k8ator-0.2.0.tgz -n k8ator-system \
  --create-namespace -f site.yaml --set image.pullPolicy=Never --wait
```

## Optional settings

The SMB coordinator is disabled by default. It needs an eligible Linux AMD64 node. Its full image reference is `smbCoordinator.image`, defaulting to `ghcr.io/wagz123/k8ator-coordinator:0.2.0`. Override it separately for a mirror or digest. Before enabling both `privateHandoffs` and `smbCoordinator.enabled`, provision a dedicated authorized ServiceAccount, an immutable Secret containing `site.json`, and an exclusive writable PVC in the release namespace. Set their names in `smbCoordinator.serviceAccount`, `smbCoordinator.siteSecret`, and `smbCoordinator.stateClaim`. Match the worker image references inside the site policy to the reviewed install. The chart does not create these external resources.

Leave `workloadPolicies` empty unless a named Deployment or StatefulSet needs explicit management. Review any manager configuration and reconcile Git-backed desired state independently. The chart refuses automatic Git updates. See [all defaults](values.yaml) for copy budgets, approved storage drivers and additional worker permissions.

## Upgrades and removal

Finish or recover all active runs before upgrading or uninstalling. Save the original worker image references and retain the images for recovery. Review the new values and RBAC, then render and install with the matching version. Helm rollback does not reverse a storage migration.

## Safe removal

1. Cancel future schedules and check every watched namespace. Finish or recover active runs, including SMB handoffs and verification. Do not uninstall during a paused transfer or leave a stopped application waiting for a cutover.
2. Confirm that application Pods are healthy, the expected claims are bound, and application reads and writes work. Resume any paused reconciliation and verify that the desired state matches the new storage. Decide whether to accept or roll back each move before removing recovery tools.
3. Save the release manifest securely for comparison. Retain the original image references, journals, backups, retained volumes and access required by your recovery plan. Stop the port forward. If GitOps manages this release, change its desired state to avoid reinstalling it.
4. Confirm the context, then remove only the Helm release. The following commands assume the example release name and namespaces.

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
