// Local, read-only help shared by the console and the simulated workspace.
(() => {
  'use strict';
  // Title, explanation, steps, restrictions. Keep these strings static.
  // Each newline starts a paragraph. The first bullet separates a step label
  // from its instructions. showTopic renders both as text, never as markup.
  const topics = {
    start: [
      "Your first migration",
      "K8ator is designed for temporary installation during a migration project. Use the safe removal checklist after verification and recovery decisions. Practice on a disposable app such as invoices with one ext4 or XFS filesystem. A claim (PVC) is the name the app uses to find its storage. Test a backup, confirm your destination and agree on downtime.",
      [
        "1. Find the app • Run kubectl get pvc -A and find your app’s claim in the NAME column. Use its NAMESPACE in Inventory. Open a claim name to see which Pods use it. Check the claim or choose Select workload. Check the count and choose Plan migration.",
        "2. Choose new storage • For one claim, leave Destination type at StorageClass. Select the approved Target StorageClass, keep automatic creation checked and leave Staging PVC blank. For several claims use Apply to checked, then review every row.",
        "3. Choose downtime • Use One-pass copy to stop the app for the whole move or Two-stage copy to copy first while the app runs. Check link preservation, temporary storage and any schedule. For direct cloning, leave the snapshot class blank.",
        "4. Plan shutdown • Find all apps or Pods that can change data on the volume. These are writers. Choose Have K8ator stop an app for an eligible workload or stop it yourself. Include background jobs and clients outside the cluster. Prevent scheduled starts and automatic restarts. For one pass, stop everything you manage manually before copying.",
        "5. Review and start • Choose Review. Check both volumes, shutdown and timing. If asked, approve the claims and review again. Read the Start or Schedule action before confirming. Keep the page open until submission and save the namespace and run ID.",
        "6. Finish the switch • One pass includes the switch. For two stages open Run history → Open run. Stop any remaining sources of changes you control before the scheduled switch. For an unscheduled switch, stop them before choosing Start final sync & switch.",
        "7. Check and restart • After the switch, choose Verify data. When every claim passes, choose Restart workloads or Resume reconciliation if offered. Start apps you stopped. Read an existing record and test a new write."
      ].join('\n'),
      "Use empty, dedicated storage. Keep apps, Jobs and other clients that could change the data stopped through verification. A later write to the old volume can be lost at the switch. Check support first for shared folders and local disks on different nodes. This build has no verified KubeVirt migration path. Keep K8ator installed while runs, schedules, checks or application holds remain open."
    ],
    support: [
      "Supported resources and limits",
      "K8ator moves data between compatible claims inside one Kubernetes cluster. Seeing a claim in Inventory does not mean it can move. Check the storage driver, permissions and where the app can run. Identify all apps or Pods that can change data on the volume, including background jobs. These are writers.",
      [
        "Files • Plan up to 200 claims in one namespace. Pair ext4 or XFS disks, compatible NFS volumes or qualified shared filesystems. Keep one direction per group. Grouped one-pass file copies need CSI storage.",
        "Disks • Plan a raw block claim individually in the dashboard. Use one pass with all apps, jobs and outside clients stopped. For manual storage, choose a compatible bound claim or reserve an available volume.",
        "Separate procedures • Open the source claim for a Kubernetes-only SMB pair or local volumes pinned to different nodes. Both require administrator preparation.",
        "Applications • Coordinate shutdown with the owners of scheduled jobs, clients outside the cluster and services that can restart the app. Check which storage future copies of the app will use."
      ].join('\n'),
      "K8ator uses Kubernetes APIs, Pods and compatible storage drivers within one cluster. It needs no vendor administration credentials. It cannot manage storage servers, repair nodes, block outside clients or edit Git repositories. This build has no verified KubeVirt migration path. The dashboard cannot migrate arbitrary network paths."
    ],
    terms: [
      "Storage terms in plain language",
      "A cluster is a group of computers managed by Kubernetes. A namespace groups an app’s resources. Each computer is a node. A pod runs one or more parts of the app.",
      [
        "PVC • The named request for storage that the app uses.",
        "PV • The volume record that points to the real disk or shared folder. Bound means Kubernetes connected the two.",
        "StorageClass • A recipe for providing storage. CSI is the standard interface Kubernetes uses to talk to storage drivers.",
        "Writer • Apps or Pods that can change data on the volume are writers. Background jobs and computers outside the cluster can write too. A replica is one running copy of an app.",
        "Filesystem • The way files are organized on disk. Linux examples include ext4 and XFS.",
        "RWO • ReadWriteOnce. One computer can mount the disk for writing, even when several parts of an app run there.",
        "RWOP and RWX • One Pod can use a ReadWriteOncePod claim. ReadWriteMany allows apps on several nodes to change files.",
        "ACL • An access control list describes who can do what with a file or folder.",
        "NFS and SMB • Two ways to share files over a network. Each has different access rules.",
        "Helm • A tool for installing and configuring applications in Kubernetes.",
        "GitOps • A service that keeps the cluster in sync with a stored configuration.",
        "Cutover • The final switch from the original storage to the copied data.",
        "Staging • A temporary destination for the copy. Rebinding connects the original claim name to the new volume."
      ].join('\n'),
      "UID means unique identifier. A name can be reused. A replacement object has a new UID even if its name stayed the same."
    ],
    login: [
      "Signing in to the console",
      "This optional sign-in uses a short-lived Kubernetes token for your assigned console account. Migration operations use separate controller permissions.",
      "Run the displayed command in a terminal connected to this cluster. Replace USER with your assigned name. Paste only the result and choose Sign in. Use the single audience shown for this installation and a lifetime of at most one hour.",
      "Keep the token private. Sign out and close the forward when done. The tab session expires with the token. After a reload or controller restart, obtain a new token. Unsaved edits can be lost. Check Run history for submitted work."
    ],
    token: [
      "Kubernetes bearer token",
      "This field authorizes the request as the Kubernetes identity represented by the token.",
      "Obtain a short-lived token for the intended cluster and action from its administrator. Paste just the token, without the word Bearer.",
      "Use only a trusted connection. Keep tokens out of run IDs, drafts, screenshots and support requests. A console login token is restricted to signing in."
    ],
    inventory: [
      "Storage inventory",
      "Each row shows a persistent volume claim (PVC), the named request an app uses to find its storage. Several apps can use one claim. Counts at the top cover the full inventory.",
      "For your first check, open a claim by name. Compare its namespace and volume with the installer’s records. Refresh to update the list. Only select a claim and choose Plan migration once you know which storage should move.",
      "Quickstart shows current and future namespaces. Choose Refresh to load new claims. A restricted installation lists only its approved namespaces. Local staging mode shows worker reports in Run history."
    ],
    discovery: [
      "Cluster inventory and migration access",
      "Quickstart discovers existing and new app namespaces automatically. Selectable means you can include the claim in a plan. Review, approval and storage checks still apply.",
      [
        "Find your namespace • Run kubectl get pvc -A. Find your claim under NAME and read NAMESPACE on that row. Names like ledger or shop are invented examples of app namespaces. Neither is a K8ator component, custom resource definition (CRD) or required name.",
        "See new claims • Choose Refresh. No administrator action or Helm upgrade is needed for newly created app namespaces. Clear Selectable only to see claims with restrictions. An empty namespace can appear in the filter before it has claims.",
        "Read-only • Open the claim name for the reason. K8ator protects system and controller namespaces to avoid disrupting cluster services. Limited details do not tell you whether a Pod uses the claim. If identity or access changed, reload and check the namespace and volume again.",
        "Limit access • To operate on a chosen set of apps, ask the installer to put their existing namespaces in watchNamespaces. With that list empty, quickstart=false provides inventory only. Changing a dashboard filter never changes permissions."
      ].join('\n'),
      "Quickstart uses broad Kubernetes permissions. Only trusted cluster administrators should open its port forward. K8ator enforces protected namespace exclusions in the application. Kubernetes RBAC does not enforce those exclusions on the controller account."
    ],
    claims: [
      "Persistent volume claims (PVCs)",
      "A PVC is the name an app uses to find its storage. The class below it describes how storage is provided.",
      "Inspect the name, namespace and connected volume first. Select one claim or use Select workload to include related claims. Check your selection before planning.",
      "A claim may appear more than once when shared. It moves only once. Disabled rows have a restriction. Open the name to see why."
    ],
    classes: [
      "StorageClass",
      "A storage class tells Kubernetes how to provide a disk or shared folder. The count includes distinct named classes in use.",
      "Compare the current and target classes. Ask the storage administrator which one offers the required capacity, access, location and backup policy.",
      "A default class applies when no class was specified in a new request. A class name alone does not prove that a copy method will work."
    ],
    classless: [
      "Storage without a class",
      "A classless claim can use a volume the administrator created by hand. It may have no CSI storage driver.",
      "Filter for Classless and open the claim. Check its PV, source, location and access. For the destination, choose an existing PVC or reserve a compatible available PV.",
      "An explicitly empty class prevents default provisioning. A missing class field may be defaulted by Kubernetes. A classless claim still needs a valid binding."
    ],
    status: [
      "Binding status and warnings",
      "Bound means a claim is connected to a volume. Pending means it is still waiting. Review flags a risk or a restriction.",
      "Open the claim. Check the warning, volume identity, size and app connections. For Pending, check storage availability and Kubernetes events, then refresh.",
      "Bound says nothing about whether files are correct or anyone is writing. A missing or changed binding needs a new inspection."
    ],
    controller: [
      "Controller access",
      "The controller runs approved migrations. Expand this box to check migration access and missing permissions. Inventory only allows browsing. Quickstart includes eligible current and future app namespaces.",
      "Expand the status. If access is incomplete, ask the installer to check the watched namespaces, k8ator-controller account and listed permissions. Refresh after a correction. Read Helm settings to identify optional capabilities.",
      "Ready covers the controller checks shown. Workers still need admission, placement, data access and suitable storage. Cluster-wide administrator access is unnecessary. Never grant it to clear a failed check."
    ],
    security: [
      "Console security and permissions",
      "Quickstart grants the controller broad permissions across namespaces, including stopping apps, creating Pods and claims, changing volumes and granting access for migration tasks. Only trusted cluster administrators should open the Quickstart port forward.",
      [
        "Connect locally • A port forward connects your computer to the dashboard. Use kubectl port-forward with address 127.0.0.1 on a trusted computer. By default any user or program that can reach this connection can operate the dashboard. Press Ctrl+C in that terminal to close it. This does not cancel a migration.",
        "Separate responsibilities • operators controls who can open the forward through the chart’s grants. Optional consoleUsers adds a login for named users. All signed-in operators have the same migration scope.",
        "Review access • K8ator keeps protected namespaces read-only in the application. Kubernetes RBAC does not enforce those exclusions on the controller account. Restrict access to the controller, its namespace, its accounts and its port forward. Choose explicit watchNamespaces if broad access is unsuitable."
      ].join('\n'),
      "Never expose the console publicly. Keep credentials out of drafts, screenshots and support requests. A Pod can access sensitive data through mounted volumes even with limited Kubernetes permissions."
    ],
    helm: [
      "Helm settings and installation checks",
      "Helm installs a package called a chart. Use one controller in a dedicated namespace. The default gives it broad migration permissions for current and future app namespaces. Restrict console access to trusted cluster administrators.",
      [
        "Registry installation • For a fresh installation, check kubectl config current-context and helm list -A. Stop if another controller manages these apps. Choose the registry or the matching local archive once. helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version 0.2.1-beta.2 -n k8ator-system --create-namespace",
        "Local chart alternative • Verify the matching release files. On the administrator workstation set REVIEWED_CHART=./k8ator-0.2.1-beta.2.tgz and check helm show chart \"$REVIEWED_CHART\". If the cluster is correct, no installation overlaps and broad access is approved, run helm install k8ator \"${REVIEWED_CHART:?select the verified archive}\" -n k8ator-system --create-namespace",
        "Connect locally • kubectl -n k8ator-system port-forward --address 127.0.0.1 deploy/k8ator-controller 18082:8080",
        "Open the dashboard • On that trusted workstation open http://127.0.0.1:18082/. Run kubectl get pvc -A to find the actual NAMESPACE for your claim. Quickstart includes eligible app namespaces automatically. Choose Refresh to see new claims.",
        "Scope • For restricted access, list only existing trusted app namespaces in watchNamespaces. Keep the controller namespace separate. The list limits workload operations. Both migration modes still allow the controller to get, update and patch PVs and to get and create ClusterRoles and ClusterRoleBindings across the cluster. Run changes stay limited to named PVs. To list claims without allowing migrations, use --set quickstart=false and an empty watchNamespaces list. Never install a second controller for the same apps.",
        "Retiring an app namespace • Keep every listed namespace present. Resolve work and schedules first. Remove the name and related policies in a reviewed upgrade before retiring the namespace. An empty list can enable cluster-wide Quickstart. If a name has already disappeared, other work can pause. An inventory error can occur even if the controller responds. Compare the whole list with active namespace identities before assuming no work is running. Preserve the Job UID and journal. Ask for recovery review before changing a live installation. Do not recreate the namespace or start another copy.",
        "Access • Run kubectl auth whoami on the right cluster. For a User entry under operators, use the exact Username. The chart lets that user open the dashboard for every watched namespace. Review consoleUsers for optional login and workloadPolicies for app control.",
        "Controller access • Quickstart grants the controller permission to list all PVs, including unrelated storage. Protected namespaces are read-only in the app. Kubernetes permissions alone do not enforce that boundary. Use the private port forward only on a trusted machine.",
        "Advanced settings • Use explicit watchNamespaces for private handoffs, SMB coordination, cloneDrivers and parallelDrivers, sharedFilesystems, namespace-wide worker exceptions, workload policies or bulkVolumeInventory. Open Worker access and security labels to check Pod admission separately from controller permissions. Check placement, file permissions and storage compatibility before starting.",
        "Capacity • parallelDrivers approves drivers for concurrent copies. parallelCopies limits one plan. copyBudget shares capacity across plans. bulkVolumeInventory allows wider volume listings. Review worker permissions, image access and any SMB coordinator before a disposable trial."
      ].join('\n'),
      "Before an upgrade, finish or safely stop older work, preserve the original release and journals, and review rendered permissions. Keep one scheduler version active. Never discard a schedule or change a running plan’s images to force a retry."
    ],
    images: [
      "Registry and offline images",
      "The controller, workers and optional SMB coordinator must be able to start on every node where Kubernetes can schedule them, including after a failure.",
      [
        "Select images • Review image.repository, image.smbRepository and image.tag. image.digest and image.smbDigest pin their respective images in place of the tag. The optional coordinator has its own smbCoordinator.image. Match the site’s worker references to the release.",
        "Registry • Set image.pullPolicy to IfNotPresent to use a cached image when available, or Always to contact the registry on each start. For private pulls, reference existing Secret names in image.pullSecrets. Check access in every namespace that starts Pods.",
        "Offline • Import each required image under its exact reference on every eligible node and use Never. Match the node architecture. Keep images available through verification and recovery."
      ].join('\n'),
      "For ImagePullBackOff, inspect Pod events, the registry, image digest and namespace-local Secret. For ErrImageNeverPull, check the node’s image inventory. Keep passwords and tokens out of Helm values."
    ],
    workerAccess: [
      "Worker access and security labels",
      "In migration mode, Helm gives the controller permission to request Pods. Admission is the cluster’s decision to let a specific Pod run in the app namespace. Even an accepted Pod must still reach the volume and access its data.",
      [
        "Quickstart • Beta 2 adds per-run approvals. Bind the destination first. Check the namespace, run ID and both PVC and PV identities. A changed object needs a new review. Approving a claim does not approve extra access. Leave owner access off if ordinary permissions suffice. If the worker cannot inspect lost+found or preserve file owners, review the proposed access, check Allow owner access and use a new run. The copy Pod runs as user 0. It can read private files and change the destination. It mounts the source read-only. A recovery folder must be empty. If it contains data, stop and investigate. Never empty it just to proceed.",
        "Shared files • Approve owner access and select a writable disk class for temporary transfer records and confirm the permission model and exclusion of other clients. For a mixed pair, bind both claims. Confirm the filesystem type on each PV matches that mount. Each shared POSIX endpoint must use the approved kernel type. Both ends must support Linux access lists. Stop if either mount requires a label change.",
        "Before approving • Selecting a pair requests checks. For shared POSIX storage, both volume roots must have exactly the same user.* names and values. An empty value differs from a missing key. If the pair includes NFS and either volume has user.* attributes anywhere, check every NFS mount for the negotiated vers=4.2 and require exact readback. Stop on a mismatch. Keep the attributes intact.",
        "Raw disks • For a direct one-pass job, use only a verified device group number that grants read access to the source and write access to the destination. Use Device group number (GID) from 1 to 2147483647. Never guess. Stop if the group differs or a device policy already applies. A scheduled raw job cannot use this grant.",
        "Large file plans • In Quickstart, at 16 or more filesystem pairs you can allow the coordinator and restore account to list all PVs, including storage outside the migration namespace. Leave unchecked to read named PVs. Copy Pods receive no API token. The controller gets list access when Quickstart is installed. With explicit scope, bulkVolumeInventory=true grants list access at installation and enables it for eligible groups without this checkbox. A run grant lasts until its binding is removed. Anyone using that account shares the grant. A finished Job alone does not revoke access.",
        "Dedicated accounts • Use explicit watchNamespaces. Your site creates and authorizes separate file and probe accounts in each namespace that uses them. Helm selects their names. Neither worker gets an API token. A per-run approval cannot override Pod policy.",
        "File owners • With fileOwnerNamespaces, fileWorkerServiceAccount selects the owner-preserving workers. Both containers run as user 0. The independent reader gets only DAC_OVERRIDE on read-only data. The copy container also gets CHOWN, FOWNER and FSETID to restore ownership and file modes. The optional state-access initializer uses user 0 with CHOWN, DAC_OVERRIDE and FOWNER on scratch storage only. Restrict who can create Pods using these accounts.",
        "Probes and devices • probeWorkerServiceAccount selects non-root probes, placement and ordinary raw workers. A raw probe normally reads one device as UID 65532 with all capabilities dropped, RuntimeDefault seccomp and no fsGroup. For root-only devices, rawDeviceOwnerNamespaces explicitly selects UID 0 and the separate tokenless k8ator-device-owner account. It adds no capabilities.",
        "SMB shares • Keep driver mount privileges, share credentials and the non-root coordinator’s smbCoordinator.serviceAccount API rights separate from these workers.",
        "Find the first failure • A dry run can report Cluster admission refused without creating a Pod. Check the request error and Job events for missing API rights or a rule about accounts, user IDs or capabilities. FailedMount points to the node or driver. Permission denied while opening a file or device points to data access. Check the actual user, groups and storage permissions.",
        "SELinux • verifySELinuxLabels checks uniform labels for supported ext4 or XFS copies. Review application fsGroup handling and OnRootMismatch to avoid changing permissions on restart. This profile rejects links and shared file copies."
      ].join('\n'),
      "Check worker admission, including security policy and injected settings. Do not bypass protections with a privileged Pod or a broad role. K8ator leaves CSI attachment, device repair and host operations to the platform."
    ],
    search: [
      "Find a claim",
      "Search narrows the inventory as you type. The adjacent filters apply at the same time.",
      "Try a claim name, namespace or storage class. A claim with full details also supports searches by volume, workload, label or driver. Clear the text and reset filters to see more.",
      "Hidden rows stay selected. Check the total on Plan migration before you continue."
    ],
    namespace: [
      "Namespace",
      "A namespace is a named area of the cluster, often dedicated to one app or team. Two apps in different namespaces can have identically named claims.",
      "Run kubectl get pvc -A and read NAMESPACE on your claim’s row. Use that exact app namespace for the plan and later lookups. For example, ledger would mean an app namespace someone created in their own cluster. It has no special meaning in K8ator.",
      "Keep sources, staging claims and application workloads together in one namespace. Use separate plans for different namespaces."
    ],
    classFilter: [
      "Filter by storage class",
      "This filter shows claims currently using one storage class.",
      "Choose a class, or Classless for claims without a named class. Choose All classes to reset.",
      "This only filters the list. Choose the new class separately in Migration plan."
    ],
    mode: [
      "Volume and access modes",
      "Filesystem provides files and folders. Block gives the app direct access to a disk. The access code describes who may mount it.",
      "RWO allows writes from one node, possibly by several pods. RWOP restricts use to one pod. RWX allows writes from several nodes. ROX allows read-only access from several nodes.",
      "Keep the same volume mode. Pair disks using RWO or matching single-pod RWOP on CSI ext4 or XFS. Pair supported shares using matching RWO or RWX. See the shared filesystem checks for compatible types. A disk and an NFS share require RWO. Run block copies individually. An idle app may still change files if its mount allows writes."
    ],
    capacity: [
      "Capacity and requested size",
      "Requested is the minimum space the app asked for. Bound is the size Kubernetes reports for its volume. One Gi is 1,024 Mi, roughly one billion bytes.",
      "Plan space for the destination, temporary copies and retained original. Compare the actual device sizes before a block copy.",
      "Provisioned size is different from used space. A smaller disk is unsafe even if few files appear to be stored."
    ],
    pick: [
      "Select claims for a migration",
      "A checkmark adds this claim to your plan. Opening its name just shows details.",
      "Filter to the app namespace first. Select all includes eligible matching rows. Select workload includes the app’s eligible claims even outside the filters. Clear selection removes all checkmarks.",
      "Selections survive filtering. Include every disk the app needs for a consistent restart. The supported maximum is 200 source claims per plan, including hidden rows. Never submit a larger plan, even if an offline tool can generate the file. One coordinator records and verifies the group before switching. Keep each application together when splitting larger selections."
    ],
    owners: [
      "Workloads and consumers",
      "A workload is an application managed by Kubernetes. A consumer is a pod that attaches the claim. The owner can start new pods after you stop one.",
      "Check each owner, pod and node. Review regular, startup and temporary containers. Coordinate every app that might write, including clients outside Kubernetes.",
      "Unmounted means no visible Pod is using this claim. A scheduled job can start later, a controller can replace a Pod and a computer outside the cluster can still change shared files."
    ],

    inspector: [
      "Claim inspector",
      "These details connect one application claim to the real storage and the apps that use it.",
      "Compare the name, namespace, PV, capacity and driver with the intended source. Expand metadata or an available storage procedure. Check the row separately to plan a move.",
      "Available procedures depend on this volume and matching targets. Refresh before trusting old details."
    ],
    pv: [
      "Persistent volume (PV)",
      "This record identifies the disk or share behind a claim. Its name is separate from the name the application uses.",
      "Compare it with the storage inventory and the claim binding. Check which volume is the original and which will receive the copy.",
      "Do not delete or repurpose a volume merely because a claim disappeared. Check the reclaim policy and recovery record first."
    ],
    source: [
      "Storage source and driver",
      "The source describes the real storage. A CSI driver connects Kubernetes to a storage system. Local storage belongs to one node. NFS and SMB provide shared folders.",
      "Check the driver, server, path or filesystem type. Use the managed plan for eligible NFS claims. Open the source inspector for SMB or transfers between two local nodes.",
      "A listed type can be inspected even if it cannot be migrated. Never assume two names refer to different disks."
    ],
    affinity: [
      "Where a volume can be used",
      "Node affinity restricts which computers can attach the volume. Local disks usually have to stay on their own node.",
      "Check whether a copy worker and the restarted app can reach the chosen storage. Use the two-node workflow for separate local nodes.",
      "Unknown placement is a reason to check scheduling. A bound volume can still leave an app waiting for a suitable node."
    ],
    identity: [
      "Names and unique identifiers",
      "A UID is the permanent identifier of one Kubernetes object. A PVC and its PV each have their own UID.",
      "Compare all recorded IDs with the live objects before retrying. If any changed, refresh and inspect the new binding.",
      "Names can be reused. Stop if a name now points elsewhere. A successful switch intentionally gives the original claim name a new UID."
    ],
    reclaim: [
      "Reclaim policy",
      "This policy controls what happens to the backing storage after a claim is removed.",
      "Retain leaves storage for an administrator. Delete can remove the actual data. Check both policies before any cleanup.",
      "K8ator retains the original PV during a same-name switch. Keep it until the new data, app and recovery plan have been verified."
    ],
    mount: [
      "How the app sees its data",
      "A mount is a folder inside a container. A device is a disk presented directly. A subPath exposes only part of a volume.",
      "Check every listed path and whether the app can write there. Include startup and temporary containers in your shutdown plan.",
      "The copy covers the volume, including files outside a mounted subfolder. Read-only here describes this connection only."
    ],
    metadataPreservation: [
      "PVC and PV metadata preservation",
      "Check application labels, annotations, CSI driver prefixes and aliases, and binding controls.",
      "Review the rebuilt claim and the destination volume separately.",
      "A different or destination-only application key on the PV can stop the switch."
    ],
    metadata: [
      "Labels, annotations and metadata",
      "Labels help apps find resources. Annotations hold extra instructions or descriptions. This view may list just their keys to protect private values.",
      "Check the application keys and the destination volume. Portable labels and custom annotations move at cutover. Kubernetes and the storage driver recreate binding information.",
      "Conflicting volume metadata, unsupported ownership or deletion protections can block a switch. Resolve conflicts before trying again. Do not remove protections just to proceed."
    ],
    exportInventory: [
      "Export the inventory",
      "This downloads the inventory matching the current filters as a JSON file for review.",
      "Set the filters first. Open the file in a text editor or send it only to an authorized administrator.",
      "The export can contain private resource names and metadata. It contains no application files and cannot restore a plan."
    ],
    plan: [
      "Build a migration plan",
      "The plan pairs every source with a destination. It also controls downtime, permissions and the start time.",
      "Choose a target for each row. Set the copy method, app shutdown and optional schedule. Review all claims, including ones hidden by filters. Use Existing run to continue a submitted migration.",
      "Review reads the cluster. Reserving a PV, approving a claim and starting a run change the cluster. Check the action label before proceeding."
    ],
    draft: [
      "Save or open a draft",
      "A draft saves selected claim and volume identities, destinations, copy method, automatic creation and the plan’s copy limit in a local JSON file.",
      "Choose Save draft, then Open draft to reload it. Reserve manual volumes first and choose their bound claims. Check shutdown, reconciliation, link and access rules, temporary copies, disk size policy, snapshots and scheduling again.",
      "A draft carries no permission to execute. Changed identities can invalidate it. Reopen submitted work from Run history. A command-line worker export is a different file."
    ],
    destination: [
      "Choose a destination",
      "The destination is where the data will be copied. The application keeps using its original claim name after a successful switch.",
      "StorageClass requests new storage or uses a matching staging claim. Existing PVC uses a dedicated claim already in this namespace. Available manual PV reserves a specific disk an administrator prepared.",
      "Use empty, dedicated storage. Contents can be overwritten. A source cannot double as a destination. Each source needs a different target. Before an automatic one-pass filesystem stop, the standard worker checks the destination read-only. It must be able to inspect recovery files, create entries and preserve the root directory timestamp. If access fails, choose another volume. Never delete recovery files to pass this check."
    ],
    target: [
      "Target StorageClass",
      "A storage class is a named recipe for the new disk or folder. A cluster default is simply the automatic choice for new requests. It might be wrong for this move.",
      "Use the exact class name approved for your application. For a group, choose Apply to checked. Use bound class picks the class of an existing staging claim. Leave as set skips that part of a bulk edit.",
      "Ask the administrator which class supports the source namespace, size, access mode and placement. Check NFS and shared file requirements in Copy method. For SMB use the approved pair in the claim inspector."
    ],
    stage: [
      "Staging PVC name",
      "This is a temporary name for the receiving storage. The application keeps its original claim name.",
      "Leave the optional field blank for the suggestion, or enter a unique name such as orders-stage. To reuse storage, enter the exact name of an empty claim in the same namespace.",
      "Copying can overwrite existing data. After a successful switch the staging name is removed and its disk serves the original name. If work stops early, keep the claim for recovery."
    ],
    existing: [
      "Existing staging PVC",
      "Use a claim already connected to a dedicated destination volume.",
      "Enter its exact name in the source namespace. Check the storage class, capacity and mode. Stop all users of the target before proceeding.",
      "A bound claim may already contain data. It must be safe to overwrite. Never choose a source claim or a destination shared with another row."
    ],
    bulk: [
      "Apply changes to many claims",
      "Checkboxes in this table control which rows receive bulk edits. Every row stays in the migration until removed.",
      "Filter by name, namespace, class, volume, mode or workload. Check the rows to edit. Set a target class or naming pattern, then Apply to checked. Clear filters to review all rows.",
      "Only checked rows in this filtered view change. Unchecking a box here does not remove a claim from the migration. Use Remove for that."
    ],
    pattern: [
      "Custom staging names",
      "A pattern builds a different temporary name for each checked source.",
      "Include {pvc} exactly. For example, {pvc}-new turns orders into orders-new. Choose Apply to checked. Leave the pattern blank to keep current names.",
      "Use lowercase letters, numbers and internal hyphens. Check for collisions with existing storage. The pattern never changes the app’s final claim name."
    ],
    remove: [
      "Remove a source from this plan",
      "This drops the selected claim from the plan. It leaves the actual storage in place.",
      "Remove a row to move it separately. Keep NFS directions separate. For SMB, return to Inventory and inspect the approved source pair.",
      "Review the remaining apps and shutdown choices again. Some apps need several volumes to stay consistent."
    ],
    manual: [
      "Reserve a manual PV",
      "An administrator has supplied a specific volume. K8ator can reserve compatible storage even without a CSI driver or StorageClass.",
      "Choose an Available PV. Enter its name, current UID and resourceVersion, a staging name and a run ID. Reserve it and wait for the staging claim to bind.",
      "Reservation changes the cluster immediately. It neither copies files nor stops the app. A stale identity, existing reservation or changed version needs review. Retry an interrupted reservation with the same details."
    ],
    manualName: [
      "Available PV name",
      "This is the cluster-wide name of the destination volume. Its claim has a separate name.",
      "Use the metadata.name of a compatible, unclaimed PV in Available state. Check capacity, placement and reclaim policy with the administrator.",
      "A Released or Bound volume may still contain someone else’s data. Do not remove another claim’s reservation."
    ],
    uid: [
      "PV UID",
      "Kubernetes assigns each volume object its own ID so the reservation can detect replacement.",
      "Copy metadata.uid from the destination PV. An administrator can view it with kubectl get pv NAME -o yaml. Replace NAME with the available PV name.",
      "Make sure you copy the ID from the volume itself. Refresh and recheck if the volume was recreated."
    ],
    version: [
      "PV resourceVersion",
      "This is the version of the volume record at the time you inspected it. It helps detect competing edits.",
      "Copy the exact metadata.resourceVersion from the same destination PV as the UID. Leave out quotation marks.",
      "If it changed, check who updated the volume before reserving it. Never guess the next number."
    ],

    manualRows: [
      "Reserve several manual volumes",
      "This binds individual staging claims to pre-built volumes. Each line describes a separate reservation.",
      "Use five values per line, separated by spaces, tabs or commas. Enter source PVC, staging PVC, available PV, PV UID and PV resourceVersion in that order. Choose Review and reserve volumes.",
      "Use approved sources in one namespace. Each destination and PV must be unique. Use real current IDs. This action writes reservations. After an interruption retry with the same rows."
    ],
    unixNfs: [
      "Move files to or from a network share",
      "NFS is a shared folder on a network. Use the managed plan for compatible, dynamically provisioned CSI storage. K8ator checks Kubernetes workloads in this cluster. Have the administrator block other computers from changing the files throughout migration and verification.",
      [
        "Choose pairs • Use matching RWO or RWX for two NFS shares. Pair an ext4 or XFS disk and NFS share only with RWO. Use one direction per plan. Choose whole, hard-mounted exports with AUTH_SYS, matching numeric owners, suitable root access and no hidden rules.",
        "Choose permissions • Use ordinary Unix modes only when there are no links or access lists. For links or Linux ACLs, select Preserve links and Linux POSIX access lists. For two NFSv4 shares with the same identity mapping, the native option preserves ordered rules and hard links. It rejects symbolic links and separate audit lists.",
        "Shared POSIX storage • Bind both claims before choosing a mixed pair. Select Use the shared POSIX filesystem checks for a qualified Linux kernel share paired with another such share, NFS or a mounted ext4 or XFS disk. Match ReadWriteOnce (RWO) at both ends for a disk and share. Two shares may also use matching ReadWriteMany (RWX). Keep one direction per plan.",
        "Check each mount • Use whole, independent volumes with no nested mounts. Confirm both CSI filesystem types and the same numeric owners at both ends. The shared mount must expose Linux ACLs. K8ator checks links and access lists. Stop if labels need changing or either end depends on rules the other cannot preserve. Native NFSv4 rules require two compatible NFS shares.",
        "Compare root directory attributes • The volume root is the top folder. Even an empty folder can have extra names and values called extended attributes. For every shared POSIX pair, both roots must have exactly the same user.* names and byte-for-byte values. An empty value differs from a missing key. Stop on any mismatch and leave the attributes intact.",
        "Check the NFS version • Check for user.* attributes anywhere on either volume, including the root. If you find any and the pair includes NFS, every NFS mount in the pair must show the negotiated option vers=4.2 (NFSv4.2). Exact readback is also required. The destination must return the same bytes for each value. The version alone cannot make different roots match.",
        "What selection means • Selecting a pair asks K8ator to check it. In a pre-release EKS test, two claims moved from CephFS to CephFS. Four mixed plans between CephFS and either NFSv4.1 or an ext4 disk stopped on the first copy. The apps stayed online and no claim switched. Rehearse with your own storage.",
        "Review access • In Quickstart, allow owner access for this run and select a writable disk for temporary records. In explicit scope, check sharedFilesystems, fileOwnerNamespaces and stateStorageClass. A selectable pair still needs mount checks and a trial with your own storage.",
        "Confirm • Once storage is connected, confirm permissions and check who can still change the files. Stop those apps and clients before a one-pass copy or final sync. Verify data before restarting."
      ].join('\n'),
      "Ask about file owner access and a temporary state storage class. Custom security labels, special files and temporary clones are unsupported here. K8ator cannot translate permission models or change server rules."
    ],
    method: [
      "Choose how long the app can be offline",
      "One pass keeps the app offline for the full copy. Two stages let an eligible app use the source during the first copy. Stop it for the final comparison, copy of changes and switch. The new volume can be out of date until that step.",
      "Use two stages for compatible filesystems when downtime matters. Choose one pass if a live read is unsafe or the source is a raw device. If a method is unavailable, check the reason under Copy method.",
      "Both methods require downtime. Stop all apps, scheduled jobs and outside clients that could change data before the final copy. Keep them stopped through verification. Scanning and restarting can take time even when few files changed."
    ],
    online: [
      "Two-stage copy",
      "The first pass reads the source while the app runs. Changes made during the copy are checked again before switching.",
      "Start the staged copy. Open it in Run history. Copy changes refreshes a completed online pass. Before the scheduled start or before choosing Start final sync & switch, stop every app, job or client you manage yourself.",
      "A compatible active RWO source can share the app’s node. RWOP and disks needing an isolated read require approved temporary copies. Compatible RWX shares can use a read-only first pass. Use the separate SMB workflow for SMB. Check storage pool space as the app writes. Deleted clones can still consume backend capacity."
    ],
    offline: [
      "One-pass copy",
      "The application is stopped for the entire transfer. This can be simpler when downtime is acceptable.",
      "Agree on who stops each app, job and outside client. Prevent automatic restarts. Stop anything you manage yourself before the copy starts, even for a scheduled migration. Wait for independent verification before allowing writes.",
      "Raw disks move individually. For grouped one-pass copies use compatible CSI filesystems and a managed controller. A failed transfer can leave a partial destination."
    ],
    links: [
      "Preserve hard and symbolic links",
      "A hard link gives one file multiple names. A symbolic link stores a path to another file or directory.",
      "Enable this for compatible ext4 or XFS copies when links are present or possible. K8ator reconstructs hard links and copies symbolic links as paths without opening their targets.",
      "The standard scanner stops on links. Allow up to 16 GiB of temporary disk per worker. Files outside the copied volume do not come along just because a link points to them."
    ],
    clone: [
      "Temporary copies for running apps",
      "A clone is an extra readable copy. It lets the first pass read the data without attaching the active app disk a second time.",
      "A checked, locked option protects a volume that cannot be shared. If the driver cannot make a live clone, choose a supported snapshot class or one pass. Leave the snapshot class blank for direct cloning, or supply a compatible snapshot class. Allow one temporary claim per source for each online pass.",
      "Use dynamically provisioned CSI ext4 or XFS sources with one approved driver per plan. The source class must have Immediate binding and Delete reclaim policy. Check capacity and quota. The final pass still reads the stopped originals."
    ],
    seedClass: [
      "Optional snapshot class for online copies",
      "A snapshot records a point in time. A VolumeSnapshotClass tells the driver how to create and remove it.",
      "Leave blank for direct PVC cloning. For snapshot restores, enter the exact class name supplied for this source driver. Use a class with Delete policy.",
      "A storage class and a snapshot class are different objects. Each pass uses a fresh copy. Storage cleanup may be delayed by the driver."
    ],

    schedule: [
      "Schedule a start time",
      "For one pass, schedule the entire copy and switch. For two stages, the first copy starts now and the scheduled time applies to the final sync and switch.",
      [
        "Choose a future time in the browser’s local time zone. Check the displayed time in review, especially across daylight saving changes. Allow for binding, checks and the first pass. Stop the apps, jobs and clients you manage yourself before the window opens.",
        "Check Run history • A saved schedule can run after you leave this page. An existing group run waits for readiness. A separately scheduled Job may show Checking scheduled start, Confirming Job submission and Watching submitted Job."
      ].join('\n'),
      "The 15-minute window limits when work may start. It does not limit downtime or guarantee completion. Check the saved status before retrying a missed start. Verification and restart still need your attention."
    ],
    reschedule: [
      "Change a scheduled migration",
      "Open the original run in Run history. Available actions depend on whether K8ator is waiting in an existing run or scheduling a separate Job.",
      [
        "Pending run • Enter a new future local time and choose Reschedule when available. Cancelling a pending one-pass schedule cancels the run. Cancelling a staged switch keeps the online copy. Start final sync & switch replaces a later schedule and starts now.",
        "Pending Job • Use Cancel schedule while offered. Confirm cancellation or expiry and recheck the bindings before making a fresh plan. A schedule change cannot stop an active Job or undo a switch."
      ].join('\n'),
      "If submission is uncertain or the Job is missing, preserve the schedule, journal and both copies. Have an administrator compare the recorded attempt and Job UID with the cluster. Never create a replacement Job by hand. Keep apps, jobs and outside clients stopped if cutover began."
    ],
    auto: [
      "Automatically create staging claims",
      "K8ator can request missing destination claims when you start a managed migration.",
      "Select a target class and leave this checked to request claims using the source capacity, access mode and volume mode. If preparing them yourself, clear the option. When Download destination PVCs is offered, have an administrator inspect and apply the manifests, then refresh the bindings.",
      "Existing claims are never recreated, but copying can overwrite their contents. Manual PV reservations and SMB use separate procedures. A storage provider may need time to bind."
    ],
    apps: [
      "Applications and GitOps",
      "Find apps or Pods that can change data on the volume. These are writers. Include background jobs and clients outside Kubernetes. A replica is one running copy of an app. GitOps tools can recreate replicas from settings in Git. Pausing a tool does not stop copies already running.",
      "For a single supported app, choose Have K8ator stop an app and check its name. With several apps use the rows to delegate each stop to K8ator or keep it manual. For one pass, stop the apps, jobs and clients you manage yourself before the copy starts. For two stages, stop them just before final sync.",
      "Pause services that might restart the app. Keep all other writers stopped until Verify data succeeds. Stopping an app affects every volume it uses."
    ],
    scale: [
      "Stop an application automatically",
      "Scaling to zero temporarily stops the running copies of an app. Leaving replicas unchanged means you arrange the stop yourself.",
      "Choose a Deployment, standalone ReplicaSet or approved workload. For a managed ReplicaSet choose its Deployment. For a group, set each row or use a bulk action. Restore the recorded counts only after verification.",
      "A policy is required for other supported controllers such as StatefulSets. Scaling cannot stop clients outside the cluster. A separate manager could restart the app."
    ],
    scaleName: [
      "Which workload to stop",
      "This identifies the application controller that should have zero running copies during the switch.",
      "Select the owner shown in the inspector. When asked for a Deployment name, enter just the name, such as orders, without the namespace or Deployment/ prefix.",
      "Verify the controller and namespace. Stopping a Deployment takes all of its replicas offline. Check separately for jobs, other apps and outside clients that can change these volumes."
    ],
    workloadMatrix: [
      "Workload and GitOps compatibility matrix",
      "Find the controller for your app and check what K8ator can do in Quickstart.",
      "Choose an app to see who stops it, which policy it requires and how it can restart.",
      "Keep the app offline until verification passes."
    ],
    gitops: [
      "Suspend GitOps or an operator",
      "A manager can recreate stopped apps or restore an old storage setting. Pausing it is separate from stopping the app.",
      "Select the approved workload. Coordinate any other managers with their owners. Before resuming, check the desired class for future replicas and update repository configuration separately. After verification choose the restart or reconciliation action offered.",
      "workloadPolicies can authorize a HelmRelease or a compatible Kubernetes operator. K8ator cannot write Git or automatically update a Git-backed Application or Kustomization. Resuming reconciliation can immediately restart apps that change the data."
    ],
    copySharing: [
      "Concurrent copies",
      "One copy slot lets one worker copy a source and destination pair. Automatic shares capacity across this controller’s plans. Copies for stopped applications take priority over background work.",
      [
        "Choose Automatic for normal use. To reduce load, choose Manual and enter a maximum within the displayed range. Choose 1 to take turns. The administrator can also set parallelCopies, approve independent drivers in parallelDrivers and cap shared usage with copyBudget, including business hours in UTC.",
        "Automatic may use recent copy completions from the same plan and storage path to estimate a starting pace for the final pass. The estimate reserves no slots and cannot override the administrator’s limit. Check Transfer performance to compare the allocated slots and actual concurrency. Switching names has its own limit."
      ].join('\n'),
      "A maximum is a ceiling. Placement, attachment limits, storage speed, quotas and Kubernetes response times can reduce it. Manual limits can prevent automatic mount overlap. More workers can slow the application and increase downtime."
    ],
    runId: [
      "Run ID",
      "This short name identifies one migration and its saved steps within a namespace.",
      "Use a unique name such as orders-move-01. Use up to 40 lowercase letters, digits or hyphens. Start and end with a letter or digit. Keep it for recovery. Managed plans can generate it at review when indicated.",
      "Use the same ID for the steps of one operation. Never reuse a previous ID for an unrelated move. Keep private details out of the name."
    ],
    block: [
      "Raw block devices and destination size",
      "A block claim exposes a disk directly. Every sector can contain data. Choose one raw source in the dashboard and use a one-pass copy with all apps, jobs and outside clients stopped.",
      [
        "Size • Prefer Require the same size. For an approved larger disk, choose Zero and verify extra space. K8ator clears and reads back the extra bytes. This destroys any previous contents and does not grow a filesystem.",
        "Verification • The copy worker compares the entire disk. Separate readers check access and sample sectors through the original claim name after switching and again before an approved restart. Keep the app stopped until the current check passes.",
        "Access • Confirm the worker can open both devices. For root-only devices, ask an administrator to review the optional rawDeviceOwnerNamespaces setting."
      ].join('\n'),
      "Smaller targets, incompatible logical sectors and uncertain disk identities are refused. Stop outside clients or have the storage administrator block their access to the manual iSCSI disk. For local devices on different nodes, use the two-node procedure."
    ],
    rawRecovery: [
      "Raw disk waits and interrupted writes",
      "A successful write can be followed by a failed flush to storage. Check whether the Job still has an active worker or retry. An unresponsive disk can still complete a write. Do not switch, retry by hand or reuse the target until the storage owner confirms recovery, the previous client cannot write and an independent full read matches. No size or write count guarantees safety. Keep applications stopped. Preserve both disks, the Job, coordinator record, copy Pod and journal.",
      [
        "Waiting for disk I/O • The worker has reported no progress for four minutes. Check Pod events and CSI health. Allow the original worker to continue if storage recovers. A replacement coordinator in the same Job can resume watching that same disk-copy worker once after identity checks.",
        "Interrupted copy • After a qualifying device error and confirmed release of both disks, one authorized replacement can verify the full source and rewrite the entire target from the first sector. A mismatch or another error stops recovery.",
        "Failed disk check • Wait for any active retry. If ownership is unknown, ask the administrator to inspect the Job. After resolving a failure before restart, Retry disk check and restart can start the application immediately if the new read passes."
      ].join('\n'),
      "Never use a byte count as a resume point. Do not force a detach or start another writer (a process that changes the disk). K8ator cannot reconnect a disk or repair a node. Ask the platform administrator to resolve persistent attachment failures."
    ],
    fence: [
      "Check that other computers have stopped writing",
      "An iSCSI LUN is a disk another machine can access across the network. Kubernetes may not know about those machines.",
      "Have the storage administrator stop other clients or block their write access. Check this box only once they confirm it is safe. Keep that protection in place through verification.",
      "The checkbox records your confirmation. It cannot disconnect another machine. If you are unsure, leave it clear and stop the migration."
    ],
    worker: [
      "Export for the command-line worker",
      "This JSON describes source paths, copy settings and permission models for a standalone worker.",
      "Set a file name, parallel copies and one permissions model per filesystem. Download JSON for the administrator running the standalone copy or sync command.",
      "This file cannot reopen a web plan. Use Save draft for that. The download contains no files from your volumes and starts no migration."
    ],
    filename: [
      "Worker file name",
      "This name identifies the exported worker configuration.",
      "Enter a short name such as orders-copy. K8ator adds .json. Use 1 to 63 lowercase letters, digits, dots or hyphens. Start and end with a letter or digit.",
      "Use a filename only. Slashes, spaces and credentials do not belong here."
    ],
    parallel: [
      "Parallel copies",
      "This is the maximum number of copies the standalone worker should try at once.",
      "Enter a whole number from 1 to 32. Start with 1 when storage is busy. Increase gradually while watching app response time and storage load.",
      "More copies compete for bandwidth, memory and temporary space. This setting affects the worker export only."
    ],
    profile: [
      "Permissions model",
      "This tells the standalone worker which kinds of file access rules need preserving.",
      "Use POSIX for ordinary Linux permissions, NFSv4 for native network file permissions, or SMB for Windows shares. Apply a choice to all only if every filesystem uses the same rules.",
      "A choice cannot convert incompatible permissions or enable a network cutover. Ask the storage owner if unsure. Raw disks copy bytes and need no file model."
    ],
    snapshot: [
      "Plan a snapshot or restored claim",
      "A snapshot captures a volume at one moment. These tools prepare instructions for an administrator to create a separate read-only source for the first copy.",
      "Choose Plan snapshot and download the file. Have the administrator apply it. When ready, plan the restored claim using the same run ID. After it binds, choose Verify restored binding and supply both IDs.",
      "Downloading a plan creates nothing. Drivers must match and the restored disk must be distinct and large enough. Stop apps, jobs and clients that can change the source and compare against the original before switching."
    ],
    snapClass: [
      "VolumeSnapshotClass",
      "This name selects the storage driver settings for a point-in-time copy.",
      "Ask the administrator for the exact snapshot class name, or have them check kubectl get volumesnapshotclass. Use the same name for all three steps.",
      "Its driver must match both the source storage class and volume. The snapshot class can have a different name from the storage class."
    ],
    snapUid: [
      "Snapshot UID",
      "This identifies the actual VolumeSnapshot created from the downloaded plan.",
      "After the snapshot is ready, copy metadata.uid from that VolumeSnapshot in the source namespace. Reuse it for restore and verification.",
      "Do not enter the snapshot name, source claim ID or snapshot content ID. A replacement snapshot needs a fresh check."
    ],
    restoreUid: [
      "Restored claim UID",
      "This identifies the new PVC created from the snapshot.",
      "Wait until the restored claim is Bound. Copy metadata.uid from that PVC and select Verify binding.",
      "Use the ID of the newly created claim. A verified restore is only a starting copy."
    ],
    binding: [
      "Download a binding receipt",
      "A binding receipt records the exact source and destination claims and disks for a private storage move.",
      "Choose a dedicated, already bound destination in the same namespace. Enter a unique run ID and download the receipt. Give it to the trusted administrator who registers that pair with the private executor.",
      "This file starts no work. Both identities will be checked again. Keep outside clients from changing the data during transfer. Never use the receipt for a replacement volume."
    ],
    portableSmb: [
      "Portable SMB migration",
      "Use dedicated SMB shares whose only users are the selected applications in this cluster. Open the source claim in Inventory. Confirm the Deployment, source, unused destination and Kubernetes only warning.",
      [
        "1. Choose a copy • Stop app and copy takes the app offline for the entire transfer. If offered, Copy while running starts a checked first pass now. Keep the destination unused between passes.",
        "2. Stop writes • For a two-stage move, use Stop app and sync changes in Run history unless you scheduled the stop. Leave the app offline through verification and the claim switch.",
        "3. Switch PVC • Review the independent check, including file permissions and any inheritance warnings. Approve the switch to put the original claim name on the new volume.",
        "4. Open destination and restart • Approve this separately. K8ator rechecks access and the new binding, removes its mount restrictions and restarts the Deployment. Read a known file and test a new write before retiring the source."
      ].join('\n'),
      "Stop if direct clients, other clusters or Pods using their own network connection could write to either share. Kubernetes admission rules cover recognized mounts only. K8ator cannot disconnect clients, change share permissions or confirm exclusive use outside the cluster."
    ],

    smbAccess: [
      "SMB access and missing pairs",
      "Automatic discovery needs one active Deployment using the source, an unused empty destination and an approved coordinator. If a pair is missing, check the source claim and refresh after discovery.",
      [
        "Volumes • Use two static, retained, whole-share SMB CSI volumes in one namespace. Check distinct literal IP addresses and handles, matching requests, capacities, RWO or RWX access and mount options. Require encrypted SMB 3.1.1 with seal.",
        "Pairing • On both claims set k8ator.example/group-cutover to opt-in and k8ator.example/smb-pair to the same unique value. A site policy can also create a target claim for a specifically reserved PV. It cannot create a share.",
        "File access • Use immutable application login Secrets in the workload namespace. Use separate application, mover, auditor and denied accounts per endpoint. Verify shared identity mapping and access to all files and directories, including where the application will create new files."
      ].join('\n'),
      "The stopped pass checks files, alternate streams, directories, metadata and security descriptors. The independent verifier checks access and expected denial. Resolve unsupported ownership, inheritance or audit rules at the destination. Never discard security rules to pass a check."
    ],
    smbSetup: [
      "SMB coordinator setup",
      "The optional in-cluster SMB coordinator discovers approved pairs. An administrator prepares its Kubernetes resources and file-access policy before operators use the dashboard.",
      [
        "Helm • Enable privateHandoffs and smbCoordinator.enabled. Under smbCoordinator provide image, serviceAccount, stateClaim and siteSecret. Use one non-root coordinator, a separate scoped account, private persistent state and an immutable Secret in the release namespace.",
        "Site policy • Store site.json in that Secret. Enable kubernetesOnly. Match the console namespace, watched namespace UIDs, approved shares and worker images. Confirm exclusive access, full enumeration and the same security domain before asserting them. Enable twoStage only for qualified pairs.",
        "Permissions • Grant the coordinator only the required access for discovery, file login Secrets, queue updates, temporary admission rules and isolated executor resources. Check that the independent verifier is ready. Rehearse a coordinator restart with the private claim."
      ].join('\n'),
      "The chart does not grant the coordinator its operational permissions. Use file-access credentials only. Keep the site policy and state private and unchanged through recovery. Rotate the policy with a new Secret during a controlled rollout after active operations finish."
    ],
    smbGroup: [
      "SMB schedules and groups",
      "A local stop time schedules the outage. With Copy while running, the first copy begins now. The claim switch and restart still require separate approvals.",
      [
        "Separate moves • Select ready sources at the same step in one namespace. Use distinct Deployments, separate pairs and one protection mode. Each app moves independently, even if the stop times match. If a stop is over 15 minutes late, check the status and choose a new time when offered.",
        "Coordinated stop • When one coordinator manages all members, clear the time and choose Stop and copy together now or Stop and sync together now. All apps stop before copying. Wait for every copy to verify before approving the group switch in Run history.",
        "Release • Check every binding, then approve Open destination and restart for the group. Restarts wait for the group’s release checks. Test each application."
      ].join('\n'),
      "Group changes can fail partway through. Keep stopped apps offline, check whether any have already restarted and inspect every journal and binding. No automatic rollback is available."
    ],
    smbRecovery: [
      "SMB worker recovery",
      "During an interrupted online pass, the app can stay on the source. Once stopped, keep it offline. Preserve both shares, admission rules, private state and the independent verifier.",
      [
        "Check the worker • For newly discovered pairs, workerRecovery normally permits one replacement per pass. By default, K8ator waits up to 15 minutes for the same Node UID to return Ready with a new boot ID. K8ator cannot reboot the node.",
        "Check the checkpoint • A different eligible node, a surviving verifier checkpoint and proof that the previous worker stopped are required. The replacement rechecks the source and partial file, including exclusive access, before continuing. A second loss or conflicting evidence needs inspection.",
        "Permanent loss • The optional trustOutOfService policy requires a trusted shutdown procedure and Kubernetes removal of the old Pod. Only the administrator can confirm the machine is powered off and will stay isolated."
      ].join('\n'),
      "A timeout, missing Pod or network failure cannot prove shutdown. Never force-delete a worker, mark an unconfirmed node out of service or remove guards to free a lock. Ask the administrator to inspect a blocked run before attempting another copy."
    ],
    nodes: [
      "Local volumes on two nodes",
      "These disks belong to different computers. A single copy worker cannot mount both. A private executor coordinates the transfer.",
      [
        "Choose two bound RWO claims in the same namespace on distinct nodes. Confirm an empty destination. For files use dedicated, retained, classless ext4 or XFS directories of equal capacity. For raw devices choose the size policy. Check both claims have opted in and the destination’s k8ator.example/stream-target annotation matches the run ID.",
        "Download the binding receipt and have the operator register the transfer. Stop consumers on both sides and block access from other apps, jobs and outside clients. Keep them stopped through verification and release."
      ].join('\n'),
      "Check destination free space, file ownership and whether the application can run on the new node with its other volumes. Remove temporary protections only after a confirmed release. Never restart a partial transfer on top of unverified data."
    ],

    review: [
      "Review before you start",
      "This page summarizes every selected claim, including filtered rows. Review checks the plan without starting a copy.",
      "Read each source, storage change, staging name and mapping. Confirm the outage, who stops each app and the local start time. Use Edit plan for corrections.",
      "Only proceed when every target is safe to overwrite and your backup is usable. Creating claims, approving and starting work are separate changes. A preview cannot guarantee a successful move."
    ],
    mapping: [
      "Mapping and binding checks",
      "New staging PVC means the plan references a missing storage request. With automatic creation, K8ator can request it on start. Pending means Kubernetes is connecting the storage. Mapped means the destination matches the plan.",
      "Keep the page open during preparation. If waiting stops, use Refresh bindings. Inspect capacity, quota, placement and whether the class waits for a first consumer. Shared file plans can require creating the destination for review before extra confirmations and the actual start.",
      "If a claim changed unexpectedly, check the original run and both volume identities before trying again. Never create another destination to clear a warning. Mapped does not mean empty."
    ],
    approve: [
      "Approve claims for migration",
      "This action marks the listed storage as allowed for a migration. It writes an annotation on the claims.",
      "Check the source and target names first. Only approve claims you are authorized to move. Return to review to check the next action.",
      "Approval changes cluster objects. It does not copy data or prove an existing destination is empty."
    ],
    inspection: [
      "Inspection details",
      "The review lists known claims, users, blockers and unresolved questions. It is a point-in-time check. Refresh if anything changes.",
      [
        "When Check volumes is offered for a single pair, use an unused, bound target. K8ator probes it read-only. A running RWO or RWOP source on one node can be inspected using an approved temporary CSI clone. An active RWOP claim requires isolation.",
        "Allow time and space for an extra claim, a probe Pod and cleanup. Submission can repeat these checks. They do not queue a copy or stop the app."
      ].join('\n'),
      "Inspect Pod events, quota and bindings if a probe or cleanup fails. Preserve any uncertain temporary claim and its volume. Never bypass finalizers. The final switch still requires a fresh comparison while apps, jobs and outside clients are stopped."
    ],
    startRun: [
      "Start or schedule the move",
      "The action label tells you whether K8ator will create storage, start a copy now or record a future start.",
      "Check the run ID and target list one last time. For an immediate offline move, stop the apps, jobs and clients you manage yourself first. After submission open Run history to follow the saved migration.",
      "This action can create claims, overwrite destinations and interrupt apps. If the page loses connection, look up the original run before submitting another."
    ],
    after: [
      "What changes at cutover",
      "K8ator recreates the application’s original claim name on the destination disk. It gets a new UID. The staging name is consumed.",
      "Keep apps, jobs and outside clients stopped. Verify through the recreated claim names, then restart or resume as approved. Check reads and a test write through the application. Confirm backup coverage, class settings for future replicas and the retention decision with the storage owner.",
      "Keep the retained source until recovery is settled. It becomes stale as soon as new writes reach the destination. Switching back blindly can lose data."
    ],
    history: [
      "Run history",
      "A run is a saved migration. A pass is one copy or comparison within it. This page can show scheduled work, active runs or reports from a standalone worker.",
      "Refresh and find the namespace and run ID. Open a run to see its next step. If it is missing, refresh Inventory and check namespace access before using Find a run with the original values. Inventory-only installations cannot manage runs.",
      "A completed copy can still need final sync, verification or restart. Local worker reports alone cannot establish that the app has switched."
    ],
    lookup: [
      "Find a migration",
      "Together the namespace and run ID identify the saved work.",
      "Enter the original namespace and run ID exactly, then Load run. For a private transfer also enter the separate executor namespace provided by the operator.",
      "If no record appears, check the cluster and your access before retrying. Never create a replacement run just because a lookup failed."
    ],
    executor: [
      "Private executor namespace",
      "The private executor is a separate service trusted to coordinate a specific storage pair. Its records can live in a different namespace.",
      "Enter the executor namespace from the registered profile along with the app namespace and original run ID. Leave it blank for a normal migration.",
      "The lookup shows saved checks. Use the registered handoff in Run history for actions. Keep the private state directory through recovery."
    ],
    private: [
      "Private storage handoffs",
      "These transfers use an administrator-approved storage pair and a dedicated executor. Portable SMB has its own copy, switch and restart approvals.",
      [
        "1. Start staging to prepare and verify the copy.",
        "2. Switch PVC to reconnect the app’s original name.",
        "3. Release target only after the new connection has been checked. Refresh between steps."
      ].join('\n'),
      "For a two-node move, keep all apps and clients you manage stopped through release. Check the binding and start the application on the destination node after release. If blocked, retain both copies and have the operator inspect the executor record."
    ],
    progress: [
      "Copy and verification progress",
      "100% copied means the reported copy work finished. Verification, claim switching and application startup can still be pending.",
      [
        "Read the next action above the counter. Online copy ready means the application is still using its source. After switching, the original names point to the new volumes. Leave apps, jobs and outside clients stopped and follow the independent check for this storage type.",
        "If progress stalls, note the claim, phase, last report and worker. Use Load run or reopen the same namespace and run ID in Run history. Follow the storage or raw disk recovery guidance for the displayed wait."
      ].join('\n'),
      "Completed work can reflect claim capacity while Logical volume data counts file contents. In local worker mode, a completed pass cannot establish whether an application switched. Never submit another run to refresh the display."
    ],
    performance: [
      "Transfer times and estimates",
      "Use Transfer performance to plan an outage. Helpers report logical data processed and effective throughput. These figures differ from network traffic, storage consumption and the total time the app is offline.",
      [
        "Slots • Allocation is the plan’s share. Automatic limits are ceilings. Concurrent helpers shows the actual peak. A long copy slot wait can mean other pairs went first. Kubernetes slowdowns can lower new starts while active pairs finish. The low records the smallest limit. Limits recover gradually.",
        "Timing • Cluster requests include checks and saved progress. Switching claim names includes releasing, reserving, recreating and confirming bindings. Intervals overlap. A worker interruption can leave gaps.",
        "Downtime • Time starts when apps that can change the data stop. Compare Writer stop to rebind with Writer stop to readiness. For staged moves, use Copy changes near cutover to update the estimate. Allow for shutdown, another scan, verification, switch and restart."
      ].join('\n'),
      "A previous pass cannot guarantee downtime. If limits stay low, check API response times, admission delays, competing plans, storage latency and attachment capacity with the administrator."
    ],
    manage: [
      "Continue a saved run",
      "The available actions depend on the last saved step. They operate on the namespace and run ID above.",
      "Load the latest record. Refresh staged data if useful. Stop the apps, jobs and clients you manage yourself, switch claims, verify the new connection, then restore the app or its manager when offered.",
      "Avoid starting a second run on the same storage. If anything failed, review storage and recovery before restarting an app."
    ],
    refresh: [
      "Refresh staged data",
      "Another online pass copies changes made since the previous pass. Your app continues using the original storage.",
      "Choose Copy changes before the outage to reduce the amount left to transfer. Wait until the pass completes and review its status.",
      "This consumes storage resources. It does not switch claims or replace the final check with all apps, jobs and outside clients stopped."
    ],
    switch: [
      "Final sync and switch",
      "This starts the part of a staged move that needs downtime. K8ator checks identities, compares the stopped data and reconnects the original names to verified storage.",
      "Stop all apps, jobs and outside clients you are responsible for. Confirm that automatic shutdown and any paused managers match the plan. Start final sync. Prevent restarts until you have verified the new data.",
      "Even if zero bytes changed, the data and metadata must match again. If only some claims switch, keep the entire group stopped and inspect recovery."
    ],
    verify: [
      "Verify the new volumes",
      "Keep apps, jobs and outside clients stopped. A separate reader checks the new volume using the claim name the app will use. Copy completion alone does not tell you whether it is safe to restart.",
      [
        "For a managed filesystem, choose Verify data. Wait for all claims to match. A count such as 2 of 8 during setup means two read-only mounts are prepared. The reader still checks all eight volumes, including file data, required metadata and modification times.",
        "A mount failure or stale connection can trigger one new reader. A fresh verification replaces the previous approval. Follow the current result. Raw block and SMB use separate readback procedures."
      ].join('\n'),
      "On a mismatch, an incomplete check or an uncertain reader identity, keep both copies and the journal. Investigate before retrying. Even a matching read still needs an application health check after restart."
    ],
    restart: [
      "Restart workloads or resume reconciliation",
      "Restart workloads returns apps that K8ator stopped to their previous number of running copies. Resume reconciliation lets the approved management service take control again.",
      [
        "After the current independent check passes, choose the offered action once. Wait for the result. Restart manually stopped clients when safe. For a standalone Pod, use its saved definition. Check readiness, open known data, save a small test change and read it back.",
        "If application hooks are listed, check the recorded flush and health Jobs. A failed health check can leave the destination active. Establish whether writes occurred before planning recovery."
      ].join('\n'),
      "Resuming a manager can immediately restart apps that change the data. Kubernetes retries application mounts. K8ator reports startup status without replacing application Pods to repair a mount. Check Pod events, CSI health, replica counts and application logs if readiness is uncertain. Keep traffic paused until the application is healthy."
    ],
    evictions: [
      "Stop a standalone pod",
      "A pod is a running copy of your application. A standalone pod has no controller to recreate it. Its temporary files disappear when it stops.",
      "Save its deployment file first. Select each pod that may stop, or select all. K8ator asks Kubernetes to stop the chosen pods before the final copy. Recreate them after verification.",
      "Only standalone pods mounting your source qualify. Managed, static and temporary-volume pods are excluded. Disruption budgets can block shutdown. Review a replaced pod again."
    ],
    groupPoint: [
      "One recovery point for related disks",
      "This optional snapshot captures all selected source volumes at one point after apps, jobs and outside clients stop changing the data. Storage snapshots alone cannot flush application memory.",
      "Ask for a VolumeGroupSnapshotClass and give only these source claims a shared label, such as migration-set=ledger. Save pending changes, stop outside clients that can change the data, and verify the snapshot in Storage and recovery.",
      "Requires the v1 group snapshot API, controller, a supported CSI driver and at least two volumes in one namespace. All sources must work together on that backend. Retained snapshots cost space and exclude later writes."
    ],
    returnPlan: [
      "Return after new writes",
      "Restarted applications may already have changed the destination. Reconnecting the old disk directly would hide those writes.",
      "Back up the current application and check that the data is healthy. In Run history open the completed run and choose Review storage and recovery → Prepare a return migration. This opens a one-pass draft using today’s data as the source. Check the suggested original classes and use fresh empty targets. For classless storage prepare new bound claims. Review shutdown, run the new migration and verify before restarting.",
      "The live bindings and retained volumes must still match. If the data is damaged, preserve both copies and involve the application owner in recovery. Never overwrite the retained source or rely on an old snapshot for new transactions."
    ],
    recovery: [
      "Storage and recovery",
      "Choose Review storage and recovery on the original run. Keep both copies, the journal, temporary state and any access restrictions. If the outage began, keep the whole application stopped.",
      [
        "Check bindings • Compare every original and current PVC and PV UID. The temporary name normally disappears after a switch. A missing or replaced resource before its expected cleanup needs inspection. If only some claims switched, keep the entire group offline.",
        "Check ownership • A replacement coordinator checks the saved record. Retry running means the last failure remains visible until a new check succeeds. An unknown retry requires inspection of the Job and Pods before further action.",
        "Check the next step • Follow the relevant worker recovery procedure. Resume the same run only after resolving the cause and confirming the identities. Reader names, IDs and timestamps in Recovery history describe earlier attempts."
      ].join('\n'),
      "Never force a detach, remove a finalizer, recreate a missing claim or clear a journal to resume. If applications may have written new data, follow Return after new writes. A retained original cannot contain later transactions."
    ],
    fileRecovery: [
      "Filesystem worker and mount recovery",
      "Kubernetes and CSI control attachments and mounts. Keep the original run open. Leave an online app on its source. If apps and other clients have already stopped, keep them stopped until verification succeeds.",
      [
        "Waiting for storage • With filesystemStartupRecovery set to auto, K8ator tests whether the worker can receive a Pod-specific write permit. For eligible stopped copies, repeated mount failures before startup can trigger up to three replacements, then up to 30 more minutes waiting on the last Pod. Inspect events and CSI health.",
        "Interrupted write • Eligible one-pass CSI copies and stopped final passes with isolated source copies can retry a qualifying data failure once. K8ator waits for release, then checks the source and partial target against a private checkpoint. Changed data stops recovery.",
        "Lost worker • Moving an eligible copy to another node requires cluster-confirmed isolation and release of all applicable attachments, including run state. Up to three replacements per pass are possible. Fixed-node plans cannot move. Supported shared file recovery requires a stopped pass and continued protection against changes from outside clients."
      ].join('\n'),
      "Missing heartbeats, a vanished Pod and a progress counter cannot establish that writing stopped. Never force a disconnect. Mount retry, partial copy recovery and worker replacement have separate conditions. Preserve all evidence if a check fails."
    ],
    cancel: [
      "Cancel a waiting migration or recover an interrupted run",
      "Resume interrupted migration continues the saved plan. Check the original storage and every app, job or client that can change it first. An active Job may continue even when this page is closed.",
      [
        "Waiting for cutover • Cancel migration leaves your app on its current storage and keeps the staged copy. This also cancels the scheduled switch. Wait for Cancelled before reusing storage. If the switch already started, cancellation is unavailable.",
        "Before a switch • If offered, Cancel and keep original claims checks the bindings, restores any replica counts K8ator changed and releases a paused manager. This can restart apps that change the data. Inspect partial copies and use fresh staging for a new run.",
        "During a switch • If any binding changed, keep the group stopped and inspect each member before resuming. Recheck all volumes independently after the switch.",
        "Schedules • Check due schedules can start eligible work throughout the namespace. Use it only when every due plan is ready."
      ].join('\n'),
      "Cancelling a pending schedule differs from cancelling an interrupted migration. Neither action rolls back a completed switch. Never start a second run until you know which apps and clients can still change the data."
    ],
    leftovers: [
      "Find untracked storage",
      "This checks watched namespaces for marked storage without a matching saved plan or run record.",
      "In Run history choose Find untracked storage. Check ownership, current use and recorded identities with the administrator. Compare each item with interrupted migrations, retained backups and any older installation.",
      "This check does not delete anything. An empty list covers only marked claims in watched namespaces. It cannot establish that removal is safe. Preserve uncertain storage and review the safe removal checklist."
    ],

    uninstall: [
      "Safe removal after a migration project",
      "Keep K8ator installed while any run is unfinished, a start is scheduled, verification or recovery is pending, or a controller is paused. Closing a browser does not stop work.",
      [
        "1. Settle all runs • Review Run history across every watched namespace, including private handoffs. Finish migrations or confirm safe cancellation. Cancel pending schedules and confirm the results. Ask the administrator to check active Jobs and investigate missing or uncertain records.",
        "2. Confirm each application • Check the final PVC and PV identities, independent verification and permission to resume writes. Confirm expected replica counts, readiness, reconciliation and future storage settings. Test reads and writes and confirm backup coverage. Resolve any remaining mount guards or paused managers through the original workflow.",
        "3. Preserve recovery records • Record namespaces, run IDs, binding identities and verification results. Keep journals, retained PVs, recovery claims, snapshots, private coordinator state and required access grants under an approved retention plan. Preserve standalone dashboard history before removing its state claim.",
        "4. Review leftovers • Use Find untracked storage in Run history. Have the administrator inspect per-run resources separately, including temporary claims, Jobs and permissions. Confirm ownership and actual use before any cleanup.",
        "5. Remove the installation • Once the checks pass, close the port forward. Have the administrator confirm the cluster, release name and controller namespace, then remove that release with Helm or follow the matching installation procedure. Confirm the controller is gone and the applications remain healthy."
      ].join('\n'),
      "Uninstalling the console does not undo a migration or retire all per-run resources. Never delete a workload namespace, retained volume, recovery record or unresolved protection as an uninstall shortcut."
    ],
    warning: [
      "When a check needs attention",
      "A warning may indicate missing information, an incompatible selection or a failed operation. Read the message beside this help button first.",
      "Check the affected claim in Inventory. Refresh bindings or reload the saved run. Check controller access, storage events, available space and any other apps using the storage before retrying.",
      "If work already started, inspect the existing record first. Keep both volumes and avoid restarting apps after an incomplete switch."
    ],
    demo: [
      "Simulated workspace",
      "This example uses sample claims and simulated progress to show how a move works.",
      "Select sample claims, choose destinations and try a staged or single copy. Advance the example in Run history.",
      "The simulation changes no cluster resources. Its actions and sample storage do not imply support in a connected cluster."
    ],
  };

  // Related topics also provide an entry point for settings with no on-screen
  // control. Keep them reachable from their workflow without knowing a Helm key.
  const related = {
    start:['uninstall','claims','destination','method','history','support','security'],
    uninstall:['history','reschedule','recovery','restart','leftovers','helm'],
    leftovers:['recovery','uninstall'],
    support:['mode','manual','block','unixNfs','portableSmb','nodes','gitops','private','helm','security'],
    controller:['helm','security','workerAccess','images'], login:['security','controller'], token:['security','login'],
    helm:['controller','security','images','workerAccess','smbSetup','copySharing','fileRecovery','uninstall'],
    images:['helm','smbSetup','workerAccess'], security:['login','helm','controller','workerAccess'],
    workerAccess:['helm','block','links','unixNfs'], inspection:['clone','workerAccess','mapping'],
    portableSmb:['smbAccess','smbGroup','smbRecovery','smbSetup'],
    smbSetup:['smbAccess','images','security','portableSmb'], smbAccess:['smbSetup','portableSmb','smbRecovery'],
    smbGroup:['portableSmb','smbRecovery'], smbRecovery:['portableSmb','smbSetup','smbGroup'],
    unixNfs:['workerAccess','links','online','fileRecovery'], nodes:['binding','private','block'],
    terms:['mode','mount','identity','metadata','gitops'],
    inventory:['pick','inspector','controller','discovery'], inspector:['owners','mode','binding','snapshot'],
    discovery:['start','inventory','controller','helm','security'],
    plan:['bulk','draft','schedule','apps','review'], destination:['stage','manual','auto'],
    manual:['manualName','uid','version','manualRows'], bulk:['pattern','target','stage','remove'],
    apps:['scale','evictions','gitops','owners','groupPoint'], method:['online','offline','clone','links','unixNfs'],
    online:['clone','refresh','switch'], clone:['seedClass','snapshot'],
    block:['fence','rawRecovery','workerAccess','nodes'], rawRecovery:['block','restart','recovery'],
    fileRecovery:['recovery','verify','workerAccess'], schedule:['reschedule','history','smbGroup'],
    reschedule:['schedule','cancel','history'], cancel:['recovery','reschedule','returnPlan'],
    progress:['performance','recovery','fileRecovery','rawRecovery','verify'],
    performance:['copySharing','progress','refresh'], copySharing:['performance','helm'],
    verify:['restart','fileRecovery','block','portableSmb'], restart:['verify','gitops','returnPlan'],
    review:['mapping','approve','startRun','after'], mapping:['auto','approve','recovery'],
    history:['lookup','manage','private','leftovers','uninstall'], manage:['switch','verify','restart','recovery'],
    recovery:['identity','fileRecovery','rawRecovery','smbRecovery','cancel','verify','returnPlan','groupPoint'], private:['binding','portableSmb','nodes'],
    binding:['private','executor'], worker:['profile','parallel','draft']
  };
  // Static, offline reference data. Keep rows in the same order as the
  // documentation and give every setting an explicit omission rule.
  // Keep the comparison separate from the four-column parameter reference.
  // The same cells appear in Before you begin on the documentation site.
  const metadataGuide = {
    "title": "PVC and PV metadata preservation",
    "intro": [
      "Before moving the shop’s orders, check the claim and both volumes. The app asks for a PersistentVolumeClaim (PVC) by name. A PersistentVolume (PV) identifies the storage behind that claim. A label such as `team: shop` can select resources. An annotation such as `example.org/backup: daily` can guide another service.",
      "At cutover K8ator creates a new PVC with the original name and a new UID. It merges eligible source PV labels and annotations into the existing destination PV. The staging PVC keeps its own metadata until it is removed. These rules concern Kubernetes objects. Verify file permissions, ownership and contents separately."
    ],
    "reviewTitle": "Review the keys before approval",
    "review": [
      "Dashboard. Choose Review and expand Metadata changes for each mapping. Original PVC name shows source claim keys. Destination PV lists keys from the source volume for the proposed handoff. Read Preserve labels, Preserve annotations and Leave to storage controllers. The controls list also includes skipped keys.",
      "Terminal. Use the read-only controller preview at `POST /api/migration-plan`. If you saved its response as `preview-result.json`, run the command below. It reads the local file and prints the proposed keys for each source. In `metadataPlan`, read `finalClaim` for the PVC and `targetVolume` for the PV. The native copy commands do not perform this Kubernetes review.",
      "Compare the actual objects privately with an authorized account. The preview lists only keys. It cannot rule out conflicting values on the live PVs. Inventory can show PVC label values. Names and keys can also be sensitive. Keep raw manifests, screenshots, plan files and recovery records private."
    ],
    "command": "jq '.claims[] | {namespace, name, metadataPlan}' preview-result.json",
    "rulesTitle": "Which keys count as application metadata?",
    "rules": [
      "Check labels and annotations separately. A label and an annotation can share a key without conflicting. Check the following rules in order. Matching is case-sensitive.",
      "On both objects, K8ator skips keys that start with `pv.kubernetes.io/`, `volume.kubernetes.io/`, `volume.beta.kubernetes.io/`, `kubectl.kubernetes.io/`, `kubernetes.io/` and `k8s.io/`. Their binding or tool state belongs to the original object. Skip exactly `k8ator.example/reservation-id` and `k8ator.example/group-lock` too. A reservation or lock must not follow the data.",
      "Storage driver keys. At handoff K8ator checks `spec.csi.driver` on both PVs. CSI means Container Storage Interface. For each known driver, reserve its name followed by `/`. A driver starting with `csi.` also reserves the name without that prefix. For `csi.old.example`, both `csi.old.example/` and `old.example/` are driver prefixes. The same rule applies to the new driver.",
      "Fallback. Only when no usable driver is known, keys beginning with `csi.` or `provisioner.` count as storage keys. With driver evidence these broad prefixes no longer apply. For example, `csi.other.example/note` transfers if only `csi.old.example` and `csi.new.example` are known. The preview uses the source claim’s driver evidence and the target claim’s driver or the target StorageClass provisioner. Recheck after binding.",
      "Other keys normally transfer. `app.kubernetes.io/name` and `meta.helm.sh/release-name` are ordinary examples. Classification alone never approves a claim. A `helm.sh/hook` annotation, an import or clone instruction, a custom finalizer or an owner reference can block replacement. Check with the owning controller before going further. Never remove protections to force a move."
    ],
    "tables": [
      {
        "title": "PVC metadata · rebuilding the original claim",
        "columns": [
          "PVC metadata",
          "What happens",
          "Why it matters"
        ],
        "rows": [
          [
            "Source labels and annotations",
            "Copy eligible key/value pairs to the rebuilt PVC.",
            "The app gets its original labels and settings on the new claim."
          ],
          [
            "Staging PVC keys",
            "Do not merge them. A staging-only key or a different staging value does not trigger the PV merge rule.",
            "The temporary claim is a separate object. Check its eligibility too."
          ],
          [
            "Skipped and driver keys",
            "Omit these source keys from the rebuild. Kubernetes and the driver can add fresh state.",
            "Old binding hints or a legacy class annotation could point back to the previous volume."
          ],
          [
            "Name and binding",
            "Keep the name, namespace, access modes and storage request. Use the target class and PV. Expect a new UID.",
            "A saved reference to the old UID identifies a different claim. Verify the new binding."
          ],
          [
            "K8ator markers",
            "K8ator sets run and rebuild markers for this move. Other `k8ator.example/` keys do not all share one rule.",
            "Recovery uses these markers to identify the claim it created. Do not set or copy them yourself."
          ]
        ]
      },
      {
        "title": "PV metadata · merging into the destination volume",
        "columns": [
          "PV metadata",
          "What happens",
          "Why it matters"
        ],
        "rows": [
          [
            "Transfer key missing on the destination",
            "Add the source value.",
            "The source policy follows the data."
          ],
          [
            "Transfer key with equal values",
            "Keep the matching value.",
            "Both PVs already agree."
          ],
          [
            "Transfer key with different values",
            "Stop with a PV metadata conflict.",
            "Replacing the value could silently change an application or backup policy."
          ],
          [
            "Destination-only transfer key",
            "Stop even when the source has no value for that key.",
            "An extra policy on the destination may change how the app or a controller behaves."
          ],
          [
            "Skipped and driver keys",
            "Leave the destination’s own values in place. Do not copy the source values or count differences as transfer conflicts.",
            "The destination keeps its storage identity and controller state. K8ator updates the claim reference separately."
          ]
        ]
      }
    ],
    "markersTitle": "How to read K8ator markers",
    "markers": [
      "The preview puts two PVC annotations, `k8ator.example/group-cutover-rebuild` and `k8ator.example/handoff-creation-id`, in controls. This display rule is separate from the two exact skipped keys. The group workflow writes its own rebuild and creation identities.",
      "Under `k8ator.example/`, a group run sets the `group-cutover-run` label and the `group-cutover-rebuild` and `group-cutover` annotations. It can use `binding-pending` temporarily and record `storage-class-conflict` for a legacy class mismatch. The separate block workflow sets `block-cutover-run` and `block-cutover-rebuild` for its run. Treat these fields as recovery state."
    ],
    "demoTitle": "Example · moving shop orders",
    "demo": [
      "Read these YAML excerpts as examples only. Do not apply them. The source PV uses `csi.old.example` and the destination uses `csi.new.example`. The snippets show selected fields and omit runtime IDs, K8ator markers and any fresh controller entries.",
      "The temporary PVC never supplies the app settings. The name `orders` stays the same. Its volume changes from `orders-old` to `orders-fast`. On the destination PV, `team` already matches. K8ator adds `tier` and the backup annotation while retaining the new driver’s pool and provisioner."
    ],
    "examples": [
      [
        "Source PVC before the switch",
        "kind: PersistentVolumeClaim\nmetadata:\n  namespace: shop\n  name: orders\n  labels:\n    team: shop\n  annotations:\n    example.org/purpose: orders\n    pv.kubernetes.io/bind-completed: \"yes\"\n    old.example/pool: blue\nspec:\n  storageClassName: standard\n  volumeName: orders-old"
      ],
      [
        "Rebuilt PVC after the switch",
        "kind: PersistentVolumeClaim\nmetadata:\n  namespace: shop\n  name: orders\n  labels:\n    team: shop\n  annotations:\n    example.org/purpose: orders\nspec:\n  storageClassName: fast\n  volumeName: orders-fast"
      ],
      [
        "Source PV before the switch",
        "kind: PersistentVolume\nmetadata:\n  name: orders-old\n  labels:\n    team: shop\n    tier: gold\n  annotations:\n    example.org/backup: daily\n    old.example/pool: blue"
      ],
      [
        "Destination PV before the merge",
        "kind: PersistentVolume\nmetadata:\n  name: orders-fast\n  labels:\n    team: shop\n  annotations:\n    new.example/pool: green\n    pv.kubernetes.io/provisioned-by: csi.new.example"
      ],
      [
        "Destination PV after the merge",
        "kind: PersistentVolume\nmetadata:\n  name: orders-fast\n  labels:\n    team: shop\n    tier: gold\n  annotations:\n    new.example/pool: green\n    pv.kubernetes.io/provisioned-by: csi.new.example\n    example.org/backup: daily"
      ],
      [
        "Conflict · alternate destination PV before the merge",
        "kind: PersistentVolume\nmetadata:\n  name: orders-fast\n  labels:\n    team: sales\n    region: east"
      ]
    ],
    "stopTitle": "When to stop and review again",
    "stop": [
      "In the last example, `team` differs and `region` exists only on the destination. Either one blocks the merge. Do not assume the source wins. Check which system owns each key and why. Confirm the intended policy with the app and storage owners.",
      "Before a run, correct a genuine mistake in the owning configuration with approval, or choose a compatible unused destination. Never delete keys blindly. Refresh inventory, check the claim and PV UIDs again and repeat Review or the terminal preview. Compare values privately and resolve blockers before approval.",
      "After capture, a change to transferable source PVC labels or annotations, claim ownership or transferable source PV metadata checked against its saved fingerprint can stop the switch. K8ator checks the live PV merge again. A previous preview cannot override those checks.",
      "If a run has started, keep the app stopped during a failed switch. Preserve both volumes and the run record. Check which names and UIDs are bound and use the existing run’s recovery procedure. Do not start a second migration, clear a lock or recreate a missing claim by hand. Verify the new binding, required metadata and data before restarting."
    ]
  };
  const workloadColumns = ["Workload / controller", "Stop or pause", "Restart or resume", "Default Quickstart", "Required Helm settings", "What was tested"];
  const workloadRows = [
    ["Deployment", "Select the Deployment to scale it to zero. Check for another manager first.", "Choose restart to restore the saved replica count. Check the new Pods.", "Yes, for an eligible Deployment.", "None extra for scaling alone.", "0.2.0 live, scoped NFS. Two replicas restored. 0.2.1-beta.1 defaults, eight EKS cases and one Talos case recovered after Cancel. Earlier preview on EKS, 51 restored replica checks across 29 completed plans after selected stop and requested restart."],
    ["Standalone ReplicaSet", "Select the set if it has no owner and uses the source PVC.", "Choose restart to restore its saved replicas. Check the replacement Pods.", "Yes, if eligible.", "None extra.", "Earlier live test, Dec 14, 2026. Same set identity. A new Pod read 20,000 records."],
    ["ReplicaSet owned by a Deployment", "Select the parent Deployment. K8ator rejects a direct request for its child.", "Restart the Deployment. It manages its ReplicaSets.", "Parent only.", "None extra for the parent alone.", "0.2.1-beta.1 simulation rejected child selection. No independent restart."],
    ["StatefulSet", "Use an approved set with both retention settings at `Retain`. Otherwise plan a safe external stop.", "After verification restore replicas. If the template changed, check the new set identity and each numbered PVC.", "No built-in approval for scaling or template changes.", "Explicit `watchNamespaces` and a named `workloadPolicies` entry.", "0.2.0 live, scoped NFS. Same template, two replicas restored. Earlier preview on EKS, scoped ext4. Two one-pass moves replaced the set and restored two replicas each. Quickstart refused an unapproved change. A two-stage attempt stopped before shutdown on the earlier build. Later pre-release EKS test, explicit policies. Two-stage RBD to NFS and NFS to RBD passed. One-pass EBS gp3 to RBD and RBD to gp3 passed with label verification."],
    ["Standalone Pod", "If offered, select graceful eviction of the exact Pod. Respect disruption limits. Save its manifest first.", "Recreate the Pod yourself. No controller replaces it.", "Eviction only, if eligible.", "None extra.", "0.2.1-beta.1 simulated eviction and identity checks. No confirmed live eviction."],
    ["DaemonSet", "A Pod template that uses the PVC blocks the move even with no Pods. Resolve that reference outside K8ator.", "Restore the reviewed configuration yourself. Check each node.", "No.", "No setting enables it.", "0.2.1-beta.1 code check only. No live automation."],
    ["Job", "Wait for completion or failure and cleanup of its Pods. An unfinished Job still blocks the move.", "Decide whether another run is safe. Check for duplicate work.", "No.", "No setting enables it.", "0.2.1-beta.1 simulated active, unfinished and finished Jobs. No live automation."],
    ["CronJob", "Suspend future runs and check existing Jobs. Even suspended, a template referencing the PVC blocks the move. Resolve it externally.", "Review missed runs before you restore the schedule.", "No.", "No setting enables it.", "0.2.1-beta.1 simulated blocking check for raw block. No live automation."],
    ["HorizontalPodAutoscaler (HPA)", "Resolve the conflicting scale target outside K8ator. Zero replicas do not clear this check.", "Restore autoscaling yourself once the app is healthy.", "No.", "No setting enables it.", "0.2.1-beta.1 simulated blocking check for raw block. No live automation."],
    ["Flux HelmRelease", "Select the approved app to pause a top-level HelmRelease via `spec.suspend`. Stop the app separately.", "Request resume. Check the class value, original pause setting and Flux readiness.", "No. Scoped only.", "Named policy with `manager.kind` set to `HelmRelease`, `manager.name` and `manager.classPath` starting with `values.`", "Earlier live tests included Flux helm-controller 1.7.3. The Git-backed path tested then is retired."],
    ["Flux Kustomization", "Coordinate the pause and desired state in Git yourself. Stop if ownership checks still fail.", "Resume externally and check the applied revision and storage class.", "No.", "Rejected as a policy manager.", "Earlier live Flux Kustomize controller 1.10.3 test. Git-backed path retired."],
    ["Argo CD Application", "Coordinate sync and desired state in Git yourself. Check parent applications too.", "Resume sync externally. Confirm the intended revision and class.", "No.", "Rejected as a policy manager.", "Earlier live Argo CD 3.6.6 test included a changed branch. Git-backed path retired."],
    ["Compatible custom operator", "Select the approved app to pause its named manager via `spec.paused`. Stop the app separately.", "Request resume. Check that the operator observed the updated configuration.", "No. Scoped only.", "Named policy and `manager` with kind, name, group, version, plural and `classPath`.", "Earlier live test, Dec 12, 2026. One test operator paused, changed class and resumed after a permissions retry."]
  ];
  const workloadGuide = [
    "For a managed filesystem migration, start with the Pod that uses the PVC. Follow its owner to the app you need to stop. A controller can replace a Pod you delete. A GitOps service can undo your changes by reapplying settings from Git.",
    "In Applications and GitOps, choose which apps K8ator should stop and which you will stop yourself. Scaling to zero stops all replicas of that app. Pausing a manager is a separate choice and leaves existing Pods running. Stop all apps, Jobs and clients you manage yourself before a one-pass copy or before the final sync of a two-stage copy.",
    "Wait for the Pods to finish and for Kubernetes and the storage driver to release their mounts. A replica count of zero alone proves neither. If a Pod still references the claim or a disk stays attached where it must detach, investigate before proceeding. Never force a detach to get past a check.",
    "After the switch, run Verify data. Only after it passes, choose Restart workloads or Resume reconciliation when offered. Either can start changes immediately. K8ator does not reopen the app unattended. Restore anything you stopped yourself and check a recent record in the app.",
    "The three initial 0.2.1-beta.1 checks used manual shutdown and independent reader Pods. Later tests with that release restored Deployments after Cancel on a failed copy. An earlier preview also exercised a separate restart after a successful switch. A later pre-release build completed four scoped StatefulSet moves on EKS. Those tests used explicit policies and preceded the Beta 2 packages. Simulations use test objects. Results apply only to the build and setup shown."
  ];
  const workloadNotes = [
    "Use an explicit `watchNamespaces` list for `workloadPolicies`. Name the exact namespace, kind and name of one Deployment or StatefulSet. For manager control, use one approved app and its claims per run. The manager must be in the same namespace with no parent managing it.",
    "Set `manager.classPath` relative to `spec`. For example, `values.persistence.storageClass` selects `spec.values.persistence.storageClass` in a HelmRelease. `storage.className` selects `spec.storage.className` in a compatible custom resource. Check the real field first. K8ator can update one existing class field in Kubernetes. It cannot change Git.",
    "For a StatefulSet, check `spec.persistentVolumeClaimRetentionPolicy`. Both `whenScaled` and `whenDeleted` must effectively be `Retain`. This is separate from a PV’s reclaim policy. A class change can recreate a stopped, top-level set. A nested set needs its owning operator. Include every existing numbered claim for each changed template, even for scaled-down replicas, with one destination class per template. The two scoped ext4 tests used `fileOwnerNamespaces`, a tokenless `fileWorkerServiceAccount`, a writable `stateStorageClass` and `verifySELinuxLabels: true` alongside the named workload policy. Both retained the Pod template. The security label check cannot change labels. If staging is mistaken for a numbered claim, stop and preserve both claims. An earlier preview mistook a staging name ending in -0-new for a numbered claim. This build checks for a decimal ordinal at the end of the whole name. An explicit claim reference still counts. Keep retained ordinals in scope and never include staging as a source. The four scoped retests each moved two claims. One started at replica 7 and included replica 8. All eight replacement Pods read their own data after verification and a requested restart. All eight retained originals passed independent reads.",
    "If a manager or a scheduled task can undo a stop, resolve that conflict with its owner. A manual pause alone may still fail the ownership check. Keep the tracking metadata intact. After resuming, confirm that the live configuration agrees with the intended state.",
    "The scoped 0.2.0 NFS runs covered KubeKey with Kubernetes 1.37.4, OpenShift 4.22.26, Talos 1.14.8 and EKS with Kubernetes 1.35.11. The Deployment and StatefulSet kept their identities and templates. These results do not qualify other controllers or a new release."
  ];
  const columns = ['Parameter','Input format and possible inputs','Description','Default if omitted'];
  const references = [
    {group:"Helm chart", name:"Namespaces and operator access", topics:["login", "security", "controller", "namespace", "discovery"], rows:[
      ["`watchNamespaces`", "List of unique DNS labels, 1–63 characters each. Use existing trusted app namespaces.", "A nonempty list limits migration to those namespaces and disables cluster discovery. Keep the controller namespace separate.", "`[]` uses `quickstart` to choose the discovery mode."],
      ["`quickstart`", "Boolean `true` or `false`.", "With an empty namespace list, true enables migration in eligible current and future app namespaces. False gives read-only cluster inventory. An explicit namespace list takes precedence.", "`true`"],
      ["`confirmScopeChangeForRevision`", "Integer of 2 or greater matching the intended Helm upgrade revision.", "For upgrades into Quickstart or inventory only, confirm the exact revision Helm requests after resolving active work and reviewing the grants. Omit on later upgrades.", "Unset. Required when entering either discovery mode from a different mode or when the previous Deployment is missing."],
      ["`operators`", "List of objects with `kind` and `name`.", "Grants console discovery and port forwarding in the release namespace.", "`[]`. Supply access separately."],
      ["`operators[].kind`", "Case-sensitive `User` or `Group`.", "Selects the Kubernetes RBAC subject type.", "Required per entry."],
      ["`operators[].name`", "Nonempty Kubernetes principal string. Excludes `system:anonymous`, `system:authenticated`, `system:unauthenticated` and `system:serviceaccounts`.", "Names the exact user or group. Avoid broad groups.", "Required per entry."],
      ["`consoleUsers`", "Unique lowercase DNS labels, 1–49 characters each, in a list. Each must match a direct `User` in `operators`.", "Enables named console sign-in. Group membership alone cannot authorize a login.", "`[]`. No in-browser login prompt."]
    ], notes:[
      "The console Role allows reading the controller Deployment, reading and watching Pods and opening Pod port forwards in the release namespace. Keep that namespace dedicated. With `consoleUsers` empty, anyone who can reach the open forward can use the dashboard. With named logins, each approved user can request a token for their own `k8ator-login-<name>` account. The controller needs permission to create TokenReviews. Named logins identify submissions but share one controller's operational scope."
    ]},
    {group:"Helm chart", name:"Registry references", topics:["images"], rows:[
      ["`image`", "Mapping of repository, version and pull settings below.", "Configures the core and SMB worker images. Each nested override changes only that setting.", "Packaged settings below."],
      ["`image.repository`", "Image repository string without tag or digest.", "Selects the controller and general workers.", "`ghcr.io/wagz123/k8ator`"],
      ["`image.smbRepository`", "Image repository string without tag or digest.", "Selects the SMB worker image separately.", "`ghcr.io/wagz123/k8ator-smb`"],
      ["`image.tag`", "Quoted string up to 128 characters. First character is a letter, digit or underscore. Remaining characters may also include dots and hyphens.", "Selects the tag for both repositories unless that image has a digest.", "`\"\"` resolves to chart appVersion `0.2.1-beta.2`."],
      ["`image.digest`", "Empty string or `sha256:` plus exactly 64 lowercase hexadecimal digits.", "Pins the core image and overrides its tag.", "`\"\"`. Use the effective tag."],
      ["`image.smbDigest`", "Empty string or `sha256:` plus exactly 64 lowercase hexadecimal digits.", "Pins the SMB worker independently. Use its own digest.", "`\"\"`. Use the effective tag."],
      ["`image.pullPolicy`", "`Always`, `IfNotPresent` or `Never`.", "Controls registry lookup and cache use for the controller, coordinator and workers. With `Never`, preload each image on every eligible node.", "`IfNotPresent`"],
      ["`image.pullSecrets`", "List of unique registry Secret names. Use lowercase DNS subdomains up to 253 characters.", "References existing Secrets by name. Supply each Secret in every namespace in which the Pod may run.", "`[]`. The chart adds no pull Secrets."]
    ], notes:[
      "Core and SMB worker images support Linux AMD64 and ARM64. For a mixed-architecture cluster, pin a verified multi-platform index covering the intended nodes or restrict deployment to compatible nodes. The optional SMB coordinator uses its own complete image reference and runs on Linux AMD64. A core or SMB worker digest does not pin that coordinator.",
      "The controller passes pull settings to K8ator's own workload Pods. The SMB coordinator also needs matching references in its site policy. Account for its separate executor namespaces. Kubernetes resolves pull Secrets locally in each Pod's namespace. The chart does not provision or copy credentials."
    ]},
    {group:"Helm chart", name:"Storage, placement and retries", topics:["clone", "fileRecovery", "unixNfs"], rows:[
      ["`cloneDrivers`", "List of exact CSI driver names, for example `[\"disk.example.org\"]`.", "Approves temporary copies for qualified driver and class combinations. Validate live cloning, quota and cleanup first.", "`[]`. No approved clone driver."],
      ["`parallelDrivers`", "List of exact CSI driver names.", "Approves parallel work on independent dynamic volumes. Enables CSINode reads. Clone approval is separate.", "`[]`. No driver approval for parallelism."],
      ["`sharedFilesystems`", "List of kernel filesystem names with 1–32 lowercase letters, digits, underscores or hyphens. See exclusions below.", "Approves additional shared POSIX paths. Use kernel mount types, not class or driver names.", "`[]`. No additional types."],
      ["`stateStorageClass`", "StorageClass name string or `\"\"`. Require filesystem support and immediate binding for SMB ledgers.", "Selects run-state or resume-ledger storage. Configure it for classless destinations and Unix network moves.", "`\"\"`. Ordinary groups use the first filesystem target class or classless state. SMB ledger provisioning uses the cluster default if available."],
      ["`filesystemStartupRecovery`", "`auto`, `true` or `false`.", "Controls POSIX startup write permits. Auto tests admission, true requires the permit and false disables this mechanism.", "`auto`"],
      ["`bulkVolumeInventory`", "Boolean `true` or `false`.", "With explicit scope this enables PV listing for groups of 16 or more pairs. Quickstart grants the controller list access at install. For a Quickstart run, listing also needs separate approval. Run writes stay limited to named PVs.", "`false`"],
      ["`copyNode`", "Kubernetes Node name string or `\"\"`.", "Places eligible workers on a common node. Verify topology and capacity. Fixed placement can restrict recovery.", "`\"\"`. No chart-selected node."],
      ["`parallelCopies`", "`auto` or integer 1–200 pairs. Fixed values above 1 require `copyNode`.", "Limits active pairs in one plan. Use 1 to serialize. Dashboard and placement limits can lower the actual count.", "`auto`. Computed from placement, capacity and pressure."]
    ], notes:[
      "With `auto`, K8ator submits an admission dry run for a worker with a read-only downward API volume. A 403 or 422 response can trigger a separate check of an ordinary worker. The ordinary worker must pass its own checks. An API outage, an unsafe mutation or a second refusal blocks the action. Set `true` if your policy requires the permit and should block on refusal. Set `false` to skip this optional startup mechanism.",
      "The worker must receive its own write approval. A pending worker that never started can be eligible for bounded replacement after identity and attachment checks. This option does not authorize replaying an arbitrary interrupted write. Preserve both copies and consult recovery when a run stops.",
      "Do not add built-in or unsupported types to `sharedFilesystems`. The runtime rejects `ext4`, `xfs`, `nfs`, `nfs4`, `cifs`, `smb`, `smb3`, `overlay`, `tmpfs` and `fuse` in this list. Additional approved kernel mounts require Linux ACL support on both sides, whole volumes, checked root identities and controls that prevent other apps and clients from changing the files. A list entry alone does not enable native NFSv4 ACLs or Windows security descriptors."
    ]},
    {group:"Helm chart", name:"Controller-wide admission limits", topics:["copySharing", "parallel", "performance"], rows:[
      ["`copyBudget`", "Object with only `maxCopies`, `maxSwitches` and `businessHours` as optional keys.", "Shares admission limits across this controller's plans.", "`{}`. No extra budget cap."],
      ["`copyBudget.maxCopies`", "Integer 1–100000 active copy pairs.", "Caps simultaneous copies across plans. Smaller capacity and plan limits still apply.", "Absent. No configured all-day copy ceiling."],
      ["`copyBudget.maxSwitches`", "Integer 1–100000 concurrent switches.", "Caps claim switches across plans. Eligible raw groups also use slots for independent checks.", "Absent. No configured shared switch ceiling."],
      ["`copyBudget.businessHours`", "Object containing exactly the four fields below.", "Applies a time-dependent copy ceiling. Does not change the switch ceiling.", "Absent. No time-based cap."],
      ["`copyBudget.businessHours.days`", "Nonempty list of unique ISO weekday integers, Monday `1` through Sunday `7`.", "Sets the UTC start days. Overnight intervals belong to the start day.", "Required with `businessHours`."],
      ["`copyBudget.businessHours.startUTC`", "Quoted 24-hour UTC string `\"HH:MM\"`, `\"00:00\"`–`\"23:59\"`.", "Includes the specified starting minute.", "Required with `businessHours`."],
      ["`copyBudget.businessHours.endUTC`", "Quoted 24-hour UTC string `\"HH:MM\"`, distinct from `startUTC`.", "Excludes this ending minute. An earlier time crosses midnight.", "Required with `businessHours`."],
      ["`copyBudget.businessHours.maxCopies`", "Integer 1–100000 active pairs.", "Limits new copy admissions inside the interval. The smaller configured ceiling wins.", "Required with `businessHours`."]
    ], notes:[
      "The optional `copyBudget` object defaults to `{}`. Without it the controller still adapts to node capacity, API latency and storage progress. A budget limits admission across participating plans under this controller. Separate controllers and standalone workers can consume additional resources.",
      "A limit changes new admissions. Running helpers can finish and a partially switched claim must be reconciled. A ceiling of 1 for switches does not ensure that only one application stops at a time. An eligible group switches at most eight names concurrently. Storage and API pressure can lower the effective number. To prevent new work entirely, coordinate submissions and schedules with the operator. Zero is not a valid budget."
    ]},
    {group:"Helm chart", name:"Worker identities and metadata", topics:["workerAccess"], rows:[
      ["`fileOwnerNamespaces`", "List of names in `watchNamespaces`.", "Approves owner-preserving file workers running as UID 0 only in these trusted namespaces.", "`[]`. No namespace authorized."],
      ["`fileWorkerServiceAccount`", "Existing dedicated DNS label up to 63 characters or `\"\"`. A name requires approved file owner namespaces.", "Selects a tokenless file worker identity. The chart does not create or authorize it.", "`\"\"`. No dedicated file account selected."],
      ["`probeWorkerServiceAccount`", "Existing dedicated DNS label up to 63 characters or `\"\"`. Must differ from the file account when set.", "Selects a tokenless non-root account for probes, placement and applicable raw helpers.", "`\"\"`. No dedicated probe account selected."],
      ["`rawDeviceOwnerNamespaces`", "Unique list of names in `watchNamespaces`.", "Creates a tokenless `k8ator-device-owner` account without role grants in each listed namespace. Allows eligible raw workers to open root-owned devices as UID 0.", "`[]`. No raw owner exception."],
      ["`verifySELinuxLabels`", "Boolean `true` or `false`. Enabling requires `fileWorkerServiceAccount`.", "Checks uniform visible inode labels for eligible ext4 or XFS moves. Does not set labels. Incompatible with the Unix network path.", "`false`"]
    ], notes:[
      "Use different DNS labels up to 63 characters for the probe and file accounts. Neither can be `default`. Keep `k8ator-device-owner` separate when raw ownership is enabled. The file and probe accounts and their admission rules are site responsibilities. An approved account does not guarantee that the worker can read or reproduce every inode. Test data access independently."
    ]},
    {group:"Helm chart", name:"Workload owners and reconcilers", topics:["apps", "gitops", "scale"], rows:[
      ["`workloadPolicies`", "List of objects, one per approved workload.", "Authorizes specific workload or manager changes. Repeated entries for one owner are ambiguous.", "`[]`. No policy entries."],
      ["`workloadPolicies[].namespace`", "Name from `watchNamespaces`.", "Identifies the namespace shared by the workload and its manager.", "Required per entry."],
      ["`workloadPolicies[].kind`", "`Deployment` or `StatefulSet`.", "Selects the workload type. StatefulSet policy grants additional template replacement permissions.", "Required per entry."],
      ["`workloadPolicies[].name`", "Exact workload name, a DNS subdomain up to 253 characters with labels up to 63 characters.", "Scopes the operation to the intended workload.", "Required per entry."],
      ["`workloadPolicies[].manager`", "Object describing a supported manager.", "Authorizes the named reconciler. Coordinate external repositories separately.", "Absent. No manager authorized by this entry."],
      ["`workloadPolicies[].manager.kind`", "`HelmRelease` or a compatible alphanumeric custom kind. `Application` and `Kustomization` are rejected.", "Chooses the manager API profile.", "Required with `manager`."],
      ["`workloadPolicies[].manager.name`", "Exact resource name, a DNS subdomain up to 253 characters with labels up to 63 characters.", "Scopes additional read and patch rights to this manager.", "Required with `manager`."],
      ["`workloadPolicies[].manager.classPath`", "Dotted path under `spec`. Segments contain letters, digits, underscores or hyphens. Exclude roots `suspend` and `paused`. HelmRelease requires `values.` followed by the path.", "Identifies an existing storage class field. Omit the `spec.` prefix.", "Required with `manager`."],
      ["`workloadPolicies[].manager.group`", "Dotted DNS API group outside reserved groups. No `.k8s.io` suffix for custom groups.", "Identifies the API group for a custom manager.", "Required for custom managers. HelmRelease uses `helm.toolkit.fluxcd.io`."],
      ["`workloadPolicies[].manager.version`", "Served API version such as `v1`, `v1alpha1` or `v2beta3`. Use digits after `v` and after an optional `alpha` or `beta`.", "Selects the served manager API version.", "Required for custom managers. HelmRelease uses `v2`."],
      ["`workloadPolicies[].manager.plural`", "Lowercase plural, at least two characters, starting with a letter and continuing with letters or digits.", "Names the API resource for manager RBAC and requests.", "Required for custom managers. HelmRelease uses `helmreleases`."]
    ], notes:[
      "`workloadPolicies` defaults to `[]`. Each entry authorizes one named workload in a watched namespace. Use one migration per managed workload. Repeated entries for the same workload are ambiguous.",
      "For HelmRelease, K8ator uses `helm.toolkit.fluxcd.io/v2` and the `helmreleases` resource. Custom managers must support the expected pause and observed-generation behavior. No path in this chart grants Git repository access. Resolve external reconciliation outside K8ator."
    ]},
    {group:"Helm chart", name:"SMB coordination", topics:["smbSetup", "portableSmb", "private"], rows:[
      ["`privateHandoffs`", "Boolean `true` or `false`.", "Creates the handoff queue ConfigMap and scoped Role and RoleBinding. A queue alone cannot move a share.", "`false`"],
      ["`smbCoordinator`", "Mapping of the fields below.", "Configures the optional coordinator, separate from the SMB worker.", "Packaged settings below, disabled."],
      ["`smbCoordinator.enabled`", "Boolean `true` or `false`. Requires `privateHandoffs: true` when enabled.", "Deploys one Linux AMD64 coordinator replica.", "`false`"],
      ["`smbCoordinator.image`", "Nonempty image reference string with approved tag or digest.", "Chooses the coordinator independently of `image.tag` and worker digests.", "`ghcr.io/wagz123/k8ator-coordinator:0.2.1-beta.2`"],
      ["`smbCoordinator.serviceAccount`", "Existing dedicated ServiceAccount name in the release namespace. Exclude `default` and `k8ator-controller`.", "Supplies the separately authorized coordinator identity.", "`\"\"`. Required when enabled."],
      ["`smbCoordinator.siteSecret`", "Name of an existing immutable Secret in the release namespace.", "Supplies the `site.json` policy. Enter only the resource name.", "`\"\"`. Required when enabled."],
      ["`smbCoordinator.stateClaim`", "Name of an existing dedicated writable PVC in the release namespace.", "Persists private state. The non-root coordinator must create and reopen a mode `0700` directory.", "`\"\"`. Required when enabled."]
    ], notes:[
      "This workflow assumes that the selected application in this cluster is the only application that can change the data. The administrator must exclude direct clients and other clusters. Worker and verifier identities are separate from storage administration accounts. Verify controller, executor, storage and network access before submitting an action."
    ]},
    {group:"Helm installation", name:"Base values example", topics:["helm"],
      intro:"The complete Helm values reference lists every chart field, including nested policies. This small starting set is enough to check which namespaces the controller can reach, who can open the console and which image it will run.", rows:[
      ["`watchNamespaces`", "List of existing trusted app namespaces. Replace `<your-app-namespace>` with the NAMESPACE from `kubectl get pvc -A`.", "Providing a nonempty list restricts migration to these apps. Keep the controller separate.", "`[]` uses `quickstart`."],
      ["`quickstart`", "Boolean `true` or `false`.", "With an empty list, choose true for migration in eligible app namespaces or false for inventory only.", "`true`"],
      ["`operators`", "List of `kind` and `name` objects, using Kubernetes `User` or `Group` principals.", "Grants console discovery and port forwarding. The example grants one named user access.", "`[]`. Arrange access separately."],
      ["`image.repository`", "Repository string without a tag or digest.", "Selects the controller and core worker repository.", "`ghcr.io/wagz123/k8ator`"],
      ["`image.smbRepository`", "Repository string without a tag or digest.", "Selects the separate SMB worker repository.", "`ghcr.io/wagz123/k8ator-smb`"],
      ["`image.tag`", "Quoted registry tag such as `\"0.2.1-beta.2\"`.", "Selects the core and SMB worker version unless the corresponding digest is supplied.", "`\"\"` resolves to `0.2.1-beta.2` for this chart."],
      ["`image.pullPolicy`", "`Always`, `IfNotPresent` or `Never`.", "Controls image retrieval. With `Never` the image must already be on the node.", "`IfNotPresent`"],
      ["`image.pullSecrets`", "List of distinct registry Secret names.", "Adds references in each applicable Pod's own namespace.", "`[]`"],
      ["`parallelCopies`", "`auto` or integer 1–200. Values above 1 need `copyNode`.", "Sets a per-plan copy ceiling.", "`auto`"],
      ["`filesystemStartupRecovery`", "`auto`, `true` or `false`.", "Probes for, requires or skips the startup write permit on supported POSIX workers.", "`auto`"]
    ]},
    {group:"Helm installation", name:"Helm 3 install flags", topics:["helm"],
      intro:"These flags apply to the Helm 3 install command. Run `helm install --help` on your client to check its version and waiting behavior.", rows:[
      ["`-n, --namespace`", "Kubernetes namespace name such as `k8ator-system`.", "Places the Helm release and controller in a dedicated namespace. Keep applications separate.", "Helm's configured namespace, otherwise the current context namespace or `default`. Specify a dedicated namespace explicitly."],
      ["`--create-namespace`", "Boolean flag.", "Creates the release namespace if needed. Explicitly listed app namespaces must already exist.", "Off. The release namespace must exist."],
      ["`-f, --values`", "Path to a YAML values file or URL. Repeat for overlays.", "Merges configuration in order. Later entries can replace earlier lists.", "The chart defaults to Quickstart."],
      ["`--wait`", "Boolean flag.", "Waits for installation readiness checks. Verify actual access and inventory afterward.", "Off in Helm 3 unless another flag enables waiting."],
      ["`--timeout`", "Duration such as `5m` or `300s`.", "Bounds Helm's waits for Kubernetes operations. It does not set a migration deadline.", "`5m0s`"]
    ]},
    {group:"Helm installation", name:"Fixed Pod resources", topics:["helm", "controller", "capacity"],
      intro:"The following fields describe the rendered Deployments. The chart provides no values override for them. Check the admitted Pods for any namespace policy changes. Allow additional space for temporary workers and state claims.", rows:[
      ["`spec.replicas`", "Fixed integer count for each enabled Deployment.", "Runs one controller and, when enabled, one separate SMB coordinator.", "`1` per enabled component."],
      ["`nodeSelector`", "Required node label matches set by each template.", "Restricts placement. Verify your image supports the node architecture.", "Linux for the controller. Linux AMD64 for the optional coordinator."],
      ["`resources.requests.cpu`", "Fixed Kubernetes CPU quantity in the controller container. `1000m` equals one CPU.", "Reserves scheduling capacity for the controller.", "`50m` for the controller. No coordinator CPU request in the chart."],
      ["`resources.requests.memory`", "Fixed memory quantity in the controller container, measured in binary mebibytes.", "Sets the memory request used for placement.", "`64Mi` for the controller. No coordinator memory request in the chart."],
      ["`resources.limits`", "Container CPU and memory limit map.", "A namespace LimitRange can supply limits or require explicit settings. Inspect admission results before proceeding.", "Absent from both chart Deployments."]
    ]},
    {group:"Dashboard", name:"Inventory filters and selection", topics:["inventory", "search", "namespace", "classFilter", "mode", "pick"],
      intro:"These are the initial settings in a fresh session. Inventory filters also limit Export JSON. They do not clear earlier selections.", rows:[
      ["Search inventory", "Text, case insensitive.", "Matches substrings in claim, namespace, PV, class, Pod, workload, driver and label data.", "Empty. Include all matches."],
      ["Filter by namespace", "One listed namespace or All namespaces.", "Narrows the displayed claims to one namespace. Cluster discovery includes empty namespaces.", "All namespaces."],
      ["Selectable only", "Checkbox in cluster inventory when migration access is available.", "Show only claims you can add to a plan. Earlier selections stay checked.", "Off."],
      ["Filter by StorageClass", "Listed class, Classless or All classes.", "Finds claims with a specific class or with no class.", "All classes."],
      ["Filter by volume mode", "Filesystem, Block or All modes.", "Separates mounted filesystems from raw devices.", "All modes."],
      ["Source selection", "Checkboxes for eligible claims. Select 1–200 in one namespace for a group plan.", "Select all takes visible eligible claims. Select workload can include claims hidden by the filters.", "None selected. Choose at least one."]
    ]},
    {group:"Dashboard", name:"Destination fields", topics:["plan", "destination", "target", "stage", "existing", "auto", "mapping"],
      intro:"For a new plan, choose where the bytes will go before setting the outage policy. If you reopen a draft or reselect a claim, check any choices the dashboard retained.", rows:[
      ["Destination type", "StorageClass, Existing PVC or Available manual PV for one source.", "Chooses dynamic provisioning, a named staging claim or a manual reservation.", "StorageClass."],
      ["Target StorageClass", "Exact class from the cluster list.", "Required to create a new dynamic target. For an existing staging claim check its bound class.", "No class selected. A bulk row with an existing target can use its bound class."],
      ["Staging PVC", "Unique PVC name in the source namespace. Use lowercase DNS subdomain syntax, up to 253 characters.", "Names the temporary destination. A source cannot serve as a target or share a target with another source.", "Computed as `{pvc}-stage`. The dashboard shortens long names and tries `-stage-2`, `-stage-3` and so on for known collisions."],
      ["Namespace", "Source namespace name.", "Scopes an existing destination claim. Cross-namespace moves are outside this workflow.", "Source namespace."],
      ["Existing staging PVC", "Exact name of a distinct, compatible, unused Bound PVC.", "Selects the approved destination by name. Check its UID independently.", "Required for Existing PVC."],
      ["Automatically create and bind missing target PVCs", "Checkbox on eligible managed plans.", "Allows missing claims to be requested when you submit. For network shares, connect storage before confirming the pair.", "Checked where creation is available."]
    ]},
    {group:"Dashboard", name:"Bulk edits", topics:["bulk", "pattern", "remove"],
      intro:"Only visible checked rows receive Apply to checked. Supply a class, a naming pattern or both.", rows:[
      ["Filter selected PVCs", "Case-insensitive substring.", "Matches namespace, PVC, source class, PV or workload in the plan.", "Empty. Show all rows."],
      ["Filter by volume mode", "All modes, Filesystem or Block.", "Restricts the rows available to the bulk edit.", "All modes."],
      ["Bulk edit selection", "Per-row checkbox or check all visible PVCs.", "Skips unchecked rows during an edit. Review still includes them.", "All rows checked."],
      ["Target StorageClass", "One listed class or Leave as set.", "Applies the same class to the checked, visible rows.", "Leave as set."],
      ["Pattern for checked PVCs", "Text containing `{pvc}`, such as `{pvc}-new`. Each result must be a valid, unique PVC name.", "Replaces each occurrence of the token with the source claim name.", "Blank. Keep the current staging names."]
    ]},
    {group:"Dashboard", name:"Application controls", topics:["apps", "scale", "scaleName", "evictions", "owners", "gitops"],
      intro:"For each app, job or client that can change the data, record who will stop it and confirm who can bring it back. Set copy options and run limits before review.", rows:[
      ["Have K8ator stop an app", "Checkbox for one claim.", "Ask K8ator to reduce the selected app to zero running copies before the offline copy or final sync. You still need to stop other apps or jobs that can change the data.", "Unchecked. You stop the app yourself."],
      ["Workload", "Eligible listed owner, or a Deployment name when the text field is shown.", "Identifies the single workload to scale down. Confirm the exact kind and name.", "First eligible choice when enabled. Enter the name if there is no list."],
      ["Who stops each app", "Manual stop by the operator, or automatic stop by K8ator for eligible apps.", "Choose who stops the app that writes to these claims. The choice applies to every claim the app uses.", "Manual stop by the operator."],
      ["Stop a standalone Pod gracefully", "Checkbox per eligible standalone Pod.", "Requests eviction before final copy. Save its definition and arrange recreation separately.", "Unchecked. You stop that Pod."],
      ["Pause the service that manages the app", "Checkbox when a manager is authorized.", "Ask the approved manager to pause so it cannot bring the app back early. Stop other apps, jobs and outside clients separately.", "Unchecked."],
      ["Approved workload", "A workload in this namespace with a configured manager policy.", "Identifies which workload's manager to pause.", "First eligible policy when pause is enabled. Verify the selection."]
    ]},
    {group:"Dashboard", name:"Copy method and run settings", topics:["plan", "method", "online", "offline", "runId", "parallel", "copySharing", "startRun"],
      intro:"The dashboard calculates the available methods from the selected volumes, their current consumers and the controller's policy. After changing a mapping, review the method again. An earlier choice may now be blocked.", rows:[
      ["Copy method", "One-pass copy or Two-stage copy when available.", "Sets when to stop the app and any other process that can change the data. Check the storage requirements for the selected profile.", "On a fresh plan, one pass for Unix network storage. Otherwise two stages when eligible, then one pass if available. Blocked if neither works."],
      ["Run ID", "For portable IDs use 1–40 lowercase letters, digits or hyphens, beginning and ending with a letter or digit.", "Identifies this operation. Preserve the same ID for status, evidence and recovery.", "Managed review generates `move-` plus a time-based suffix. Enter an ID in workflows that require one explicitly."],
      ["Concurrent copies", "Automatic or Manual on managed multi-claim plans.", "Shares capacity or caps this plan. Controller limits and placement still apply.", "Automatic."],
      ["Maximum copies for this plan", "Whole number from 1 through the smaller of the pair count and the controller plan maximum, up to 200.", "Caps simultaneous copy pairs. Switches have a separate limit.", "Required with Manual. Automatic computes the available concurrency."]
    ]},
    {group:"Dashboard", name:"Quickstart access for this run", topics:["workerAccess","unixNfs","block","startRun"],
      intro:"After staging is bound, review these optional settings against the named run and current volumes. Only approve access in a trusted namespace. Security policy can still refuse the Pod.", rows:[
      ["Allow owner access", "Unchecked or checked for the current plan.", "Allows limited user 0 access to preserve file ownership on the selected volumes. Requires a fresh review when identities change.", "Unchecked."],
      ["Temporary records StorageClass", "Name of a writable filesystem class.", "Stores transfer records separately from shared file data.", "Required for a Quickstart shared copy."],
      ["Device group number (GID)", "Integer 1 to 2147483647.", "Adds a verified group only to raw device workers for this direct run.", "No extra group."],
      ["Allow this run to list PVs", "Unchecked or checked for a file group of at least 16 pairs.", "Permits cluster-wide PV reads by the run account. The list includes unrelated volumes. Mutation stays limited to the selected volumes.", "Unchecked."]
    ]},
    {group:"Dashboard", name:"Open an existing run", topics:["lookup", "history", "executor", "manage", "private"],
      intro:"Selecting Open run in history fills in the identity. For a manual lookup, use the saved values from the original submission.", rows:[
      ["Namespace", "Exact watched workload namespace.", "Locates the original run alongside its claims.", "Required for lookup."],
      ["Run ID", "Exact recorded identifier.", "Fetches the saved run and its current status.", "Required for lookup. Never generate a new ID for recovery."],
      ["Executor namespace", "Exact executor namespace for a private NFS, SMB or two-node handoff.", "Routes status lookup to the private workflow. Use that workflow for subsequent actions.", "Blank for an ordinary controller run."]
    ]},
    {group:"Dashboard", name:"Time fields", topics:["schedule", "reschedule", "cancel", "smbGroup"],
      intro:"The browser converts local time to UTC. A nonexistent local minute during a clock change fails validation. For a repeated hour, check the saved UTC instant directly.", rows:[
      ["Schedule migration or final sync", "Checkbox on an eligible plan. Reserve an available manual PV first.", "Defers the one-pass start or the final stage of a two-stage migration.", "Unchecked. One pass can start on submission. A two-stage plan needs a later final action."],
      ["Start copy or Final sync", "Future date and time in the browser's local time zone, to the minute, for example `2030-05-20T22:30`.", "Opens the start window for the chosen operation.", "Required when scheduling is enabled."],
      ["Local time for Reschedule", "New future local date and time.", "Changes an existing pending group window when you submit the change.", "No replacement. The existing time remains in effect until changed or cancelled."],
      ["Start window", "Fixed duration of 900 seconds for the dashboard schedule.", "Limits how late a scheduled action can start. It does not limit copy duration.", "15 minutes. No duration field."],
      ["Stop the application at", "Optional future local date and time on a ready SMB stage or final action.", "Defers the requested stop. A stop more than 15 minutes late is skipped. Switch and restart require separate approvals.", "Blank. Start when ready."]
    ]},
    {group:"Storage", name:"Single reservation fields", topics:["manual", "manualName", "uid", "version"],
      intro:"All eight JSON fields are required. Use nonempty strings up to 253 characters, with the tighter limits below. The browser can fill several from the current inventory. The service checks these identities again, so a recreated object with the same name needs fresh review.", rows:[
      ["`namespace`", "Lowercase DNS label, at most 40 characters on this endpoint.", "Scopes both PVCs. The dashboard takes it from the source.", "Required."],
      ["`runId`", "Lowercase DNS label, 1–40 characters. Start and end with a letter or digit.", "Identifies this reservation. Keep the same value during checks.", "Required."],
      ["`sourceClaim`", "Source PVC name in DNS subdomain form.", "Identifies the bound claim being migrated.", "Required. Selected in Inventory."],
      ["`sourceUid`", "Current source PVC `metadata.uid` string.", "Detects replacement of the source PVC.", "Required. Read from inventory."],
      ["`destinationClaim`", "Distinct staging PVC name in DNS subdomain form.", "Names the claim that will reserve the volume.", "Required in JSON. The dashboard can suggest a name."],
      ["`destinationPv`", "Available PV name in DNS subdomain form.", "Selects an existing retained volume by name.", "Required."],
      ["`destinationPvUid`", "Exact PV `metadata.uid` string.", "Pins the chosen destination object.", "Required."],
      ["`destinationPvResourceVersion`", "Exact PV `metadata.resourceVersion` string. Treat it as opaque text.", "Detects changes since the PV was inspected.", "Required."]
    ]},
    {group:"Storage", name:"Batch reservation inputs", topics:["manualRows", "manual"],
      intro:"For a batch supply five fields per line in this order. Spaces, commas or tabs separate the fields. The pasted order is `sourceClaim destinationClaim destinationPv destinationPvUid destinationPvResourceVersion`. Use the same formats as for a single reservation. The dashboard adds source identities and prepares the batch in two steps.", rows:[
      ["`namespace`", "One workload namespace, a DNS label up to 40 characters.", "Applies to every source and staging claim in the batch.", "Required. Filled from the selection."],
      ["`runId`", "DNS label up to 40 characters.", "Identifies the batch. The service derives a separate ID for each row from pinned identities and batch context.", "Required. The dashboard sends `reserve-mapped`."],
      ["`rows`", "Array of 1–200 objects. Each contains the five pasted fields plus `sourceUid` and `sourcePvUid`.", "Requires unique claims and target volumes. Select opted-in sources and keep destinations separate from every source.", "Required. No empty batch."],
      ["`rows[].sourceUid`", "Current source PVC UID string, 1–253 characters.", "Pins the selected claim independently of its name.", "Required. Filled from inventory."],
      ["`rows[].sourcePvUid`", "Current source PV UID string, 1–253 characters.", "Pins the underlying volume separately from the PVC.", "Required. Filled from inventory."],
      ["`execute`", "JSON boolean `false` or `true`.", "False reviews mappings. True requests actual reservations after confirmation.", "Required. The dashboard reviews with `false` first."]
    ]},
    {group:"Storage", name:"Online copies and group snapshots", topics:["online", "groupPoint", "seedClass", "clone"],
      intro:"A temporary copy isolates the online read. A recovery snapshot is a separately retained point for the group.", rows:[
      ["Use temporary CSI copies while applications run", "Checkbox for a qualified two-stage CSI path.", "Reads an isolated clone or snapshot restore. Check driver approval, binding mode and quota first.", "Off for eligible direct reads. Selected and locked if isolation is required and available. Otherwise online work can be blocked."],
      ["VolumeSnapshotClass (optional)", "Compatible snapshot class name with Delete policy.", "Uses a snapshot and restore for each temporary copy.", "Blank. Direct PVC cloning when temporary copies are enabled."],
      ["Keep a recovery snapshot of all source disks together", "Checkbox for an eligible CSI group with at least two sources.", "Requests a retained group recovery point before final copy.", "Unchecked."],
      ["VolumeGroupSnapshotClass", "Exact compatible group snapshot class name.", "Selects the driver policy for the whole recovery point.", "Required if the group snapshot is selected."]
    ]},
    {group:"Storage", name:"Separate snapshot planner", topics:["snapshot", "snapClass", "snapUid", "restoreUid"],
      intro:"Use the inspector's planning controls when an administrator handles snapshot and restore creation. This planner always needs a class.", rows:[
      ["Step", "Plan snapshot, Plan restored claim or Verify restored binding.", "Chooses the next artifact or identity check.", "Plan snapshot."],
      ["Run ID", "DNS label, 1–40 lowercase letters, digits or internal hyphens.", "Connects all three steps to one operation.", "Required for each step."],
      ["VolumeSnapshotClass", "Name of the approved class matching the source driver.", "Identifies the snapshot policy to check.", "Required for each step."],
      ["Snapshot UID", "Observed `metadata.uid` of the created snapshot.", "Verifies the snapshot identity for restore planning and binding review.", "Required for the second and third steps. Omitted for the first."],
      ["Restored claim UID", "Observed `metadata.uid` of the restored PVC.", "Checks the actual restored binding before use.", "Required only for the third step."]
    ]},
    {group:"Storage", name:"Filesystem options and confirmations", topics:["links", "unixNfs", "profile"],
      intro:"The available controls depend on the bound pair. Changing a binding or permissions profile can clear earlier confirmations. Selecting a pair requests checks. For shared POSIX, both roots must have identical `user.*` names and values. Empty and missing are different. If the pair includes NFS and either tree contains `user.*` attributes anywhere, every NFS mount must negotiate `vers=4.2` and the values must read back exactly.", rows:[
      ["Preserve links", "Checkbox for supported ext4 or XFS disks, or links and Linux POSIX ACLs for eligible NFS.", "Requests link-aware scanning and reproduction. Confirm that both ends can represent the required metadata.", "Off on an ordinary disk or Unix-mode NFS plan. The shared POSIX and native ACL paths enable link handling as part of their profile."],
      ["Use the shared POSIX filesystem checks", "Checkbox for a qualified kernel share paired with another such share, NFS, ext4 or XFS. Bind mixed pairs first.", "Checks whole independent volumes, links, owners and Linux access lists. Use matching RWO with a disk. Two shares also allow matching RWX.", "Unchecked."],
      ["Preserve native NFSv4 access lists", "Checkbox for two compatible NFS shares.", "Preserves ordered rules with matching identities. Requires hard-link support and excludes symbolic links and separate audit lists.", "Unchecked. No native ACL preservation."],
      ["Permissions confirmation", "Checkbox for the stated permissions, ownership, link and file restrictions on the bound pair.", "Confirms the data fits the selected profile. Read the text again after changing options.", "Unchecked. Required before a network copy."],
      ["Confirm exclusive access to the share", "Checkbox confirming that only the planned applications will write.", "Confirm that other apps and machines cannot write to the share. This checkbox records your check. It cannot block those clients.", "Unchecked. Required before a network copy."]
    ]},
    {group:"Storage", name:"Raw destination controls", topics:["block", "fence", "rawRecovery"],
      intro:"The capacity policy applies to the actual device sizes. Check both devices independently even if their PVC requests match.", rows:[
      ["Destination capacity or Target geometry", "Same size (`exact`) or zero and verify extra space (`zero-tail`).", "Requires matching capacity or explicitly clears and verifies a larger tail. Neither option accepts a smaller target.", "`exact`. Require the same size."],
      ["Confirm other clients cannot write to the LUN", "Checkbox for a manual iSCSI LUN where offered.", "Confirm that every other app or host has stopped writing to these devices or has had its write access blocked. Keep that protection in place.", "Unchecked. Do not proceed where required until verified."]
    ]},
    {group:"Controller", name:"Admission settings", topics:["copySharing", "parallel"],
      intro:"Use the complete chart reference to check the nested fields. The first three limits count different operations. A lower plan limit or current capacity can further reduce throughput.", rows:[
      ["`parallelCopies`", "`auto` or integer 1–200. Above 1 requires `copyNode`.", "Sets the per-plan copy ceiling. The dashboard can lower the maximum.", "`auto`. Calculated from current conditions."],
      ["`copyBudget.maxCopies`", "Integer 1–100000 active pairs.", "Caps new copy admissions across controller plans.", "Absent. Adaptive limits still apply."],
      ["`copyBudget.maxSwitches`", "Integer 1–100000 simultaneous switches.", "Caps switch admission independently of copy capacity.", "Absent. No additional shared switch ceiling."],
      ["`copyBudget.businessHours`", "Object with unique ISO days 1–7, distinct UTC `HH:MM` start and end strings and integer `maxCopies` from 1 to 100000.", "Applies the smaller copy ceiling during the selected interval. Switches keep their own limit.", "Absent. No time-based cap."]
    ]},
    {group:"Controller", name:"State volume sizing", topics:["capacity", "classless", "stage", "smbRecovery"],
      intro:"Use these generated PVC fields to plan quota. Only `stateStorageClass` is a chart setting. These are separate from application data, the coordinator's private state claim and any worker-local scratch space.", rows:[
      ["`stateStorageClass`", "Filesystem StorageClass name or the empty string. Choose immediate binding for SMB ledgers.", "Selects state storage. Confirm the class can provision a fresh claim where the plan runs.", "`\"\"`. The two workflows resolve it differently below."],
      ["Run state `storageClassName`", "Computed class name or explicitly empty string.", "Places the group's filesystem state on the chosen class.", "First filesystem member's target class, otherwise `\"\"` for classless storage."],
      ["Run state `resources.requests.storage`", "Computed byte quantity with a 512 MiB minimum.", "Requests the larger of 512 MiB and four times the plan's scan scratch estimate.", "`512Mi` if the estimate is absent."],
      ["SMB ledger `storageClassName`", "Class name when specified.", "Places a separate resume ledger for the volume pair.", "Field omitted when no state class is configured. Kubernetes can assign its default class."],
      ["SMB ledger `resources.requests.storage`", "Computed byte quantity with a 64 MiB minimum.", "Requests the larger of 64 MiB and four times the index byte estimate.", "`64Mi` if the estimate is absent."],
      ["`accessModes`", "Fixed list `[ReadWriteOnce]` for both generated claims.", "Requires placement that supports access from one node at a time.", "`[ReadWriteOnce]`"],
      ["`volumeMode`", "Filesystem storage for both claims.", "Provides a mounted directory for persistent progress records.", "Explicit `Filesystem` for run state. Kubernetes supplies `Filesystem` for the SMB ledger."]
    ]},
    {group:"SMB", name:"SMB site policy", topics:["smbSetup", "smbRecovery"],
      intro:"The coordinator reads `site.json` from its immutable Secret. Use JSON booleans and only the supported keys. Keep this policy private. The Helm fields select the Secret and coordinator image. The site file also names the two worker images separately.", rows:[
      ["`kubernetesOnly`", "Boolean `true` only.", "Selects the in-cluster protection model. Do not add server administration settings.", "Required."],
      ["`console`", "String equal to the controller release namespace.", "Identifies the handoff queue's namespace.", "Required."],
      ["`namespaces`", "Nonempty object mapping each approved watched workload namespace to its actual UID string. Exclude the console namespace.", "Detects replaced or terminating namespaces. Copy the current UID from Kubernetes.", "Required."],
      ["`servers`", "Object keyed by canonical literal IP address, with one configuration per server.", "Restricts shares and data accounts to approved endpoints.", "Required."],
      ["`exclusive`", "Boolean `true` after you have blocked writes from other apps and clients.", "Confirms that only the selected app can write to the share. Setting this field cannot block another computer.", "Required for admission."],
      ["`fullEnumeration`", "Boolean `true` after testing visibility throughout both trees.", "Confirms the migration accounts can enumerate the full tree.", "Required for admission."],
      ["`sameSecurityDomain`", "Boolean `true` after checking identity compatibility.", "Confirms owners and access rules retain their meaning on the new share.", "Required for admission."],
      ["`excludeLocalDomains`", "Array of nonempty server-local SID domain strings. Use `[]` only after confirming no exclusions apply.", "Identifies local security domains to exclude from portable identities.", "Required for discovery and copy."],
      ["`image`", "Complete approved core image reference string with a tag or digest.", "Names the core helper image in the generated route.", "Required. No inheritance from Helm."],
      ["`smbImage`", "Complete approved SMB worker image reference string with a tag or digest.", "Names the SMB data worker in the generated route.", "Required. No inheritance from Helm."],
      ["`workerRecovery`", "Boolean `true` or `false`.", "Enables recovery for eligible interrupted workers after isolation checks.", "`true`"],
      ["`twoStage`", "Boolean `true` or `false`.", "Offers an online seed before the stopped final copy where eligible.", "`false`"],
      ["`trustOutOfService`", "Boolean `true` or `false`. Enable only with a trusted power-off procedure.", "Allows a qualifying out-of-service NoExecute taint and node state to serve as shutdown evidence. A missing node or timeout is insufficient.", "`false`. No taint-based recovery approval."],
      ["`targets`", "Object mapping approved namespaces to arrays of reserved target definitions.", "Can create a PVC for an already reserved static share. It cannot create the share itself.", "Absent. No target creation from slots."]
    ]},
    {group:"SMB", name:"SMB servers and accounts", topics:["smbAccess", "smbSetup"],
      intro:"Under `servers`, replace `<ip>` with the literal address. Each server entry has exactly four keys. The three account objects share the same fields. Substitute `mover`, `auditor` or `denied` for `<role>`. Keep application access in the separate node-stage Secret.", rows:[
      ["`servers.<ip>.shares`", "Object mapping watched namespaces to lists of exact whole-share names.", "Allows each namespace to use only the named shares on this endpoint.", "Required per server."],
      ["`servers.<ip>.mover`", "Data account object.", "Performs migration reads and writes.", "Required per server."],
      ["`servers.<ip>.auditor`", "Separate data account object.", "Checks the result independently.", "Required per server."],
      ["`servers.<ip>.denied`", "Separate negative-test account object.", "Verifies access is denied as expected.", "Required per server."],
      ["`<role>.username`", "Nonempty string. All three roles and the application need distinct usernames even after trimming and case folding.", "Selects the data identity for the role.", "Required for each role."],
      ["`<role>.password`", "Nonempty private string stored only in the protected policy.", "Authenticates the role. Exclude the policy from diagnostics and examples.", "Required for each role."],
      ["`<role>.authProtocol`", "`negotiate`, `ntlm` or `kerberos`. Check endpoint and environment support.", "Chooses the SMB authentication protocol for this account.", "`negotiate`"]
    ]},
    {group:"SMB", name:"SMB target reservations", topics:["portableSmb", "smbSetup"],
      intro:"Use these entries only when `targets` is configured. Each slot in `targets.<namespace>[]` names a prearranged share. The destination PV must be Available and retained with a claim reference for the future PVC and no claim UID.", rows:[
      ["`sourceUid`", "Source PVC UID string.", "Finds the approved source claim in this namespace.", "Required per slot."],
      ["`sourcePvUid`", "Bound source PV UID string.", "Checks which volume backs the source.", "Required per slot."],
      ["`claim`", "Unique destination PVC name, a Kubernetes DNS subdomain.", "Names the staging claim the coordinator can create.", "Required per slot."],
      ["`pv`", "Destination PV name, a Kubernetes DNS subdomain.", "Selects the reserved retained volume.", "Required per slot."],
      ["`pvUid`", "Destination PV UID string.", "Rejects a replacement volume under the same name.", "Required per slot."],
      ["`loginUid`", "UID string of the immutable destination node-stage login Secret.", "Pins the application's approved login for the target in this namespace.", "Required per slot."]
    ]},
    {group:"SMB", name:"SMB claim annotations and PV settings", topics:["smbAccess", "smbGroup", "portableSmb"],
      intro:"The first two fields belong under PVC `metadata.annotations`. The remaining fields describe the static PV's `spec`. Both shares must use matching mount options and independent backing.", rows:[
      ["`k8ator.example/group-cutover`", "Exact string `opt-in` on each approved claim.", "Makes a claim eligible for discovery.", "Absent. No approval."],
      ["`k8ator.example/smb-pair`", "Use one unique string on exactly two approved claims in the namespace.", "Groups the claim used by one Deployment with its unused partner.", "Empty grouping key. Unlabelled opted-in claims can be grouped together, so set a unique value."],
      ["`csi.driver`", "CSI driver name in DNS subdomain form.", "Identifies the approved SMB driver.", "Required."],
      ["`csi.volumeHandle`", "Nonempty driver volume identifier, distinct on the two PVs.", "Pins a volume in the driver.", "Required."],
      ["`csi.volumeAttributes.source`", "`//<literal-IP>/<share>`. Share name 1–80 letters, digits, underscores, hyphens or dots with no leading dot.", "Names one whole share. Other attributes and subpaths are refused.", "Required."],
      ["`csi.fsType`", "`cifs` or an empty string.", "Selects the SMB filesystem. Only the supported static layout is accepted.", "Treated as `cifs` by the binding check."],
      ["`csi.readOnly`", "Boolean `false` for this path.", "Allows access under the approved login and server policy.", "`false`"],
      ["`csi.nodeStageSecretRef`", "Object with `name` and `namespace` strings for the immutable application login Secret.", "References the login in the application namespace.", "Both fields required."],
      ["`mountOptions`", "Array containing `vers=3.1.1` and `seal`. Optional unique keys include `cache=none` or `cache=strict`, numeric `actimeo`, `uid` or `gid`, four-digit octal `file_mode` or `dir_mode` starting with 0, `nosuid`, `nodev` and `noexec`.", "Requires encrypted SMB 3.1.1. Extra options or repeated keys fail validation.", "Both mandatory options required. No additional options supplied by K8ator."]
    ]},
    {group:"Kubernetes examples", name:"Claim settings", topics:["capacity", "claims", "classes"],
      intro:"Read each path below relative to the PVC's `spec`. These are Kubernetes PVC settings. The omitted values describe Kubernetes behavior before site-specific admission rules. Use the values shown in the exercise to reproduce it.", rows:[
      ["`storageClassName`", "Exact StorageClass name or `\"\"` for classless storage. Supply two real dynamic classes here.", "Selects the provisioner and storage policy. The sample names are placeholders.", "Kubernetes may assign the current or a later default class. An explicit `\"\"` opts out."],
      ["`accessModes`", "List of supported modes. Kubernetes defines `ReadWriteOnce`, `ReadOnlyMany`, `ReadWriteMany` and `ReadWriteOncePod`. Use only `[ReadWriteOnce]` here.", "Requests the mounting capability for the pair. Support varies by driver and migration profile.", "Required. No automatic access mode."],
      ["`volumeMode`", "`Filesystem` or `Block`. The invoice app needs `Filesystem`.", "Exposes a directory tree or a raw device to the workload.", "`Filesystem`"],
      ["`resources.requests.storage`", "Positive storage quantity, such as `1Gi` (1,073,741,824 bytes). Check minimums and quota.", "Requests per-claim capacity. Keep both requests equal in the exercise and check usable space after formatting.", "Required. Set `1Gi` or a suitable larger size for each claim."]
    ]},
    {group:"Kubernetes examples", name:"Application CPU and memory", topics:["capacity", "apps"],
      intro:"Paths are relative to the `app` container. These are small Kubernetes resource requests and limits for the sleeping test process. Check the admitted Pod because namespace defaults and quotas can change the result.", rows:[
      ["`resources.requests.cpu`", "CPU quantity in cores or millicores, with a minimum increment of `1m`. The invoice app’s `app` container asks for `5m`, or 0.005 CPU.", "Reserves CPU for scheduling. A request alone does not impose a CPU ceiling.", "A policy may supply it. Otherwise inherits a specified CPU limit, or has no CPU request."],
      ["`resources.requests.memory`", "Byte quantity such as `8Mi`. One MiB is 1,048,576 bytes.", "Reserves memory for scheduling. The exercise requests less than the limit.", "A policy may supply it. Otherwise inherits the memory limit, `32Mi` here, if set."],
      ["`resources.limits.memory`", "Memory quantity at least as large as the request. The example uses `32Mi`.", "Sets the memory ceiling. Exceeding it can lead to termination.", "No container memory limit unless policy sets one."],
      ["`resources.limits.cpu`", "CPU quantity at least as large as the request, such as `100m`.", "Caps CPU usage through throttling when enforced. The exercise leaves this field out.", "No container CPU limit unless policy sets one."]
    ]},
    {group:"Kubernetes examples", name:"Deployment and Pod settings", topics:["apps", "owners"],
      intro:"The Deployment owns the Pod template. The identity and volume settings below are under `spec.template.spec`. Keep the sample's Pod security settings in place when substituting an approved image.", rows:[
      ["`spec.replicas`", "Nonnegative integer. Use `1` for this app and `0` during a controlled stop.", "Tells Kubernetes how many copies of the invoice Pod to keep running. Deleting one Pod while this is `1` can start a replacement.", "`1`"],
      ["`spec.strategy.type`", "`Recreate` or `RollingUpdate`.", "The example uses `Recreate` to replace old Pods before creating new ones on template updates. Confirm shutdown separately during migration.", "`RollingUpdate`"],
      ["`spec.selector.matchLabels`", "Map of label keys and values matching the Pod template labels.", "Associates the Deployment with its Pods. Use the unique application label from the manifest.", "A matching selector is required for this Deployment."],
      ["`automountServiceAccountToken`", "Boolean `true` or `false`.", "The sample uses `false` because the invoice app does not need a token to call Kubernetes.", "Inherits the ServiceAccount setting. Normally enabled if neither specifies a value."],
      ["`securityContext.runAsNonRoot`", "Boolean `true` or `false`.", "When true, Kubernetes requires the invoice app to run as a user other than root.", "Unset. No non-root requirement from this field."],
      ["`securityContext.runAsUser`", "Numeric user ID. Use `10001` here.", "Sets the Linux user ID of the invoice app. Check that this user can create and reopen files.", "Image user unless overridden by policy."],
      ["`securityContext.runAsGroup`", "Numeric group ID. Use `10001` here.", "Sets the primary Linux group for the invoice app.", "Runtime default."],
      ["`securityContext.fsGroup`", "Numeric group ID. Use `10001` here.", "Adds a supplemental group and may adjust permissions on supported volumes.", "No special volume group assigned by this field."],
      ["`securityContext.fsGroupChangePolicy`", "`OnRootMismatch` or `Always`.", "For supported volumes, the exercise requests ownership changes only when the root differs. A CSI driver handling ownership can apply its own behavior.", "`Always` where Kubernetes manages these changes."],
      ["`volumes[].persistentVolumeClaim.claimName`", "Exact PVC name in the Pod namespace.", "Mounts the original application claim name, `invoice-data`. Keep the staging claim unused.", "Required per PVC volume."],
      ["`volumeMounts[].mountPath`", "Absolute path in the container, here `/data`.", "Makes the named volume available to the test process.", "Required for each mount."]
    ]},
    {group:"Kubernetes examples", name:"Two-volume mappings", topics:["mapping", "mount"],
      intro:"Keep the app's resources and security settings the same as in the one-claim exercise. For each pair use the same claim settings. The fields below tie the two source claims to different paths on a single Pod.", rows:[
      ["`metadata.name`", "Distinct PVC names in `pvc-practice`. This lab uses `orders-live`, `orders-next`, `audit-live` and `audit-next`.", "Distinguishes the two live claims from their staging partners.", "Required for these named manifests."],
      ["`spec.storageClassName`", "An existing compatible dynamic StorageClass name for each PVC.", "Use the source class for both live claims and the destination class for both staging claims.", "Kubernetes can choose a default class. Set all four explicitly here."],
      ["`spec.resources.requests.storage`", "Positive per-claim quantity. Use `1Gi` each, or increase all four equally.", "Requests at least 4 GiB total in this example. Additional temporary copies and state require separate quota.", "Required on every PVC."],
      ["`volumes[].name`", "Unique DNS label in the Pod. Use `orders` and `audit`.", "Links each Pod volume to its corresponding mount by name.", "Required per volume."],
      ["`volumes[].persistentVolumeClaim.claimName`", "Exact source name, `orders-live` or `audit-live`.", "Binds each application path to its live PVC in this namespace.", "Required per PVC volume."],
      ["`volumeMounts[].name`", "An existing Pod volume name, `orders` or `audit`.", "Selects the volume to expose at a path.", "Required per mount."],
      ["`volumeMounts[].mountPath`", "Absolute path, `/orders` or `/audit`.", "Keeps the order file and the audit record on separate volumes.", "Required per mount."],
      ["`volumeMounts[].readOnly`", "Boolean `true` or `false`.", "Controls whether the bookshop app can change files at this path. It needs to write to both paths for the late edit.", "`false`"]
    ]},
    {group:"Offline installation", name:"Offline image test Pod", topics:["images"],
      intro:"Read these fields under `spec` in the test Pod. The image pull policy here belongs to the probe. Check the chart's registry settings separately. Kubernetes assigns pull defaults when the object is created.", rows:[
      ["`nodeSelector`", "Map of node labels. Use `kubernetes.io/os: linux` and the exact `kubernetes.io/hostname` label value.", "Requires all listed labels to match. Run once for each eligible node when testing preloads.", "No selector from the Pod. Placement could miss the node under test."],
      ["`containers[].image`", "Full reviewed repository reference with version tag or digest.", "Names the actual image to import. Repeat with the appropriate command for other image roles.", "Required for this standalone probe."],
      ["`containers[].imagePullPolicy`", "`Never`, `IfNotPresent` or `Always`.", "Use `Never` to test a preload. Use `Always` to check mirror access even if layers are cached.", "`IfNotPresent` for the sample's versioned tag or a digest. `Always` for `latest` or an untagged image without a digest."],
      ["`imagePullSecrets`", "List of objects with a `name` for each registry Secret in the probe namespace.", "Supplies access to private mirrors.", "No explicit references. The ServiceAccount may supply them."],
      ["`serviceAccountName`", "Existing ServiceAccount name in this namespace.", "Selects the identity whose admission and image access are under test.", "`default`"],
      ["`automountServiceAccountToken`", "Boolean `true` or `false`.", "The example sets `false` so the import test does not receive an API token.", "Inherits the ServiceAccount setting, normally enabled."],
      ["`restartPolicy`", "`Never`, `OnFailure` or `Always`.", "The example uses `Never` so a failed attempt stays visible and a successful import can finish.", "`Always`"],
      ["`containers[].command`", "Array of executable and argument strings. No implicit shell.", "Replaces the image entrypoint with a short import check. Keep this explicit to avoid starting the normal service.", "Image entrypoint."]
    ]},
    {group:"Worker plan", name:"Worker plan JSON fields", topics:["worker", "filename", "profile"],
      intro:"The copy, sync and final commands read the same UTF-8 JSON object. In the table, `claims[]` means each object in the array. The lab uses a regular image file for `Block`. Leave real devices out of this exercise.", rows:[
      ["`name`", "String of 1–63 lowercase ASCII letters, digits, dots or hyphens. Start and end with a letter or digit.", "Select the plan directory under `--staging`. Here `books` gives `staging/books`. Reuse this name for later passes.", "Required."],
      ["`parallelism`", "JSON integer from `1` through `32`.", "Limit concurrent claim workers for this pass. The lab sets `2` for two claims. Dashboard concurrency is separate.", "`2`."],
      ["`claims`", "Nonempty JSON array of objects, one per source.", "Group the directories or images for this pass. Each namespace and claim name pair must be unique.", "Required."],
      ["`claims[].namespace`", "String of 1–63 lowercase ASCII letters, digits, dots or hyphens. Start and end with a letter or digit.", "Group claims under a namespace. Both local entries use `training`.", "Required per claim."],
      ["`claims[].name`", "String of 1–63 lowercase ASCII letters, digits, dots or hyphens. Start and end with a letter or digit.", "Identify the source within its namespace. The lab uses `invoices` and `journal`.", "Required per claim."],
      ["`claims[].mode`", "Case-sensitive string `Filesystem` or `Block`.", "Copy a directory tree for `Filesystem` or compare and copy the entire byte range for `Block`.", "Required per claim."],
      ["`claims[].source`", "Path string, absolute or relative to the worker’s current directory. Use an existing directory for `Filesystem` or a regular image file or Linux block device for `Block`.", "Read the named source. The lab uses absolute paths to `invoices` and `journal.img`. Keep all path components free of symlinks.", "Required per claim."],
      ["`claims[].fidelity`", "For `Filesystem`, use `posix` or, for disposable fixtures only, `fixture-content-only`.", "Select filesystem checks. The lab uses `posix`. Content-only fixtures require `--fixture-content-only` on each pass. The worker rejects native `nfs4` and `smb` profiles in this workflow.", "Required for `Filesystem`. Omit for `Block`, which uses whole-device bytes."]
    ]},
    {group:"CLI", name:"Command syntax", topics:["worker"],
      intro:"Run `python3 -m k8ator COMMAND --help` to check the full syntax. Uppercase words stand for values. Enter positional arguments in the order shown.", rows:[
      ["`COMMAND`", "One subcommand from Choose a command.", "Select the operation. Put its arguments after the command name.", "Required unless requesting top-level help."],
      ["`-h`, `--help`", "Flag without a value, before or after the command name.", "Before a command, print general help. After its name, print help for that command. Both exit without running the operation.", "Off. Normal command processing."]
    ]},
    {group:"CLI", name:"serve", topics:[],
      intro:"Starts the web process on `127.0.0.1`. The startup message prints the actual URL. An explicit `--state` overrides the environment setting.", rows:[
      ["`--port`", "Integer TCP port. Choose a free port from `1` to `65535`. Use `0` for an OS-assigned port.", "Listen on `127.0.0.1`. Choose a known port such as `18083` to open the viewer in a browser.", "`8080`."],
      ["`--local`", "Flag without a value.", "Show saved passes without contacting Kubernetes. Use outside a controller environment.", "Off. The server initializes a Kubernetes client."],
      ["`--state`", "Directory path, absolute or relative to the working directory.", "Read run records here. Use the same path you supplied to the worker’s `--state`.", "Inherits `K8ATOR_STATE` if set. Otherwise uses `state` in the working directory."]
    ]},
    {group:"CLI", name:"copy", topics:["worker"],
      intro:"Seeds a new stage. Use a fresh area for each new plan. In `Filesystem` mode, select a fidelity profile explicitly. The example worker plan uses `posix`. In `Block` mode, use a disposable image file for practice. Real device access requires a separately controlled procedure.", rows:[
      ["`PLAN`", "Path to a UTF-8 JSON worker plan.", "Identify the sources, claim names, modes and fidelity for the initial binding.", "Required."],
      ["`--state`", "Directory path, separate from the stage and every source.", "Write private pass records for the viewer.", "Required. No `K8ATOR_STATE` fallback."],
      ["`--staging`", "Worker-owned directory path with mode `0700` or `0750`.", "Create a new plan subdirectory for the binding and staged payloads.", "Required."],
      ["`--fixture-content-only`", "Flag without a value.", "Permit `fidelity` set to `fixture-content-only` for disposable data. Does not change a `posix` claim.", "Off. A plan requesting content-only staging is refused."]
    ]},
    {group:"CLI", name:"sync", topics:["worker"],
      intro:"Refreshes an already bound stage. Reuse the original plan and both directory paths. K8ator rechecks the binding before copying. Entries removed from the source can disappear from its staged tree. A stage is therefore unsuitable as the only backup.", rows:[
      ["`PLAN`", "Path to a UTF-8 JSON worker plan.", "Reuse the original plan. The worker checks each claim against the saved binding before refreshing the stage.", "Required."],
      ["`--state`", "Directory path, separate from the stage and every source.", "Keep the refresh report with the initial run records.", "Required. No `K8ATOR_STATE` fallback."],
      ["`--staging`", "Original worker-owned staging root directory path, mode `0700` or `0750`.", "Select the parent of the plan directory that contains `binding.json`. Keep that file intact.", "Required."],
      ["`--fixture-content-only`", "Flag without a value.", "Permit `fidelity` set to `fixture-content-only` for disposable data. Does not change a `posix` claim.", "Off. A plan requesting content-only staging is refused."]
    ]},
    {group:"CLI", name:"final", topics:["worker"],
      intro:"Runs the final comparison and update of an existing stage. Save pending changes to disk and stop or isolate all apps, jobs and clients that can write to the volume first. The command itself has no application shutdown or PVC switch step. A `read-compare` report describes the bytes read and compared during that pass. It cannot establish point-in-time consistency while another client writes.", rows:[
      ["`PLAN`", "Path to a UTF-8 JSON worker plan.", "Reuse the original plan once every app, job and other process that can change the source has stopped writing. The final pass can update staged data.", "Required."],
      ["`--state`", "Directory path, separate from the stage and every source.", "Keep the final report with the initial run records.", "Required. No `K8ATOR_STATE` fallback."],
      ["`--staging`", "Original worker-owned staging root directory path, mode `0700` or `0750`.", "Select the parent of the plan directory that contains `binding.json`. Keep that file intact.", "Required."],
      ["`--fixture-content-only`", "Flag without a value.", "Permit `fidelity` set to `fixture-content-only` for disposable data. Does not change a `posix` claim.", "Off. A plan requesting content-only staging is refused."]
    ]},
    {group:"CLI", name:"inspect-nfs4", topics:[],
      intro:"Inspects the root of one already mounted NFSv4 export. Supply both endpoint options together or omit both. A parent mount above the selected folder is insufficient. The worker checks the exact mountpoint, filesystem root and negotiated version. It does not mount anything.", rows:[
      ["`MOUNTPOINT`", "Local path to the exact root of a mounted NFSv4 export.", "Read metadata on this root without walking the tree.", "Required."],
      ["`--server`", "Server name or address exactly as shown in the mount source, without the export path.", "Match the server portion of the expected endpoint.", "Unset. Required with `--export`."],
      ["`--export`", "Absolute export path beginning with `/`, such as `/exports/ledger`.", "Match the server-side export path. The local mount directory can have a different name.", "Unset. Required with `--server`."]
    ]},
    {group:"CLI", name:"read-nfs4-tree", topics:[],
      intro:"Reads the supported tree and fingerprints content and native metadata. Use the complete mount source in `--expected-export`, including the colon between the server and path. This differs from the separate server and export options on the root probe. A full traversal can generate substantial storage traffic. Schedule it accordingly.", rows:[
      ["`MOUNTPOINT`", "Local path to the exact root of a mounted NFSv4 export.", "Start a recursive fingerprint of the supported files and directories.", "Required."],
      ["`--expected-export`", "Exact `SERVER:/PATH` string from the mount source.", "Check the mounted endpoint before traversing it.", "Required."],
      ["`--hard-links`", "Flag without a value.", "Include the topology of regular-file hard links within the export.", "Off. A multiply linked regular file blocks the scan."],
      ["`--selinux-labels`", "Flag without a value.", "Require and fingerprint persistent per-file SELinux labels on a qualifying NFSv4.2 mount.", "Off. Labels are unassessed."]
    ]},
    {group:"CLI", name:"capture-nfs4-binding", topics:[],
      intro:"Captures a static NFS filesystem pair as JSON, including the namespace UID, reciprocal claim and PV identities, exports, access modes, classes and capacities. Use two distinct whole exports with unambiguous endpoints. The destination must be writable, preserve the required access modes and have at least the source capacity. A CSI volume handle alone does not establish a static export identity.", rows:[
      ["`--namespace`", "Existing namespace with a lowercase DNS label, 1–40 characters.", "Locate both PVCs and record the namespace UID.", "Required."],
      ["`--run-id`", "Unique lowercase DNS label, 1–40 characters.", "Identify this capture in the binding and related guards.", "Required."],
      ["`--source-claim`", "Bound PVC name, a DNS subdomain of up to 253 characters.", "Select the original static NFS filesystem claim.", "Required."],
      ["`--destination-claim`", "Different bound PVC name, a DNS subdomain of up to 253 characters.", "Select the writable staging export through its PVC.", "Required."]
    ]},
    {group:"CLI", name:"render-nfs4-guard", topics:[],
      intro:"Reads a binding JSON file and prints a Kubernetes `List` containing admission policies and their bindings. Use a separate trusted executor namespace and a named service account. Review the resources and covered names, controller exceptions and service-account identity. Rendering makes no cluster changes.", rows:[
      ["`BINDING`", "Path to a captured binding JSON file. Use the output of `capture-nfs4-binding` for NFS.", "Identify the namespace UID and both claim and volume names to protect.", "Required."],
      ["`--executor-namespace`", "Kubernetes namespace name distinct from the workload namespace. Use a DNS label of at most 63 characters.", "Identify the trusted namespace for the executor.", "Required."],
      ["`--executor-account`", "ServiceAccount name in the executor namespace, a DNS subdomain of up to 253 characters.", "Select the exact executor identity for the admission policies.", "Required."]
    ]},
    {group:"CLI", name:"stage-nfs4-tree", topics:[],
      intro:"This command writes the target export. Use only for an individually reviewed native NFS staging procedure. `SOURCE` and `TARGET` are exact local mountpoints. The two export options identify their expected mount sources. The source must be read-only, the destination writable and empty, and the filesystems distinct.", rows:[
      ["`SOURCE`", "Exact local mountpoint of the read-only NFSv4 source.", "Read the original tree and compare it again after staging.", "Required."],
      ["`TARGET`", "Exact local mountpoint of a different, empty, writable NFSv4 filesystem.", "Receive the staged files and metadata. This export will be modified.", "Required."],
      ["`--source-export`", "Exact source mount string `SERVER:/SOURCE_PATH`.", "Confirm the original endpoint before copying.", "Required."],
      ["`--target-export`", "Exact destination mount string `SERVER:/TARGET_PATH`.", "Confirm a different destination endpoint before writing.", "Required."],
      ["`--binding`", "Path to the intact JSON file from `capture-nfs4-binding`.", "Recheck the live claim identities before and after this pass. Include the binding in the receipt.", "Unset. Mount checks still apply. No Kubernetes binding check."],
      ["`--hard-links`", "Flag without a value.", "Preserve and verify regular-file link groups within the export.", "Off. A multiply linked regular file blocks staging."],
      ["`--selinux-labels`", "Flag without a value.", "Preserve and verify persistent per-file SELinux labels on qualifying NFSv4.2 mounts.", "Off. Labels are unassessed."]
    ]},
    {group:"CLI", name:"verify-nfs4-stage", topics:[],
      intro:"Reads the exact source and target through fresh read-only mounts on a verification client distinct from the staging clients. Use the intact staging receipt as the third argument. The verifier takes the expected exports, hard-link scope and label scope from that receipt. A receipt containing a Kubernetes binding also triggers live identity checks.", rows:[
      ["`SOURCE`", "Fresh read-only mountpoint for the original export, with attribute caching disabled.", "Read the source through an independent client and check it against the receipt.", "Required."],
      ["`TARGET`", "Fresh read-only mountpoint for the staged export, with attribute caching disabled.", "Independently compare the target to the source and recorded evidence.", "Required."],
      ["`RECEIPT`", "Path to the complete JSON receipt from `stage-nfs4-tree`.", "Recover expected endpoints, staging client addresses, metadata scope and any Kubernetes binding to recheck.", "Required."]
    ]},
    {group:"CLI", name:"capture-remote-block", topics:[],
      intro:"Captures a pair of node-pinned local raw block volumes on different nodes. Both claims and PVs must use Block mode and `ReadWriteOnce`. Alongside the common capture requirements, the destination must have `k8ator.example/stream-target` set to the exact run ID. Verify that this dedicated device can be overwritten before authorizing any later operation.", rows:[
      ["`--namespace`", "Existing namespace with a lowercase DNS label, 1–40 characters.", "Locate both PVCs and record the namespace UID.", "Required."],
      ["`--run-id`", "Unique lowercase DNS label, 1–40 characters.", "Identify this run. Must match the destination’s `k8ator.example/stream-target` annotation.", "Required."],
      ["`--source-claim`", "Bound PVC name, a DNS subdomain of up to 253 characters.", "Select the source node’s raw `Block` claim.", "Required."],
      ["`--destination-claim`", "Different bound PVC name, a DNS subdomain of up to 253 characters.", "Identify the dedicated target block device on the other node.", "Required."],
      ["`--block-geometry`", "`exact` or `zero-tail`.", "Require equal capacities or a strictly larger destination whose extra range must be zeroed and verified.", "`exact`."]
    ]},
    {group:"CLI", name:"capture-remote-files", topics:[],
      intro:"The local PV path must be a direct child of `/var/lib/k8ator-local/` with a name of 1–126 characters. Start with a lowercase ASCII letter or digit. The remaining characters may also include dots, underscores and hyphens.", rows:[
      ["`--namespace`", "Existing namespace with a lowercase DNS label, 1–40 characters.", "Locate both PVCs and record the namespace UID.", "Required."],
      ["`--run-id`", "Unique lowercase DNS label, 1–40 characters.", "Identify this run. Must match the destination’s `k8ator.example/stream-target` annotation.", "Required."],
      ["`--source-claim`", "Bound PVC name, a DNS subdomain of up to 253 characters.", "Select the source node’s local `Filesystem` claim.", "Required."],
      ["`--destination-claim`", "Different bound PVC name, a DNS subdomain of up to 253 characters.", "Identify the dedicated target filesystem on the other node.", "Required."]
    ]},
    {group:"CLI", name:"issue-remote-block-tls", topics:[],
      intro:"Creates private material on disk. This specialist helper accepts the captured two-node block or file binding. It requires OpenSSL with the necessary Ed25519 support. Choose a private parent directory and a new child directory that does not already exist. The tool creates separate `source` and `sink` folders containing a private key, leaf certificate and CA certificate for each role. The certificates are short-lived, with a one-day validity period.", rows:[
      ["`BINDING`", "Path to intact JSON from `capture-remote-block` or `capture-remote-files`.", "Derive the run-specific source and sink certificate names from the captured pair.", "Required."],
      ["`NEW_DIRECTORY`", "Path to a new directory under an existing private parent.", "Create separate `source` and `sink` directories for the certificates and keys. An existing output directory is refused.", "Required."]
    ]},
    {group:"CLI", name:"render-remote-block", topics:[],
      intro:"Prints one part of a two-node transfer as a Kubernetes `List`. The binding selects block or file handling. The command renders resources locally. Running those resources is a separate operation with real effects.", rows:[
      ["`BINDING`", "Path to intact JSON from `capture-remote-block` or `capture-remote-files`.", "Select the endpoints, node placement, transfer mode and expected identities.", "Required."],
      ["`PART`", "One of `prepare`, `serve`, `copy` or `verify`.", "Choose one set of resources to print. See the effects below.", "Required."],
      ["`--image`", "Nonempty worker image reference without whitespace.", "Use the trusted worker build matching the release.", "Required."],
      ["`--operator`", "Exact Kubernetes username of the migration operator, without whitespace.", "Match the principal allowed to submit the named destination Pods under the guard.", "Required."],
      ["`--uid`", "Positive integer.", "Set the non-root user ID for the worker.", "Required."],
      ["`--gid`", "Positive integer.", "Set the worker’s primary group ID.", "Required."],
      ["`--device-gid`", "Positive integer.", "Set the supplemental group ID needed for device or filesystem access.", "Required."],
      ["`--api-address`", "One literal IPv4 or IPv6 address per occurrence. Repeat for more addresses.", "Allow API traffic to these hosts on TCP ports `443` and `6443` in the rendered egress policy.", "Empty list. At least one required for `prepare`. Unused for other parts."],
      ["`--dns-address`", "One literal IPv4 or IPv6 address per occurrence. Repeat for more addresses.", "Allow DNS traffic to these hosts on TCP and UDP port `53` in the rendered egress policy.", "Empty list. At least one required for `prepare`. Unused for other parts."]
    ], notes:[
      "`prepare` • Admission guards, scoped RBAC, configuration, service and network policies. At least one API address and one DNS address are required for this part.",
      "`serve` • Reads the source on its pinned node and serves the approved transfer.",
      "`copy` • Can write the destination when the rendered resource runs. Review the direction, operator and expected storage identities.",
      "`verify` • Requests an independent read-only comparison. Preserve the resulting verification receipt."
    ]},
    {group:"CLI", name:"render-split-block-handoff", topics:[],
      intro:"Produces a guarded handoff resource list for an independently verified two-node block or filesystem pair. Supply the captured binding and the verification JSON. A copy receipt is insufficient. The reader proof must match that binding's generation, cover the selected data, report matching digests and report zero differing or written bytes. Larger raw targets also need the complete zero-tail readback.", rows:[
      ["`BINDING`", "Path to intact JSON from `capture-remote-block` or `capture-remote-files`.", "Select the captured pair for the handoff.", "Required."],
      ["`VERIFICATION`", "Path to the successful independent `verify` JSON for this binding.", "Prove that the same generation was read back without differences or writes.", "Required."],
      ["`PART`", "One of `prepare`, `rebind`, `finish` or `abort`.", "Render one step for review. Check the journal and the guardrails below.", "Required."],
      ["`--executor-namespace`", "Kubernetes namespace name distinct from the workload namespace. Use a DNS label of at most 63 characters.", "Identify the trusted namespace for the executor.", "Required."],
      ["`--executor-account`", "ServiceAccount name in the executor namespace, a DNS subdomain of up to 253 characters.", "Select the exact executor identity for the admission policies.", "Required."],
      ["`--image`", "Nonempty worker image reference without whitespace.", "Use the matching trusted build for the handoff and readback.", "Required."],
      ["`--uid`", "Positive integer.", "Set the non-root user ID for the reader.", "Required."],
      ["`--gid`", "Positive integer.", "Set the reader’s primary group ID.", "Required."],
      ["`--device-gid`", "Positive integer.", "Set the supplemental group ID needed for device or filesystem access.", "Required."],
      ["`--exclusive-host-access`", "Required flag without a value.", "Confirm that the volumes are reserved for this move and no other host or app can write to them. Check host access yourself before setting this flag.", "Required. Omission stops rendering."]
    ], notes:[
      "`prepare` • Review the read-only aliases, permissions, guards and executor identities. Check that the plan covers the intended pair exclusively.",
      "`rebind` • Can replace a live claim binding. Require confirmed isolation, a tested backup, the correct verification generation and an approved recovery plan.",
      "`finish` • Requires the protected post-bind readback and journal authorization before releasing guards. Recheck destination placement.",
      "`abort` • Only for an eligible interrupted handoff before binding mutation or release. It cannot undo a completed switch."
    ]}
  ];
  const dialog = document.createElement('dialog');
  dialog.id = 'helpDialog';
  dialog.setAttribute('aria-label','K8ator help');
  dialog.innerHTML = `<header>
      <strong><span aria-hidden="true">?</span> K8ator help</strong>
      <button type="button" class="helpClose" aria-label="Close help" autofocus>Close <span aria-hidden="true">×</span></button>
    </header>
    <div class="helpTools">
      <input type="search" placeholder="Search help and parameters" aria-label="Search help" autocomplete="off">
      <div><button type="button" data-topic="start">Getting started</button>
        <button type="button" data-topic="support">What’s supported</button>
        <button type="button" data-topic="terms">Glossary</button>
        <button type="button" data-parameters>Parameters</button></div>
    </div>
    <div class="helpBody" tabindex="0" role="region" aria-labelledby="helpTitle">
      <h2 id="helpTitle" aria-live="polite"></h2>
      <section><p></p><div class="helpQuick"></div><h3>What to do</h3><div class="helpSteps"></div>
        <aside><h3>What to watch for</h3><p></p></aside>
        <div class="helpRelated"></div></section>
      <div class="helpReference" hidden></div>
      <div class="helpMatches"></div>
    </div>`;
  document.body.append(dialog);
  const find = selector => dialog.querySelector(selector);
  const input = find('input'), title = find('h2'), matches = find('.helpMatches');
  const body = find('.helpBody'), steps = find('.helpSteps');
  const reference = find('.helpReference');
  let original, origin, current;
  // Search help copy only. Reading the live document would index names,
  // identifiers and form contents, including information hidden by filters.
  const index = Object.entries(topics).map(([id, parts]) => {
    const copy = id==='workloadMatrix'
      ? [...parts,...workloadColumns,...workloadGuide,...workloadRows.flat(),...workloadNotes,'argocd autoscaling']
      : id==='metadataPreservation'
        ? [...parts, JSON.stringify(metadataGuide), 'driver alias conflict pvc pv metadata claim volume cli dashboard']
        : parts;
    return {id, name:parts[0], text:copy.join(' ').toLowerCase()};
  });
  // Build this index once. Contextual links and searches use the same data.
  const parameterIndex = references.map(({group, name, rows}, id) => ({
    id, name:group+' · '+name,
    rows:rows.map(row => (group+' '+name+' '+row.join(' ')).toLowerCase())
  }));
  const searchRows = new WeakMap();
  function navButton(action, key, label) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset[action] = key;
    button.textContent = label;
    return button;
  }
  function topicButton(key, label = topics[key][0]) {
    return navButton('topic',key,label);
  }
  function showPage(name, page) {
    title.textContent = name;
    find('section').hidden = page!=='topic';
    reference.hidden = !['parameters','matrix','metadata'].includes(page);
    reference.replaceChildren();
    matches.replaceChildren();
    dialog.scrollTop = body.scrollTop = 0;
    for (const b of dialog.querySelectorAll('.helpTools button'))
      b.setAttribute('aria-pressed', String(page==='parameters' ? b.hasAttribute('data-parameters') :
        page==='topic' && b.dataset.topic===current));
  }
  function showParameters() {
    input.value = '';
    showPage('Parameter reference','parameters');
    reference.append(topicButton(current, '← Back to '+topics[current][0]));
    const groups = new Map();
    references.forEach(({group, name}, id) => {
      if (!groups.has(group)) {
        const heading = document.createElement('h3');
        heading.textContent = group;
        const links = document.createElement('div');
        links.className = 'helpGroup';
        groups.set(group,links);
        reference.append(heading,links);
      }
      groups.get(group).append(navButton('reference',id,name));
    });
  }
  // Only code spans have special formatting. Never interpret a parameter,
  // example value or search term as HTML.
  function addCellText(cell, text) {
    text.split('`').forEach((part, i) => {
      if (i%2===0) cell.append(part);
      else {
        const code = document.createElement('code');
        // Allow dotted keys and registry paths to wrap at natural breaks.
        part.split(/(?<=[./])/).forEach((piece, index) => {
          if (index) code.append(document.createElement('wbr'));
          code.append(piece);
        });
        cell.append(code);
      }
    });
  }
  function helpTable(columns,rows) {
    // Keep the native table structure when narrow screens stack the cells.
    const table = document.createElement('table');
    table.setAttribute('aria-labelledby','helpTitle');
    table.setAttribute('role','table');
    const head = table.createTHead(), content = table.createTBody();
    for (const section of [head,content]) section.setAttribute('role','rowgroup');
    const header = head.insertRow();
    header.setAttribute('role','row');
    for (const label of columns) {
      const th = document.createElement('th');
      th.scope = 'col';
      th.setAttribute('role','columnheader');
      th.textContent = label;
      if (columns===workloadColumns)
        th.style.width = ['15%','17%','17%','13%','16%','22%'][header.cells.length];
      header.append(th);
    }
    for (const values of rows) {
      const tr = content.insertRow();
      tr.setAttribute('role','row');
      values.forEach((value, i) => {
        const cell = document.createElement(i?'td':'th');
        if (!i) cell.scope = 'row';
        cell.setAttribute('role',i?'cell':'rowheader');
        const label = document.createElement('span');
        label.setAttribute('aria-hidden','true');
        label.textContent = columns[i];
        cell.append(label);
        addCellText(cell,value);
        tr.append(cell);
      });
    }
    return table;
  }
  function showMetadata(name) {
    showPage(name,'metadata');
    input.value = '';
    const guide = metadataGuide;
    const nav = document.createElement('div');
    nav.className = 'helpRelated';
    nav.append(topicButton(original,'← Back to '+topics[original][0]));
    for (const id of ['review','verify','recovery']) {
      if (id!==original) nav.append(topicButton(id));
    }
    reference.append(nav);
    const jumps = document.createElement('div');
    jumps.className = 'helpRelated';
    reference.append(jumps);
    function jumpTo(target,label) {
      const jump = document.createElement('button');
      jump.type = 'button';
      jump.textContent = label;
      jump.addEventListener('click', event => {
        event.stopPropagation();
        target.tabIndex = -1;
        target.focus({preventScroll:true});
        target.scrollIntoView({block:'start'});
      });
      jumps.append(jump);
    }
    function heading(text) {
      const h = document.createElement('h3');
      h.textContent = text;
      reference.append(h);
      return h;
    }
    function paragraph(text) {
      const p = document.createElement('p');
      addCellText(p,text);
      reference.append(p);
    }
    // Show only static example data, never a live manifest or a search term.
    function sample(text,language) {
      const pre = document.createElement('pre');
      const code = document.createElement('code');
      code.className = 'language-'+language;
      code.textContent = text;
      pre.style.cssText = 'white-space:pre-wrap;overflow-wrap:anywhere;background:var(--ice);padding:12px;border-radius:8px';
      pre.append(code);
      reference.append(pre);
    }
    guide.intro.forEach(paragraph);
    heading(guide.reviewTitle);
    paragraph(guide.review[0]);
    paragraph(guide.review[1]);
    sample(guide.command,'bash');
    paragraph(guide.review[2]);
    jumpTo(heading(guide.rulesTitle),'Key rules');
    guide.rules.forEach(paragraph);
    guide.tables.forEach(({title,columns,rows},i) => {
      const table = helpTable(columns,rows);
      const caption = table.createCaption();
      caption.id = i===0 ? 'helpPvcMetadata' : 'helpPvMetadata';
      caption.textContent = title;
      caption.style.cssText = 'text-align:left;font-weight:700;padding:10px 0;color:var(--blue-dark)';
      table.setAttribute('aria-labelledby',caption.id);
      reference.append(table);
      jumpTo(table,i===0 ? 'PVC metadata' : 'PV metadata');
    });
    heading(guide.markersTitle);
    guide.markers.forEach(paragraph);
    jumpTo(heading(guide.demoTitle),'YAML examples');
    guide.demo.forEach(paragraph);
    for (const [label,yaml] of guide.examples) {
      heading(label);
      sample(yaml,'yaml');
    }
    jumpTo(heading(guide.stopTitle),'Resolve a conflict');
    guide.stop.forEach(paragraph);
  }
  function showWorkloads(name) {
    showPage(name,'matrix');
    input.value = '';
    const nav = document.createElement('div');
    nav.className = 'helpRelated';
    nav.append(topicButton(original,'← Back to '+topics[original][0]));
    for (const id of ['apps','gitops','restart','helm'])
      if (id!==original) nav.append(topicButton(id));
    reference.append(nav);
    function paragraph(text) {
      const p = document.createElement('p');
      addCellText(p,text);
      reference.append(p);
    }
    paragraph(workloadGuide[0]);
    const table = helpTable(workloadColumns,workloadRows);
    const picker = document.createElement('select');
    picker.style.maxWidth = '100%';
    picker.add(new Option('Choose a workload or controller',''));
    workloadRows.forEach(([kind],i) => picker.add(new Option(kind,String(i))));
    // A keyboard user can arrow through choices without losing focus.
    const jump = document.createElement('button');
    jump.type = 'button';
    jump.textContent = 'Go to row';
    jump.disabled = true;
    picker.addEventListener('change',() => { jump.disabled = picker.value===''; });
    jump.addEventListener('click',event => {
      event.stopPropagation();
      const row = table.tBodies[0].rows[Number(picker.value)];
      row.tabIndex = -1;
      row.style.scrollMarginTop = (table.tHead.offsetHeight+8)+'px';
      row.focus({preventScroll:true});
      row.scrollIntoView({block:'start'});
    });
    const label = document.createElement('label');
    label.append('Jump to ',picker);
    const tools = document.createElement('div');
    tools.className = 'helpRelated';
    tools.append(label,jump);
    reference.append(tools);
    workloadGuide.slice(1).forEach(paragraph);
    reference.append(table);
    const h = document.createElement('h3');
    h.textContent = 'Check the policy and the test scope';
    reference.append(h);
    workloadNotes.forEach(paragraph);
  }
  function showReference(id, hits) {
    const {group, name, intro, rows, notes=[]} = references[id];
    showPage(group+' · '+name,'parameters');
    input.value = '';
    const back = document.createElement('div');
    back.className = 'helpRelated';
    back.append(topicButton(current, '← Back to '+topics[current][0]),
      navButton('parameters','','All parameters'));
    if (name==='Workload owners and reconcilers' || name==='Application controls')
      back.append(topicButton('workloadMatrix'));
    reference.append(back);
    if (group==='Helm chart' || group==='Helm installation') {
      const note = document.createElement('p');
      addCellText(note,'Match the chart to the controller. Beta 2 includes per-run approvals in Quickstart. For release-specific defaults, check `helm show values` on your chart.');
      reference.append(note);
    }
    if (intro) {
      const context = document.createElement('p');
      addCellText(context,intro);
      reference.append(context);
    }
    if (hits && hits.length < rows.length) {
      const filter = document.createElement('p');
      filter.append(hits.length+' of '+rows.length+' parameters shown. ',
        navButton('reference',id,'Show all '+rows.length));
      reference.append(filter);
    }
    reference.append(helpTable(columns,hits || rows));
    if (notes.length) {
      const heading = document.createElement('h3');
      heading.textContent = 'Usage notes';
      reference.append(heading);
      for (const note of notes) {
        const p = document.createElement('p');
        addCellText(p,note);
        reference.append(p);
      }
    }
  }
  // Keep the original opener while following related topics or search hits.
  // It supplies both the return link and the focus target on dismissal.
  function showTopic(key) {
    const [name, intro, how, limit] = topics[key];
    current = key;
    if (key==='workloadMatrix') return showWorkloads(name);
    if (key==='metadataPreservation') return showMetadata(name);
    showPage(name,'topic');
    const quick = references.flatMap(({group, name, topics}, id) =>
      topics.includes(key) ? [navButton('reference',id,group==='CLI'?'CLI · '+name:name)] : []);
    if (key==='helm') quick.unshift(navButton('parameters','','Helm chart parameters'));
    if (quick.length) {
      const label = document.createElement('strong');
      label.textContent = quick.length===1 ? 'Parameter table' : 'Parameter tables';
      quick.unshift(label);
    }
    if (['start','support','discovery','helm','apps','scale','scaleName','owners','gitops',
         'switch','verify','restart','evictions','offline','online'].includes(key))
      quick.unshift(topicButton('workloadMatrix'));
    if (['metadata','review','inspection','approve','plan','source','binding','switch',
         'verify','identity','recovery','mapping'].includes(key))
      quick.unshift(topicButton('metadataPreservation'));
    find('.helpQuick').replaceChildren(...quick);
    find('section h3').textContent = key==='terms' ? 'Common terms' :
      key==='support' ? 'Which procedure to use' : 'What to do';
    const links = (related[key] || []).filter(id => id!==original).map(id => topicButton(id));
    if (key!==original) links.unshift(topicButton(original, '← Back to '+topics[original][0]));
    find('.helpRelated').replaceChildren(...links);
    find('section > p').textContent = intro;
    steps.replaceChildren(...how.split('\n').map(line => {
      const p = document.createElement('p');
      const split = line.indexOf(' • ');
      if (split < 0) p.textContent = line;
      else {
        const term = document.createElement('strong');
        term.textContent = line.slice(0,split);
        p.append(term,' • '+line.slice(split+3));
      }
      return p;
    }));
    find('aside p').textContent = limit;
    input.value = '';
  }
  input.addEventListener('input', () => {
    const query = input.value.trim().toLowerCase();
    if (!query) return showTopic(original);
    const synonyms={rbac:'permission',scheduling:'schedul',scheduled:'schedul',images:'image',pvcs:'claim',pvc:'claim',k8s:'kubernetes',move:'mov',moving:'mov',folders:'folder',shutdown:'stop',permissions:'permission',restore:'restor',volumes:'volume',renamed:'name',rename:'name',pvs:'volume',apps:'app'};
    const words = query.split(/\s+/).map(w=>Object.hasOwn(synonyms,w)?synonyms[w]:w);
    const items = index.filter(x => words.every(word => x.text.includes(word)));
    // Match words in the same row. A word in one option's default must not
    // accidentally qualify a different parameter in that table.
    for (const item of parameterIndex) {
      const hits = references[item.id].rows.filter((row,i) =>
        item.rows[i].includes(query) || words.every(word => item.rows[i].includes(word)));
      if (!hits.length) continue;
      const exact = hits.some(row => row[0].replaceAll('`','').toLowerCase()===query);
      items.push({...item,hits,exact});
    }
    // Prioritize exact setting names, then titles, then paragraph matches.
    const rank = item => item.exact ? 2 : Number(item.name.toLowerCase().includes(query));
    items.sort((a,b) => rank(b)-rank(a) || a.name.localeCompare(b.name));
    const count = items.length;
    showPage(count ? count+' matching result'+(count===1?'':'s') : 'No matches. Try a shorter search.','search');
    for (const item of items) {
      const button = item.hits ? navButton('reference',item.id,item.name) : topicButton(item.id);
      if (item.hits) searchRows.set(button,item.hits);
      matches.append(button);
    }
  });
  dialog.addEventListener('click', event => {
    event.stopPropagation();
    const b = event.target.closest('button');
    if (b?.dataset.topic) showTopic(b.dataset.topic);
    else if (b?.hasAttribute('data-parameters')) showParameters();
    else if (b?.hasAttribute('data-reference')) showReference(b.dataset.reference,searchRows.get(b));
    else {
      if (b || event.target === dialog) dialog.close();
      return;
    }
    body.focus({preventScroll:true});
  });
  dialog.addEventListener('close', () => {
    // Background polling can replace the button that opened the dialog.
    const target = origin?.isConnected ? origin :
      [...document.querySelectorAll('main > section:not([hidden]) [data-help]')]
        .find(b => b.dataset.help === original && b.getClientRects().length);
    (target || home).focus({preventScroll:true});
  });
  function icon(key) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'helpDot';
    b.dataset.help = key;
    b.title = 'Help with '+topics[key][0];
    b.setAttribute('aria-label',b.title);
    b.setAttribute('aria-haspopup','dialog');
    b.setAttribute('aria-controls','helpDialog');
    b.textContent = '?';
    return b;
  }
  // Prevent a help click from toggling a disclosure or reaching delegated app actions.
  document.addEventListener('click', event => {
    const b = event.target.closest('button.helpDot');
    if (!b) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    origin = b;
    original = b.dataset.help;
    showTopic(original);
    dialog.showModal();
  }, true);
  const home = icon('start');
  home.title = 'Help and supported resources';
  home.setAttribute('aria-label',home.title);
  document.querySelector('.top').append(home);


  // Stable control IDs, names and data attributes cover dynamically generated rows.
  const controls = {
    signinToken:'login', callerToken:'token', token:'token',
    find:'search', liveSearch:'search', liveScope:'namespace', namespace:'namespace',
    liveClass:'classFilter', liveMode:'mode', volumeMode:'mode', pickVisible:'pick', selectableOnly:'discovery',
    destination:'binding', rawGeometry:'block', action:'snapshot', runId:'runId', copySharing:'copySharing', manualCopies:'copySharing',
    snapshotClass:'snapClass', snapshotUid:'snapUid', restoreUid:'restoreUid',
    batchClass:'target', batchPattern:'pattern', planMode:'bulk', planFilter:'bulk', editAll:'bulk',
    destKind:'destination', targetClass:'target', destClaim:'stage', destNamespace:'namespace',
    destUid:'uid', destResourceVersion:'version', manualRows:'manualRows',
    quiesce:'scale', scaleName:'scaleName', scaleTarget:'scaleName',
    sharedPosix:'unixNfs', nativeNfs4Acl:'unixNfs', 'unix-permissions':'unixNfs', 'unix-writers':'unixNfs',
    suspendGitOps:'gitops', pauseManager:'gitops', linkAware:'links', cloneSeed:'clone',
    wantPoint:'groupPoint', groupClass:'groupPoint', seedClass:'seedClass', scheduleCutover:'schedule', notBefore:'schedule', autoProvision:'auto',
    blockGeometry:'block', externalWritersStopped:'fence',
    groupNamespace:'namespace', groupRun:'lookup', groupExecutor:'executor', pendingTime:'reschedule',
    jobName:'filename', workers:'parallel', bulkProfile:'profile',
    when:'schedule', at:'schedule', fence:'switch'
  };
  const rowControls = {
    evict:'evictions', pick:'pick', id:'pick', owner:'pick', dest:'target', stop:'scale', editUid:'bulk',
    rowClass:'target', warmDest:'stage', parentQuiesce:'scale', profile:'profile'
  };
  const actions = {
    refreshPortable:'portableSmb', refreshWarm:'refresh', cancelSeed:'cancel', finalizeWarm:'switch', readBack:'verify', restoreCutover:'restart',
    allStandalone:'evictions', planReturn:'returnPlan', backToEdit:'plan', clearFilter:'bulk', applyProfile:'profile', refreshHistory:'history',
    exportLive:'exportInventory', reloadInventory:'inventory', clearPicks:'pick',
    viewSelected:'plan', reviewTop:'plan', openDraft:'draft', saveDraft:'draft',
    openExisting:'lookup', applyDestinations:'bulk', reserveMapped:'manualRows',
    stageManualPv:'manual', excludeNetwork:'remove', scaleAll:'scale', manualAll:'scale',
    previewPlan:'review', refreshPrep:'mapping', exportDestinations:'auto',
    checkEligibility:'inspection', startWarm:'startRun', startOffline:'startRun',
    submitCutover:'startRun', saveSchedule:'schedule', exportPlan:'worker',
    reviewLeftovers:'leftovers', findRun:'lookup', readGroup:'lookup',
    scheduleStep:'reschedule', unscheduleStep:'reschedule',
    resumeCutover:'cancel', cancelManaged:'cancel', reconcileSchedule:'cancel'
  };
  const captions = {
    'New here? How to move an app':'start', 'Storage inventory':'inventory', 'Persistent volume claims':'claims',
    'Sign in to k8ator':'login', 'Claim inspector':'inspector',
    'Move local files between nodes':'nodes', 'Two-node raw block binding':'nodes',
    'Snapshot source':'snapshot', 'Labels and annotation keys':'metadata', 'Labels and annotations':'metadata',
    'Migration plan':'plan', 'Choose the PVCs to move':'pick', 'Volume destinations':'destination',
    'Custom staging names':'pattern', 'PV & metadata':'metadata', 'Copy method':'method',
    'Applications and GitOps':'apps', 'Run settings':'runId', 'Block copy settings':'block',
    'Manual PV reservation':'manual', 'Verified Kubernetes identities':'identity',
    'Reserve existing PVs for multiple claims':'manualRows',
    'Advanced · Export for the command-line worker':'worker', 'Review migration':'review',
    'Metadata changes':'metadata', 'When you start':'startRun', Applications:'apps',
    'GitOps and operators':'gitops', 'After cutover':'after', 'Inspection details':'inspection',
    'Migration progress':'manage', 'Run history':'history', 'History unavailable':'history', 'No recorded migrations':'history',
    'Private storage handoffs':'private', 'Find a migration':'lookup',
    'Private NFS, SMB or two-node run':'executor', 'Transfer performance':'performance',
    'Manage this run':'manage', 'Final sync and cutover':'reschedule', 'One-pass migration':'reschedule',
    'Refresh staged data':'refresh', 'Cancel this migration':'cancel', 'Switch claims':'switch', 'Verify the new volumes':'verify',
    'Retry disk check and restart':'rawRecovery', 'Restart workloads':'restart', 'Resume reconciliation':'restart', 'Recovery and schedules':'cancel',
    'StorageClass mapping':'target', 'Migration workflow':'method', 'Copy strategy':'method',
    'Workload actions':'apps', 'PVC flip preview':'after', 'Preview run':'demo', Executions:'demo',
    'Execution timeline':'demo', 'Cutover actions':'switch',
    Select:'pick', 'PVC / class':'claims', 'Claim / class':'claims', Namespace:'namespace',
    Mode:'mode', Capacity:'capacity', Size:'capacity', Preflight:'status', Status:'status',
    'Bound PV':'pv', StorageClass:'classes', 'Volume source':'source', 'Volume mode':'mode',
    Affinity:'affinity', 'Claim binding':'identity', 'Requested / bound':'capacity',
    Driver:'source', 'CSI driver':'source', 'Reclaim policy':'reclaim', 'PVC storageClassName':'classes',
    'Has the application written new data?':'returnPlan', Warning:'status', 'Writer exclusion':'owners', Owner:'owners', Controller:'owners',
    Pod:'owners', Node:'affinity', 'Pod phase':'owners', 'Declared volume access':'mount',
    'Mount/device':'mount', 'Source class':'classes', 'Destination class':'target',
    Requested:'capacity', 'Access modes':'mode', 'Bound capacity':'capacity',
    'Source PVC':'claims', 'Current storage':'source', 'Target StorageClass':'target',
    'Original PVC':'after', 'Staging PVC':'stage', 'StorageClass change':'target', Mapping:'mapping',
    Migration:'lookup', PVCs:'claims', 'Local time':'schedule', 'Recovery guidance':'recovery',
    PVC:'claims', 'Original PV':'after', 'Target PV':'recovery', Job:'history', Pass:'progress',
    Started:'history', 'Last report':'history', Overall:'progress', Phase:'progress',
    'Completed work':'progress', Progress:'progress', Claim:'claims', Source:'source',
    Destination:'target', Run:'history', 'Stage passes':'progress', 'Application PVC':'after',
    'Current PV':'pv', 'Retained source':'after'
  };

  function fieldTopic(el) {
    if (el.dataset.smbTime !== undefined) return 'smbGroup';
    if (el.id === 'destName')
      return document.getElementById('destKind')?.value === 'persistentVolume' ? 'manualName' : 'existing';
    if (el.type === 'radio') return ['online','staged'].includes(el.value) ? 'online' : 'offline';
    for (const key of Object.keys(el.dataset)) if (Object.hasOwn(rowControls,key)) return rowControls[key];
    return controls[el.id] || controls[el.name];
  }
  function captionTopic(el) {
    if (el.dataset.guide) return el.dataset.guide;
    if (el.matches('.empty')) return el.closest('#history') ? 'history' : el.closest('#plan') ? 'plan' : 'search';
    if (el.id === 'selection') return 'pick';
    if (el.matches('dt') && el.textContent==='PVC storageClassName' && /^\((absent|empty)\)$/.test(el.nextElementSibling?.textContent)) return 'classless';
    if (el.matches('.detailHead h2')) return 'inspector';
    if (el.matches('.controllerInfo summary')) return 'controller';
    if (el.matches('.progresshead h2')) return 'progress';
    if (el.matches('.inventoryStats > div, .stat'))
      return (el.classList.contains('stat') ? ['claims','capacity','owners','status'] :
        ['claims','classes','classless','status'])[Array.from(el.parentNode.children).indexOf(el)];
    if (el.matches('.note, [role=alert]') && el.closest('.smbRun'))
      return el.matches('[role=alert]') ? 'smbRecovery' : 'smbAccess';
    if (el.matches('.note, .runerror, [role=alert]'))
      return el.closest('#reviewRunResult') ? 'recovery' : el.closest('#leftovers') ? 'leftovers' : 'warning';
    if (el.matches('.chain')) return 'mount';
    if (el.matches('.binding > div')) return 'after';
    const name = el.textContent.trim();
    if (el.matches('th') && !name) {
      if (el.querySelector('input')) return;
      if (el.closest('.runTable')) return 'manage';
      return el.closest('.mapTable') ? 'remove' : 'pick';
    }
    if (el.matches('#history th') && name==='Status') return 'history';
    if (el.matches('#reviewRunResult th')) return 'recovery';
    if (/^Consumers\b/.test(name)) return 'owners';
    if (/^(Init |Ephemeral )?[Cc]ontainer /.test(name)) return 'mount';
    if (name.endsWith(' UID')) return 'identity';
    if (name.endsWith('· bindings')) return 'after';
    if (el.closest('#privateHandoffStatus')) return 'verify';
    if (el.matches('dt') && el.closest('.smbRun')) return 'portableSmb';
    // Recovery and performance use the same details list layout. The enclosing
    // heading carries the distinction even when the field name is a timestamp.
    if (el.matches('dt') && el.closest('#savedResults'))
      return el.closest('.section')?.querySelector('h3[data-guide]')?.dataset.guide || 'performance';
    return Object.hasOwn(captions,name) ? captions[name] : undefined;
  }


  function actionTopic(el) {
    const d = el.dataset;
    if (d.prepare) return d.prepare==='approve'?'approve':'startRun';
    if (d.checkRun!==undefined) return 'recovery';
    if (d.cancelRun) return 'reschedule';
    if (d.openRun) return 'manage';
    if (d.workload) return 'pick';
    if (d.view === 'inventory') return 'pick';
    if (d.removePvc) return 'remove';
    if (el.id === 'restoreCutover' && el.textContent.startsWith('Retry disk')) return 'rawRecovery';
    if (d.together !== undefined) return 'smbGroup';
    if (d.handoff) return el.closest('.smbActions')?'portableSmb':'private';
    if (d.action) return d.action==='export'?'exportInventory':'demo';
    if (el.type==='submit' && el.form) return {storageBindingForm:'binding',snapshotSeedForm:'snapshot',signinForm:'login'}[el.form.id];
    return actions[el.id];
  }

  const selector = [
    '[data-guide]', '.empty:not(:has(h2))', '#selection', 'h1','h2','h3','legend','summary','th','dt','.impact > strong','.chain',
    '.inventoryStats > div','.stat','.binding > div','.note','.runerror','[role=alert]',
    'input:not([type=file])','select','textarea','button:not(.helpDot)'
  ].join(',');
  function attach(el) {
    if (el.hasAttribute('data-help-for')) return;
    const field = el.matches('input,select,textarea');
    const action = el.matches('button');
    const key = field ? fieldTopic(el) : action ? actionTopic(el) : captionTopic(el);
    if (!key || !Object.hasOwn(topics,key)) return;
    if (el.matches('[role=alert],.note') && !el.textContent.trim()) return;
    el.dataset.helpFor = key;
    const dot = icon(key);
    if (field || action) {
      // Keep help outside labels, including disabled choices. Leave the original
      // elements, their values, form association and delegated listeners intact.
      const control = field ? el.closest('label') || el : el;
      const pair = document.createElement('span');
      pair.className = 'helpPair'+(action?' helpAction':'');
      control.before(pair);
      pair.append(control,dot);
    } else {
      el.append(dot);
    }
  }
  // The app replaces whole sections or just a table body. Visit new subtrees
  // only, ignoring our own insertions and text-only meter updates.
  const main = document.querySelector('main');
  function decorate(root) {
    if (root.matches('.helpPair,.helpDot') || !root.isConnected) return;
    if (root.matches(selector)) attach(root);
    root.querySelectorAll(selector).forEach(attach);
  }
  const changes = new MutationObserver(records => {
    for (const {target,addedNodes} of records) {
      if (target.matches('.helpPair,.helpDot')) continue;
      if (target.matches('.note,[role=alert],#selection') && !target.querySelector('.helpDot')) {
        delete target.dataset.helpFor;
        attach(target);
      }
      for (const node of addedNodes) if (node.nodeType===1) decorate(node);
    }
  });
  decorate(main);
  changes.observe(main,{childList:true,subtree:true});
})();
