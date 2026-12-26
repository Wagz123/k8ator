// Local, read-only help shared by the console and the simulated workspace.
(() => {
  'use strict';
  // Title, explanation, steps, restrictions. Keep these strings static.
  // Each newline starts a paragraph. The first bullet separates a step label
  // from its instructions. showTopic renders both as text, never as markup.
  const topics = {
    start: [
      "Your first migration",
      "K8ator is designed for temporary installation during a migration project. After verification and recovery work is complete, use the safe removal checklist to uninstall it. For practice, use a disposable app such as invoices with one ext4 or XFS claim. Before moving real data, test a backup, confirm the target class and agree on downtime.",
      [
        "1. Find the app • In Inventory search for invoices. Check the namespace and open the claim name to see its disk and consumers. Select the claim or choose Select workload. Check the count and choose Plan migration.",
        "2. Choose new storage • For one claim, leave Destination type at StorageClass. Select the approved Target StorageClass, keep automatic creation checked and leave Staging PVC blank. For several claims use Apply to checked, then review every row.",
        "3. Choose downtime • Use One-pass copy to stop the app for the whole move or Two-stage copy to copy first while the app runs. Check link preservation, temporary storage and any schedule. For direct cloning, leave the snapshot class blank.",
        "4. Plan shutdown • Choose Have K8ator stop an app and check the workload, or stop it yourself. Include every other writer and any service that could restart the app. For one pass, stop manual writers before copying.",
        "5. Review and start • Choose Review. Check both volumes, shutdown and timing. If asked, approve the claims and review again. Read the Start or Schedule action before confirming. Keep the page open until submission and save the namespace and run ID.",
        "6. Finish the switch • One pass includes the switch. For two stages use Run history → Open run. When the online copy is ready, stop manual writers before the scheduled time. For an unscheduled switch, stop them and choose Start final sync & switch.",
        "7. Check and restart • After the switch, choose Verify data. When every claim passes, choose Restart workloads or Resume reconciliation if offered. Start apps you stopped. Read an existing record and test a new write."
      ].join('\n'),
      "Use empty, dedicated storage. Keep writers stopped through verification. For shared folders, local disks on different nodes or virtual machines, see What’s supported first. Do not uninstall while runs, schedules, checks or application holds remain open."
    ],
    support: [
      "Supported resources and limits",
      "K8ator moves data between compatible claims inside one Kubernetes cluster. Inventory can show storage that cannot be moved. Check permissions, driver capabilities and placement before choosing a method.",
      [
        "Files • Plan up to 200 claims in one namespace. Pair ext4 or XFS disks, compatible NFS volumes or qualified shared filesystems. Keep one direction per group. Grouped one-pass file copies need CSI storage.",
        "Disks • Plan a raw block claim individually in the dashboard. Use one pass with all writers stopped. For manual storage, choose a compatible bound claim or reserve an available volume.",
        "Separate procedures • Open the source claim for a Kubernetes-only SMB pair or local volumes pinned to different nodes. Both require administrator preparation.",
        "Applications • Choose approved shutdown actions. Coordinate external writers, scheduled jobs and controllers that could recreate the application. Review future replicas with the app owner."
      ].join('\n'),
      "K8ator uses Kubernetes APIs and Pods. It cannot manage storage servers, repair nodes, fence external clients or edit Git repositories. Live KubeVirt migration and arbitrary network paths are outside this dashboard."
    ],
    terms: [
      "Storage terms in plain language",
      "A cluster is a group of computers managed by Kubernetes. A namespace groups an app’s resources. Each computer is a node. A pod runs one or more parts of the app.",
      [
        "PVC • The named request for storage that the app uses.",
        "PV • The volume record that points to the real disk or shared folder. Bound means Kubernetes connected the two.",
        "StorageClass • A recipe for providing storage. CSI is the standard interface Kubernetes uses to talk to storage drivers.",
        "Writer • Anything that can change the data. A replica is one running copy of an app.",
        "Filesystem • The way files are organized on disk. Linux examples include ext4 and XFS.",
        "RWO • ReadWriteOnce. One computer can mount the disk for writing, even when several parts of an app run there.",
        "RWOP and RWX • One Pod can use a ReadWriteOncePod claim. ReadWriteMany allows writers on multiple nodes.",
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
      "Each row is a named request for storage, also called a claim or PVC. You may see one claim under several apps. Counts at the top describe the full inventory.",
      "Open a name to inspect it. Check a box to include the claim in a plan. Refresh to get current information. Choose Plan migration to set destinations.",
      "Only visible namespaces are listed. If the list looks incomplete, clear filters and check controller access. Local staging mode shows worker reports in Run history."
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
      "The controller is the service that runs approved migrations. This box lists the namespaces it watches and any permissions that are missing.",
      "Expand the status. If access is incomplete, ask the installer to check the watched namespaces, k8ator-controller account and listed permissions. Refresh after a correction. Read Helm settings to identify optional capabilities.",
      "Ready covers the controller checks shown. Workers still need admission, placement, data access and suitable storage. Cluster-wide administrator access is unnecessary. Never grant it to clear a failed check."
    ],
    security: [
      "Console security and permissions",
      "Treat the console as privileged. Anyone who can submit work can affect application availability and data across the controller’s configured scope.",
      [
        "Connect locally • Open a loopback port forward on a trusted workstation. Keep it private and close it when done. Without consoleUsers, other processes that reach the forward can operate the console.",
        "Separate responsibilities • operators controls who can open the forward through the chart’s grants. Optional consoleUsers adds a login for named users. All signed-in operators have the same migration scope.",
        "Review access • The controller can create Pods, change storage bindings and manage approved workloads. Limit access to the controller and watched namespaces, including who can create Pods or use powerful worker accounts."
      ].join('\n'),
      "Never expose the console publicly. Keep credentials out of drafts, screenshots and support requests. A Pod can access sensitive data through mounted volumes even with limited Kubernetes permissions."
    ],
    helm: [
      "Helm settings and installation checks",
      "Helm values are settings for the administrator installing K8ator. Ask which are enabled before planning. The dashboard cannot enable them.",
      [
        "Scope • Install the controller separately. Set watchNamespaces to existing trusted workload namespaces. Use one scheduler per workload namespace. Review operators, consoleUsers and workloadPolicies for login and application control.",
        "Storage • Use stateStorageClass for scratch space when needed, including classless targets. cloneDrivers approves temporary CSI copies. sharedFilesystems lists qualified kernel filesystems. Each pair still needs live checks.",
        "Capacity • parallelDrivers approves drivers for concurrent copies. parallelCopies limits a plan. copyBudget shares copy and switch capacity across plans. bulkVolumeInventory permits wider volume listings for large plans.",
        "Optional workflows • Review worker permissions, image access and the dedicated SMB coordinator separately. Rehearse each profile with disposable storage before using application data."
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
      "Workers need permission to access the mounted data. An administrator should approve the narrowest access that preserves the required file attributes or disk contents.",
      [
        "File owners • Review fileOwnerNamespaces for mixed ownership and fileWorkerServiceAccount for a dedicated file worker. Owner preservation can require user 0 and limited file capabilities. Restrict Pod creation in those namespaces.",
        "Probes and devices • probeWorkerServiceAccount selects an account for non-root probes and raw workers. Only consider rawDeviceOwnerNamespaces for a root-only device in an approved namespace. It allows user 0 on a dedicated tokenless account.",
        "SELinux • verifySELinuxLabels checks uniform labels for supported ext4 or XFS copies. Review application fsGroup handling and OnRootMismatch to avoid changing permissions on restart. This profile rejects links and shared file copies."
      ].join('\n'),
      "Check worker admission, including security policy and injected settings. Do not bypass protections with a privileged Pod or a broad role. K8ator leaves CSI attachment, device repair and host operations to the platform."
    ],
    search: [
      "Find a claim",
      "Search narrows the inventory as you type. The adjacent filters apply at the same time.",
      "Try part of a claim, volume or workload name, such as orders. In the connected inventory you can also search a label or driver. Clear the text and reset filters to see more.",
      "Hidden rows stay selected. Check the total on Plan migration before you continue."
    ],
    namespace: [
      "Namespace",
      "A namespace is a named area of the cluster, often dedicated to one app or team. Two apps in different namespaces can have identically named claims.",
      "Choose the area where the app runs. For an existing target or run lookup, enter the exact original namespace, for example orders.",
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
      "Keep the same volume mode. Pair disks using RWO or matching single-pod RWOP on CSI ext4 or XFS. Pair supported shares using matching RWO or RWX. See the shared filesystem checks for compatible types. A disk and an NFS share require RWO. Run block copies individually. A writable mount is a possible writer even if the app looks idle."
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
      "Use Select all for eligible rows matching the filters. Select workload includes its eligible claims even outside the filters. Clear selection removes all checkmarks.",
      "Selections survive filtering. Include every disk the app needs for a consistent restart. A plan accepts 1 to 200 claims. One coordinator records and verifies the group before switching. Keep each application together when splitting larger selections."
    ],
    owners: [
      "Workloads and consumers",
      "A workload is an application managed by Kubernetes. A consumer is a pod that attaches the claim. The owner can start new pods after you stop one.",
      "Check each owner, pod and node. Review regular, startup and temporary containers. Coordinate every app that might write, including clients outside Kubernetes.",
      "Unmounted means no visible pod is using the claim. It cannot rule out outside writers, scheduled jobs or a controller that starts a replacement."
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
      "Use empty, dedicated storage. Contents can be overwritten. A source cannot double as a destination. Each source needs a different target."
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
      "NFS is a shared folder on a network. Use the managed plan for compatible, dynamically provisioned CSI storage. K8ator checks Kubernetes workloads in this cluster. Have the administrator exclude outside writers throughout migration and verification.",
      [
        "Choose pairs • Use matching RWO or RWX for two NFS shares. Pair an ext4 or XFS disk and NFS share only with RWO. Use one direction per plan. Choose whole, hard-mounted exports with AUTH_SYS, matching numeric owners, suitable root access and no hidden rules.",
        "Choose permissions • Use ordinary Unix modes only when there are no links or access lists. For links or Linux ACLs, select Preserve links and Linux POSIX access lists. For two NFSv4 shares with the same identity mapping, the native option preserves ordered rules and hard links. It rejects symbolic links and separate audit lists.",
        "Other shared filesystems • Choose approved shared POSIX storage only for two independent, qualified kernel mounts with compatible Linux access lists. This profile checks links and root attributes.",
        "Confirm • After binding, confirm both permissions and writer exclusion. Choose one pass or finish a two-stage copy with writers stopped. Verify data before restarting."
      ].join('\n'),
      "Ask about file owner access and a temporary state storage class. Custom security labels, special files and temporary clones are unsupported here. Check NFSv4.2 support when application attributes must survive. K8ator cannot translate permission models or change server rules."
    ],
    method: [
      "Choose how long the app can be offline",
      "One pass copies all data during downtime. A two-stage move copies most data while the app is running, then finishes during downtime.",
      "Use two stages for compatible filesystems when downtime matters. Choose one pass if a live read is unsafe or the source is a raw device. If a method is unavailable, check the reason under Copy method.",
      "Both methods need all writers stopped for the final check. Time for scanning, verification, switching and restarting can be substantial even if little data changed."
    ],
    online: [
      "Two-stage copy",
      "The first pass reads the source while the app runs. Changes made during the copy are checked again before switching.",
      "Start the staged copy. Open it in Run history. Copy changes refreshes a completed online pass. Before the scheduled start or before choosing Start final sync & switch, stop every manual writer.",
      "A compatible active RWO source can share the app’s node. RWOP and disks needing an isolated read require approved temporary copies. Compatible RWX shares can use a read-only first pass. Use the separate SMB workflow for SMB. Check storage pool space as the app writes. Deleted clones can still consume backend capacity."
    ],
    offline: [
      "One-pass copy",
      "The application is stopped for the entire transfer. This can be simpler when downtime is acceptable.",
      "Arrange a maintenance window. Set who stops writers. Start or schedule the migration. Wait through copy and independent verification before allowing writes.",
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
        "Choose a future time in the browser’s local time zone. Check the displayed time in review, especially across daylight saving changes. Allow for binding, checks and the first pass. Stop manual writers before the window opens.",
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
      "If submission is uncertain or the Job is missing, preserve the schedule, journal and both copies. Have an administrator compare the recorded attempt and Job UID with the cluster. Never create a replacement Job by hand. Keep writers stopped if cutover began."
    ],
    auto: [
      "Automatically create staging claims",
      "K8ator can request missing destination claims when you start a managed migration.",
      "Select a target class and leave this checked to request claims using the source capacity, access mode and volume mode. If preparing them yourself, clear the option. When Download destination PVCs is offered, have an administrator inspect and apply the manifests, then refresh the bindings.",
      "Existing claims are never recreated, but copying can overwrite their contents. Manual PV reservations and SMB use separate procedures. A storage provider may need time to bind."
    ],
    apps: [
      "Applications and GitOps",
      "Writers are anything that can change the app’s data. Kubernetes runs copies of apps called replicas. Pausing a manager prevents it from making changes. It does not stop an app that is already running.",
      "For a single supported app, choose Have K8ator stop an app and check its name. With several apps use the rows to delegate each stop to K8ator or keep it manual. For one pass, stop manual writers before the copy starts. For two stages, stop them just before final sync.",
      "If another service restarts stopped apps, arrange to pause it first. Keep all other writers stopped until Verify data succeeds. Stopping an app affects every volume it uses."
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
      "Verify the controller and namespace. Stopping a Deployment takes all of its replicas offline. Check for other writers separately."
    ],
    gitops: [
      "Suspend GitOps or an operator",
      "A manager can recreate stopped apps or restore an old storage setting. Pausing it is separate from stopping the app.",
      "Select the approved workload. Coordinate any other managers with their owners. Before resuming, check the desired class for future replicas and update repository configuration separately. After verification choose the restart or reconciliation action offered.",
      "workloadPolicies can authorize a HelmRelease or a compatible Kubernetes operator. K8ator cannot write Git or automatically update a Git-backed Application or Kustomization. Resuming reconciliation can start writers immediately."
    ],
    copySharing: [
      "Concurrent copies",
      "One copy slot lets one worker copy a source and destination pair. Automatic shares capacity across this controller’s plans. Copies for stopped applications take priority over background work.",
      [
        "Choose Automatic for normal use. To reduce load, choose Manual and enter a maximum within the displayed range. Choose 1 to take turns. The administrator can also set parallelCopies, approve independent drivers in parallelDrivers and cap shared usage with copyBudget, including business hours in UTC.",
        "Check Transfer performance to compare the allocated slots and actual concurrency. Switching names has its own limit."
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
      "A block claim exposes a disk directly. Every sector can contain data. Choose one raw source in the dashboard and use a one-pass copy with all writers stopped.",
      [
        "Size • Prefer Require the same size. For an approved larger disk, choose Zero and verify extra space. K8ator clears and reads back the extra bytes. This destroys any previous contents and does not grow a filesystem.",
        "Verification • The copy worker compares the entire disk. Separate readers check access and sample sectors through the original claim name after switching and again before an approved restart. Keep the app stopped until the current check passes.",
        "Access • Confirm the worker can open both devices. For root-only devices, ask an administrator to review the optional rawDeviceOwnerNamespaces setting."
      ].join('\n'),
      "Smaller targets, incompatible logical sectors and uncertain disk identities are refused. Stop or fence all external users of a manual iSCSI disk. For local devices on different nodes, use the two-node procedure."
    ],
    rawRecovery: [
      "Raw disk waits and interrupted writes",
      "An unresponsive disk can still complete a write. Keep applications stopped. Preserve both disks, the Job, coordinator record, copy Pod and journal.",
      [
        "Waiting for disk I/O • The worker has reported no progress for four minutes. Check Pod events and CSI health. Allow the original worker to continue if storage recovers. A replacement coordinator in the same Job can resume watching that writer once after identity checks.",
        "Interrupted copy • After a qualifying device error and confirmed release of both disks, one authorized replacement can verify the full source and rewrite the entire target from the first sector. A mismatch or another error stops recovery.",
        "Failed disk check • Wait for any active retry. If ownership is unknown, ask the administrator to inspect the Job. After resolving a failure before restart, Retry disk check and restart can start the application immediately if the new read passes."
      ].join('\n'),
      "Never use a byte count as a resume point. Do not force a detach or start another writer. K8ator cannot reconnect a disk or repair a node. Ask the platform administrator to resolve persistent attachment failures."
    ],
    fence: [
      "Confirm external writers have stopped",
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
      "Downloading a plan creates nothing. Drivers must match and the restored disk must be distinct and large enough. Stop writers and compare against the original before switching."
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
      "This file starts no work. Both identities will be checked again. Keep outside writers stopped during transfer. Never use the receipt for a replacement volume."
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
        "Download the binding receipt and have the operator register the transfer. Stop consumers on both sides and prevent other writers from accessing the storage. Keep them stopped through verification and release."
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
      "Inspect Pod events, quota and bindings if a probe or cleanup fails. Preserve any uncertain temporary claim and its volume. Never bypass finalizers. The final switch still requires stopped writers and a fresh comparison."
    ],
    startRun: [
      "Start or schedule the move",
      "The action label tells you whether K8ator will create storage, start a copy now or record a future start.",
      "Check the run ID and target list one last time. For an immediate offline move, stop manual writers first. After submission open Run history to follow the saved migration.",
      "This action can create claims, overwrite destinations and interrupt apps. If the page loses connection, look up the original run before submitting another."
    ],
    after: [
      "What changes at cutover",
      "K8ator recreates the application’s original claim name on the destination disk. It gets a new UID. The staging name is consumed.",
      "Keep writers stopped. Verify through the recreated claim names, then restart or resume as approved. Check reads and a test write through the application. Confirm backup coverage, class settings for future replicas and the retention decision with the storage owner.",
      "Keep the retained source until recovery is settled. It becomes stale as soon as new writes reach the destination. Switching back blindly can lose data."
    ],
    history: [
      "Run history",
      "A run is a saved migration. A pass is one copy or comparison within it. This page can show scheduled work, active runs or reports from a standalone worker.",
      "Refresh and find the namespace and run ID. Open a run to see its next step. If it is missing, use Find a run with the original values.",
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
      "For a two-node move, leave manual writers stopped through release. Check the binding and start the application on the destination node after release. If blocked, retain both copies and have the operator inspect the executor record."
    ],
    progress: [
      "Copy and verification progress",
      "100% copied means the reported copy work finished. Verification, claim switching and application startup can still be pending.",
      [
        "Read the next action above the counter. Online copy ready means the application is still using its source. After switching, the original names point to the new volumes. Leave writers stopped and follow the independent check for this storage type.",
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
        "Downtime • Compare Writer stop to rebind with Writer stop to readiness. For staged moves, use Copy changes near cutover to update the estimate. Allow for shutdown, another scan, verification, switch and restart."
      ].join('\n'),
      "A previous pass cannot guarantee downtime. If limits stay low, check API response times, admission delays, competing plans, storage latency and attachment capacity with the administrator."
    ],
    manage: [
      "Continue a saved run",
      "The available actions depend on the last saved step. They operate on the namespace and run ID above.",
      "Load the latest record. Refresh staged data if useful. Stop manual writers, switch claims, verify the new connection, then restore the app or its manager when offered.",
      "Avoid starting a second run on the same storage. If anything failed, review storage and recovery before restarting an app."
    ],
    refresh: [
      "Refresh staged data",
      "Another online pass copies changes made since the previous pass. Your app continues using the original storage.",
      "Choose Copy changes before the outage to reduce the amount left to transfer. Wait until the pass completes and review its status.",
      "This consumes storage resources. It does not switch claims or replace the final check with writers stopped."
    ],
    switch: [
      "Final sync and switch",
      "This starts the part of a staged move that needs downtime. K8ator checks identities, compares the stopped data and reconnects the original names to verified storage.",
      "Stop every manual writer. Check that automatic shutdown and any manager pause match the plan. Start final sync and keep writers stopped through verification.",
      "Even if zero bytes changed, the data and metadata must match again. If only some claims switch, keep the entire group stopped and inspect recovery."
    ],
    verify: [
      "Verify the new volumes",
      "Keep every writer stopped. A separate reader checks the destination through the recreated application claim names. A completed transfer alone cannot authorize a restart.",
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
      "Resuming a manager can start writers immediately. Kubernetes retries application mounts. K8ator reports startup status without replacing application Pods to repair a mount. Check Pod events, CSI health, replica counts and application logs if readiness is uncertain. Keep traffic paused until the application is healthy."
    ],
    evictions: [
      "Stop a standalone pod",
      "A pod is a running copy of your application. A standalone pod has no controller to recreate it. Its temporary files disappear when it stops.",
      "Save its deployment file first. Select each pod that may stop, or select all. K8ator asks Kubernetes to stop the chosen pods before the final copy. Recreate them after verification.",
      "Only standalone pods mounting your source qualify. Managed, static and temporary-volume pods are excluded. Disruption budgets can block shutdown. Review a replaced pod again."
    ],
    groupPoint: [
      "One recovery point for related disks",
      "This optional snapshot captures all selected source volumes at one point after writers stop. Storage snapshots alone cannot flush application memory.",
      "Ask for a VolumeGroupSnapshotClass and give only these source claims a shared label, such as migration-set=ledger. Save pending changes, stop outside writers, and verify the snapshot in Storage and recovery.",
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
      "Kubernetes and CSI control attachments and mounts. Keep the original run open. Leave an online app on its source. If writers already stopped, keep them stopped until verification succeeds.",
      [
        "Waiting for storage • With filesystemStartupRecovery set to auto, K8ator tests whether the worker can receive a Pod-specific write permit. For eligible stopped copies, repeated mount failures before startup can trigger up to three replacements, then up to 30 more minutes waiting on the last Pod. Inspect events and CSI health.",
        "Interrupted write • Eligible one-pass CSI copies and stopped final passes with isolated source copies can retry a qualifying data failure once. K8ator waits for release, then checks the source and partial target against a private checkpoint. Changed data stops recovery.",
        "Lost worker • Moving an eligible copy to another node requires cluster-confirmed isolation and release of all applicable attachments, including run state. Up to three replacements per pass are possible. Fixed-node plans cannot move. Supported shared file recovery requires a stopped pass and continued exclusion of outside writers."
      ].join('\n'),
      "Missing heartbeats, a vanished Pod and a progress counter cannot establish that writing stopped. Never force a disconnect. Mount retry, partial copy recovery and worker replacement have separate conditions. Preserve all evidence if a check fails."
    ],
    cancel: [
      "Cancel or resume an interrupted run",
      "Resume interrupted migration continues the saved plan. Check the original storage and every writer first. An active Job may continue even when this page is closed.",
      [
        "Before a switch • If offered, Cancel and keep original claims checks the bindings, restores any replica counts K8ator changed and releases a paused manager. This can restart writers. Inspect partial copies and use fresh staging for a new run.",
        "During a switch • If any binding changed, keep the group stopped and inspect each member before resuming. Recheck all volumes independently after the switch.",
        "Schedules • Check due schedules can start eligible work throughout the namespace. Use it only when every due plan is ready."
      ].join('\n'),
      "Cancelling a pending schedule differs from cancelling an interrupted migration. Neither action rolls back a completed switch. Never start a second run while writer ownership is uncertain."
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
        "2. Confirm each application • Check the final PVC and PV identities, independent verification and writer release. Confirm expected replica counts, readiness, reconciliation and future storage settings. Test reads and writes and confirm backup coverage. Resolve any remaining mount guards or paused managers through the original workflow.",
        "3. Preserve recovery records • Record namespaces, run IDs, binding identities and verification results. Keep journals, retained PVs, recovery claims, snapshots, private coordinator state and required access grants under an approved retention plan. Preserve standalone dashboard history before removing its state claim.",
        "4. Review leftovers • Use Find untracked storage in Run history. Have the administrator inspect per-run resources separately, including temporary claims, Jobs and permissions. Confirm ownership and actual use before any cleanup.",
        "5. Remove the installation • Once the checks pass, close the port forward. Have the administrator confirm the cluster, release name and controller namespace, then remove that release with Helm or follow the matching installation procedure. Confirm the controller is gone and the applications remain healthy."
      ].join('\n'),
      "Uninstalling the console does not undo a migration or retire all per-run resources. Never delete a workload namespace, retained volume, recovery record or unresolved protection as an uninstall shortcut."
    ],
    warning: [
      "When a check needs attention",
      "A warning may indicate missing information, an incompatible selection or a failed operation. Read the message beside this help button first.",
      "Check the affected claim in Inventory. Refresh bindings or reload the saved run. Check controller access, storage events, available space and other writers before retrying.",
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
    inventory:['pick','inspector','controller'], inspector:['owners','mode','binding','snapshot'],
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
  const dialog = document.createElement('dialog');
  dialog.id = 'helpDialog';
  dialog.setAttribute('aria-label','K8ator help');
  dialog.innerHTML = `<header>
      <strong><span aria-hidden="true">?</span> K8ator help</strong>
      <button type="button" class="helpClose" aria-label="Close help" autofocus>Close <span aria-hidden="true">×</span></button>
    </header>
    <div class="helpTools">
      <input type="search" placeholder="Search help, e.g. shared folder" aria-label="Search help" autocomplete="off">
      <div><button type="button" data-topic="start">Getting started</button>
        <button type="button" data-topic="support">What’s supported</button>
        <button type="button" data-topic="terms">Glossary</button></div>
    </div>
    <div class="helpBody" tabindex="0" role="region" aria-labelledby="helpTitle">
      <h2 id="helpTitle" aria-live="polite"></h2>
      <section><p></p><h3>What to do</h3><div class="helpSteps"></div>
        <aside><h3>What to watch for</h3><p></p></aside>
        <div class="helpRelated"></div></section>
      <div class="helpMatches"></div>
    </div>`;
  document.body.append(dialog);
  const find = selector => dialog.querySelector(selector);
  const input = find('input'), title = find('h2'), matches = find('.helpMatches');
  const body = find('.helpBody'), steps = find('.helpSteps');
  let original, origin;
  // Search help copy only. Reading the live document would index names,
  // identifiers and form contents, including information hidden by filters.
  const index = Object.entries(topics).map(([id, parts]) =>
    ({id, name:parts[0], text:parts.join(' ').toLowerCase()}));
  function topicButton(key, label = topics[key][0]) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.topic = key;
    button.textContent = label;
    return button;
  }
  // Keep the original opener while following related topics or search hits.
  // It supplies both the return link and the focus target on dismissal.
  function showTopic(key) {
    const [name, intro, how, limit] = topics[key];
    title.textContent = name;
    find('section').hidden = false;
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
    matches.replaceChildren();
    input.value = '';
    dialog.scrollTop = body.scrollTop = 0;
    for (const b of dialog.querySelectorAll('.helpTools button'))
      b.setAttribute('aria-pressed', String(b.dataset.topic === key));
  }
  input.addEventListener('input', () => {
    const query = input.value.trim().toLowerCase();
    if (!query) return showTopic(original);
    const synonyms={rbac:'permission',scheduling:'schedul',scheduled:'schedul',images:'image',pvcs:'claim',pvc:'claim',k8s:'kubernetes',move:'mov',moving:'mov',folders:'folder',shutdown:'stop',permissions:'permission',restore:'restor',volumes:'volume',renamed:'name',rename:'name',pvs:'volume',apps:'app'};
    const words = query.split(/\s+/).map(w=>Object.hasOwn(synonyms,w)?synonyms[w]:w);
    const items = index.filter(x => words.every(word => x.text.includes(word)))
      .sort((a,b) => Number(b.name.toLowerCase().includes(query)) - Number(a.name.toLowerCase().includes(query))
          || a.name.localeCompare(b.name));
    for (const b of dialog.querySelectorAll('.helpTools button')) b.setAttribute('aria-pressed','false');
    title.textContent = items.length ? items.length+' matching topic'+(items.length===1?'':'s') : 'No matches. Try a shorter search.';
    find('section').hidden = true;
    matches.replaceChildren(...items.map(item => topicButton(item.id)));
    dialog.scrollTop = body.scrollTop = 0;
  });
  dialog.addEventListener('click', event => {
    event.stopPropagation();
    const b = event.target.closest('button');
    if (b?.dataset.topic) {
      showTopic(b.dataset.topic);
      body.focus({preventScroll:true});
    } else if (b || event.target === dialog) dialog.close();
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
    liveClass:'classFilter', liveMode:'mode', volumeMode:'mode', pickVisible:'pick',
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
    refreshPortable:'portableSmb', refreshWarm:'refresh', finalizeWarm:'switch', readBack:'verify', restoreCutover:'restart',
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
    'Refresh staged data':'refresh', 'Switch claims':'switch', 'Verify the new volumes':'verify',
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
