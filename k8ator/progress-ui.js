/* Rendered progress for the served UI. Logical bytes are weighted. A full transfer is not a verified migration or cutover. */
// Weight by bytes across the current attempts. Dropping a member with an unknown total
// would make a partial group look finished.
function progressMeasure(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return { state: "indeterminate", reason: "empty" };
  const parts = rows.map(row => {
    const total = Number(row && row.total);
    const done = Number(row && row.done);
    if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(done) || done < 0) return null;
    return { done, total };
  });
  if (parts.some(part => part == null)) return { state: "indeterminate", reason: "unknown-total" };
  const total = parts.reduce((sum, part) => sum + part.total, 0);
  const done = parts.reduce((sum, part) => sum + Math.min(part.done, part.total), 0);
  const value = Math.floor((100 * done) / total);
  const verified = rows.every((row, index) => row && row.phase === "Verified" && parts[index].done >= parts[index].total);
  return { state: "known", value, verified, done, total };
}

function progressTitle(run) {
  const status = (run && run.status) || "";
  const operation = String((run && run.operation) || "");
  if (run?.kind==="GroupStatus" && status!=="Failed" && status!=="Cancelled") {
    if (run.waitingForDiskIO?.length) return "Waiting for disk I/O";
    if (run.waitingForMount?.length) return "Waiting for storage";
    if (run.recheckingRawCopy?.length) return "Recovering the interrupted disk copy";
    if (run.recheckingFinalCopy?.length) return run.transferStep === "offline"
      ? "Checking the interrupted one-pass copy" : "Checking the interrupted final copy";
    if (run.recoveringFilesystem) return "Reconnecting filesystem";
    if (run.recoveringWorker) return "Rechecking on another worker";
    if (run.recoveringDevice) return "Reconnecting disk";
    if (run.deviceCheck?.state==="checking") return "Checking disk access";
    if (run.cutover) return "Storage switched";
    if (run.canFinalize) return "Online copy";
    if (run.transferStep==="cancelling") return "Cancelling scheduled copy";
    if (run.scheduleKind==="offline") return "Waiting to start";
    if (run.transferStep==="final") return "Final sync and switch";
    if (run.transferStep==="offline") return "One-pass copy";
    if (run.transferStep==="switch") return "Switching storage";
    if (run.transferStep==="online") return operation==="sync" ? "Updating the online copy" : "Online copy";
  }
  const labels = [];
  if ((run && run.scheduled) || status === "Scheduled") labels.push("Scheduled");
  if (status === "Staged" || status === "Awaiting cutover" || (run && run.pendingFinal)) labels.push("Pending final cutover");
  let kind = "";
  if (run && run.cutover === true && /cutover/i.test(operation)) kind = "Final cutover";
  else if (/^sync\b/i.test(operation)) kind = "Warm resync";
  else if (/^swap\b/i.test(operation)) kind = "Swap in progress";
  else if (operation.toLowerCase() === "copy" || /initial copy/i.test(operation)) kind = "Initial copy";
  else if (!/cutover/i.test(operation)) kind = operation;
  if (kind && !labels.includes(kind)) labels.push(kind);
  if (run && typeof run.attempt === "number" && run.attempt >= 1) labels.push("Attempt " + run.attempt);
  return labels.join(" · ") || "Pass";
}

function priorAttemptBytes(run) {
  const attempts = run && Array.isArray(run.attempts) ? run.attempts : null;
  if (!attempts || !attempts.length) return null;
  const last = attempts[attempts.length - 1];
  if (!last || !Array.isArray(last.claims)) return null;
  let sum = 0;
  let known = false;
  for (const row of last.claims) {
    const done = Number(row && row.done);
    if (!Number.isFinite(done) || done < 0) continue;
    sum += done;
    known = true;
  }
  return known ? sum : null;
}

function independentMatch(receipt) {
  return receipt?.matched === true && typeof receipt.client==="string" && receipt.client!=="" &&
    receipt.client!=="worker" && typeof receipt.digest==="string" && receipt.digest!=="" &&
    receipt.digest===receipt.expectedDigest;
}

function freshClientNote(run, accepted) {
  const receipt = run && run.freshClient;
  const present = !!receipt && typeof receipt === "object" && !Array.isArray(receipt);
  if (!accepted) {
    return present ? " Fresh-client readback is not accepted before the pass is verified." : "";
  }
  if (!present) return " Worker staging readback only. Not a fresh-client readback.";
  const history = receipt.priorMatches ? " Earlier matching read kept in history." : "";
  if (independentMatch(receipt)) {
    return " Fresh-client readback matched." + history;
  }
  return " Fresh-client readback did not match. Not a verified fresh-client readback." + history;
}

// Data transfer, claim handoff and independent readback are separate milestones. A full
// byte counter alone cannot release a stopped application.
function progressVerdict(run, rows) {
  const measure = progressMeasure(rows);
  const failed = (run && run.status === "Failed") || (rows || []).some(row => row && row.phase === "Failed");
  const restarted = run && (run.restarted === true || Number(run.attempt) > 1);
  const prior = priorAttemptBytes(run);
  const kept = prior == null ? "" : " Previous attempt recorded " + prior + " bytes and those bytes are not added again.";
  const accepted = measure.state === "known" && measure.verified && !failed;
  const fresh = freshClientNote(run, accepted);
  if (run?.kind==="GroupStatus" && !failed) {
    if (run.status==="Cancelled") return "This run was cancelled. Check the storage record before reusing a destination.";
    if (run.cutover && accepted) {
      if (!run.freshClient) return "The app’s storage names now point to the new disks. A separate check through those names is still required.";
      return independentMatch(run.freshClient) ? "A separate reader confirmed the data through the new storage connection." :
        "The independent check did not confirm a match. Keep writers stopped and review the run.";
    }
    if (run.transferStep==="online" && !run.canFinalize) return "The app can keep writing during this pass. Wait for the online copy to finish before choosing when to switch.";
    if (run.canFinalize) return "The online pass is ready. The original is still in use and may have newer data.";
    if (run.transferStep==="final" || run.transferStep==="offline" || run.transferStep==="switch")
      return "The counter measures copy work only. Keep writers stopped until the switch and independent check finish.";
  }
  if (!failed && run && run.cutover === true && measure.state === "known" && measure.verified) {
    return "100% verified read-compare. This durable record proves cutover." + (failed ? "" : fresh);
  }
  if (measure.state !== "known") {
    const prefix = failed ? "Failed attempt. " : restarted ? "Restarted attempt. " : "";
    return prefix + "Unknown total. Not a verified migration or cutover." + kept + fresh;
  }
  if (failed) return measure.value + "% transferred. Failed attempt. Not a verified migration or cutover." + kept + fresh;
  if (restarted && !measure.verified) return measure.value + "% transferred. Restarted attempt. Not a verified migration or cutover." + kept + fresh;
  if (!measure.verified) {
    const recorded = run && run.status === "Complete" ? " Recorded complete without verified logical bytes." : "";
    return measure.value + "% transferred." + recorded + " Not a verified migration or cutover." + kept + fresh;
  }
  return "100% verified read-compare. Not a cutover." + kept + fresh;
}

function progressMeter(rows, label, big, managedCopy=false) {
  const measure = progressMeasure(rows);
  const text = measure.state === "known"
    ? (measure.verified ? measure.value + (managedCopy?"% copied":"% verified read-compare") : measure.value + "% transferred")
    : "Unknown";
  const value = measure.state === "known" ? ' value="' + measure.value + '"' : "";
  return '<div class="meter' + (big ? " overall" : "") + '"><progress max="100" aria-label="' + esc(label) + '"' + value + ' aria-valuetext="' + esc(text) + '"></progress><b>' + esc(text) + "</b></div>";
}

function meter(rows, label, big) {
  return progressMeter(rows, label, big);
}

function progressPanel(run) {
  const source = (run && run.claims) || [];
  const managedCopy = run?.kind==="GroupStatus";
  const title = progressTitle(run) + (managedCopy ? "" : " progress");
  const pending = managedCopy && !run.cutover && !["Failed","Cancelled"].includes(run.status) &&
    (run.scheduleKind==="offline" || run.transferStep==="cancelling");
  if (pending) {
    const message = run.transferStep==="cancelling" ? "Waiting for cancellation to be confirmed." :
      run.window==="missed" ? "The start window passed. Choose a new time to begin." :
      "Copying has not started. Progress will appear when the scheduled work begins.";
    const names = source.map(c=>'<li><code>'+esc(c.namespace+"/"+c.name)+'</code></li>').join("");
    return '<article class="card"><div class="progresshead"><h2>'+esc(title)+'</h2><p class="runhint">'+
      message+'</p><ul>'+names+'</ul></div></article>';
  }
  const rawRecovery = managedCopy && typeof run.rawBlockRecovery === "boolean" ?
    '<p class="meta">Raw disk verification ' + (run.rawBlockRecovery ?
      'requires write approval for each Pod. A replacement waits for verified isolation and CSI detach. An eligible copy reads the stopped source once more before writing. An interrupted write can trigger one verified full rewrite. K8ator cannot repair the host.' :
      'checks the disk and stops if it cannot verify the data.') + '</p>' : '';
  const startup = managedCopy && typeof run.filesystemStartupRecovery === "boolean" ?
    '<p class="meta">Filesystem startup ' + (run.filesystemStartupRecovery ? 'can retry a K8ator worker before copying. Application mounts stay under Kubernetes control. Kubernetes and the CSI driver must mount the volume. If the mount stays unavailable, the run stops.' : 'stops on a failed mount under this worker policy.') + '</p>' : '';
  const claims = managedCopy && run.canFinalize ?
    source.map(row=>row.phase==="Verifying"?{...row,phase:"Staged"}:row) : source;
  const rows = claims.map(claim => '<tr><td><code>' + esc(claim.name) + "</code>" + (claim.fidelity ? '<div class="meta">' + esc(claim.fidelity) + "</div>" : "") + "</td><td>" + esc(claim.namespace) + "</td><td>" + esc(managedCopy && claim.phase==="Verified" ? "Copy checked" : claim.phase) + (claim.error ? '<div class="runerror">' + esc(claim.error) + "</div>" : "") + "</td><td>" + bytes(claim.done) + " / " + bytes(claim.total) + "</td><td>" + progressMeter([claim], (claim.namespace || "") + "/" + (claim.name || ""), false, managedCopy) + "</td></tr>").join("");
  return '<article class="card"><div class="progresshead"><div class="flex"><h2>' + esc(title) + "</h2>" + progressMeter(claims, "Overall job progress", true, managedCopy) + '</div><p class="runhint">' + esc(progressVerdict(run, claims)) + '</p>' + startup + rawRecovery + '</div><div class="tablewrap"><table><thead><tr><th>PVC</th><th>Namespace</th><th>Phase</th><th>Completed work</th><th>Progress</th></tr></thead><tbody>' + rows + "</tbody></table></div></article>";
}
