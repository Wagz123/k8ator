'use strict';
const managed=document.body.dataset.controller==='true';
let controllerState=null, storageFilter='', activity=[], activityWarning='';
let refreshSequence=0, historyLoaded=false;
// In cluster discovery the namespace filter includes read-only PVCs. Keep that
// list separate from the namespaces we can query for jobs or change storage in.
let discoveryMode='', inventoryNamespaces=[], selectableOnly=false;
let namespaceUids=new Map();
const browseOnly=()=>!!discoveryMode&&!watched.length;
function migrationAccess(){
 if(discoveryMode==='inventory')return 'Inventory only';
 if(discoveryMode==='quickstart')return watched.length?'Quickstart':'No enabled namespaces';
 return 'Controller ready';
}
function accessInstructions(){
 if(inventoryError)return 'Restore the inventory connection and refresh before continuing.';
 return discoveryMode==='inventory'
   ?'This installation lists PVCs only. Ask the installer to enable migration for the app in Helm.'
   :'Quickstart includes new app namespaces automatically. Refresh Inventory to see the latest claims and access.';
}
function controllerSummary(){
 if(!managed)return '';
 const state=controllerState;
 const status=!state?'Checking controller':!state.ready?'Permissions incomplete':state.mode==='lab'?'Cluster admin · Lab only':migrationAccess();
 const alert=!state?.ready||state.mode==='lab';
 const scope=discoveryMode?'Migration access · '+watched.length+' app namespace'+(watched.length===1?'':'s'):state?.namespaces?.join(', ')||'Checking namespace access';
 return `<details class="controllerInfo${alert?' needsAttention':''}"><summary><i></i>${status}</summary>
   <div><strong>k8ator-controller</strong> · ${esc(scope)}
   ${discoveryMode==='quickstart'?'<p>Only trusted cluster administrators should open the port forward. The controller can change storage across eligible app namespaces.</p>':''}
   <p>${loginNamespace?'Signed in as '+esc(consoleUser)+'. ':''}${discoveryMode?accessInstructions():'The controller runs migrations using its own Kubernetes account.'} Close the local connection when you finish.</p>
   ${state?.fileOwnerNamespaces?.length?`<p>Mixed file ownership enabled in ${esc(state.fileOwnerNamespaces.join(', '))}. File workers in these namespaces can read restricted files and set ownership on the destination.</p>`:''}
   ${state?.problems?.map(x=>`<div>${esc(x)}</div>`).join('')||''}</div></details>`;
}
function inventorySummary(){
 if(discoveryMode){
  const readOnly=inventoryRows.filter(c=>c.readOnly).length;
  const selectable=inventoryRows.filter(c=>!gatedClaim(c)).length;
  const review=inventoryRows.length-readOnly-selectable;
  return `<div class="inventoryStats">
    <div data-guide="claims"><b>${inventoryRows.length}</b> PVCs in cluster</div>
    <div data-guide="pick"><b>${selectable}</b> Selectable</div>
    <div data-guide="discovery"><b>${readOnly}</b> Read-only</div>
    <div class="${review?'needsAttention':''}" data-guide="status"><b>${review}</b> Need review</div>
    ${controllerSummary()}</div>`;
 }
 const classes=new Set(inventoryRows.map(row=>row.sc).filter(Boolean));
 const count=inventoryRows.length;
 const unbound=inventoryRows.filter(c=>gatedClaim(c)||c.phase!=='Bound').length;
 const manual=inventoryRows.filter(c=>!c.sc).length;
 return `<div class="inventoryStats">
   <div><b>${count}</b> PVC${count===1?'':'s'}</div>
   <div><b>${classes.size}</b> StorageClass${classes.size===1?'':'es'} in use</div>
   <div><b>${manual}</b> Classless</div>
   <div class="${unbound?'needsAttention':''}"><b>${unbound}</b> Need review</div>
   ${controllerSummary()}</div>`;
}
function storageSelector(){
 const choices=[...new Set(inventoryRows.map(c=>c.sc||'__manual'))].sort();
 return `<select id="liveClass" aria-label="Filter by StorageClass"><option value="">All classes</option>${choices.map(sc=>`<option value="${esc(sc)}"${chosen(sc,storageFilter)}>${esc(sc==='__manual'?'Classless':sc)}</option>`).join('')}</select>`;
}
function operatorToken(){
 return managed?'':'<label class="field">Kubernetes bearer token<input name="token" type="password" autocomplete="off" required></label>';
}
function runLogin(){
 return managed?'':'<label class="field">Kubernetes bearer token<input id="callerToken" type="password" autocomplete="off"></label>';
}
function historyEntries(){
 if(browseOnly())return `<div class="heading"><h1>Run history</h1><button id="refreshHistory">Refresh</button></div>
   <div class="card empty"><h2 data-guide="discovery">No migration access</h2><p>${accessInstructions()}</p><button class="primary" data-view="inventory">Open inventory</button></div>`;
 const table=activity.map(row=>{
  const planned=row.stage==='Scheduled';
  const failed=/failed|missed|expired|NeedsReview/i.test(row.stage);
  const stage=({Firing:'Checking scheduled start',Dispatching:'Confirming Job submission',
    Submitted:'Watching submitted Job',NeedsReview:'Check the Job and run journal before starting again. Automatic retry is blocked.'})[row.stage]||row.stage;
  const timestamp=row.scheduledFor||(planned?row.schedule:row.created);
  const time=timestamp?new Date(timestamp).toLocaleString():'—';
  const name=esc(row.runId),ns=esc(row.namespace);
  const action=planned?`<button data-cancel-run="${name}" data-ns="${ns}">Cancel schedule</button>`:
    `<button class="openRun" data-open-run="${name}" data-ns="${ns}">Open run</button>`;
  const claims=row.claims.slice(0,3).join(', ')+(row.claims.length>3?' +'+(row.claims.length-3):'');
  return `<tr><td><strong>${name}</strong><div class="meta">${ns}</div></td><td>${esc(claims||'—')}</td>
    <td><span class="pill ${failed?'warn':/^(Verified|Replicas restored|Reconciled)$/.test(row.stage)?'good':'neutral'}">${esc(stage)}</span></td><td>${planned||row.scheduledFor?'Starts ':''}${esc(time)}</td>
    <td>${action}</td></tr>`;
 }).join('');
 return `<div class="heading"><div><h1>Run history</h1><p class="sub">Scheduled and active migrations, claim switches and verification results.</p></div>
   <div class="inlineActions">${managed?'<button id="reviewLeftovers">Find untracked storage</button>':''}<button id="refreshHistory">Refresh</button><button id="findRun">Find a run</button></div></div>
   <div id="leftovers" aria-live="polite"></div>${handoffPanel()}
   ${activityWarning?`<p class="note" role="alert">${esc(activityWarning)}</p>`:''}
   ${!historyLoaded&&!activityWarning&&!table?'<div class="card pad" role="status" data-guide="history">Looking up migrations…</div>':table?`<article class="card tablewrap"><table class="runTable"><thead><tr><th>Migration</th><th>PVCs</th><th>Status</th><th>Local time</th><th></th></tr></thead><tbody>${table}</tbody></table></article>`:
   handoffs.length?'':`<div class="card empty"><h2>${activityWarning?'History unavailable':'No recorded migrations'}</h2><p>${activityWarning?'Check the controller connection and try again.':'Choose claims in Inventory to plan your first move.'}</p><button class="primary" data-view="inventory">Open inventory</button></div>`}`;
}
function showSaved(ns,id){
 groupNamespace=ns;groupRun=id;groupExecutor='';groupLookup++;awaitingRun=false;pendingFirstRead=0;pendingTime='';
 groupStatusView=null;cutoverProblem=groupProblem=groupNotice=runNotice='';
 planPage='existing';liveView('plan');
 if(id)el('readGroup').click();
}
const privateEnabled=managed&&document.body.dataset.handoffs==='true';
let handoffs=[], privateWarning='';
function smbControls(r,id,bulk=false){
 if(r.status!=='Ready'||privateWarning)return '';
 const start=['stage','final'].includes(r.step);
 const timed=start?'<label class="field">Stop the application'+(bulk?'s':'')+' at (local time, optional)<input type="datetime-local" data-smb-time></label><p class="planHelp">Leave blank to start when ready. K8ator skips a stop more than 15 minutes late. Switching and restarting always need separate approval.</p>':'';
 const seed=r.step==='stage'&&r.twoStage?'<button data-handoff="'+esc(id)+'" data-step="seed">Copy while running</button>':'';
 const title={stage:'Stop app and copy',final:'Stop app and sync changes',switch:'Switch PVC',release:'Open destination and restart'};
 const together=bulk&&start&&r.canCoordinate?'<p class="planHelp">For related applications, stop together now. All must stop before copying. Approve the switch and restart for the whole group in Run history. If a check fails, applications may stay offline or some claims may already have switched. There is no automatic rollback.</p><button data-together data-handoff="'+esc(id)+'" data-step="'+esc(r.step)+'">Stop and '+(r.step==='stage'?'copy':'sync')+' together now</button>':'';
 return '<div class="smbActions" data-guide="portableSmb">'+timed+'<div class="inlineActions">'+seed+'<button class="primary" data-handoff="'+esc(id)+'" data-step="'+esc(r.step)+'">'+esc(title[r.step])+(bulk?(r.group?' · whole group':' · separately'):'')+'</button></div>'+together+'</div>';
}
function smbBulk(rows){
 const runs=rows.map(c=>handoffs.find(r=>r.sourceUid===c.uid&&r.namespace===c.ns&&r.profile==='Portable SMB'&&r.status!=='Released'));
 const ready=runs.every(r=>r&&!r.group&&r.status==='Ready'&&r.namespace===runs[0].namespace&&r.step===runs[0].step&&!!r.kubernetesOnly===!!runs[0].kubernetesOnly)
   &&new Set(runs.map(r=>r.deployment)).size===rows.length;
 return '<article class="card pad"><h2 data-guide="portableSmb">Move '+rows.length+' SMB shares</h2>'+
  '<p>By default, each application moves independently. Only applications in this cluster may use the selected shares. Use Run history for the next step of an existing group.</p>'+
  (ready&&runs[0].kubernetesOnly?'<p class="note">Kubernetes only. Confirm that all selected shares are used exclusively by these applications. K8ator cannot block direct connections.</p>':'')+
  (ready?smbControls({...runs[0],canCoordinate:runs.every(r=>r.canCoordinate),twoStage:runs.every(r=>r.twoStage)},runs.map(r=>r.id).join(','),true):
  '<p class="note">For one approval select ready sources at the same step, with distinct Deployments in one namespace.</p>')+'</article>'+
  rows.map(c=>'<article class="card pad">'+portablePanel(c)+'</article>').join('');
}
function portableCard(r){
 const done=r.status==='Released',blocked=r.status==='Blocked';
 const steps=['stage','switch','release'],index=steps.indexOf(['seed','final'].includes(r.step)?'stage':r.step);
 const labels=['Stop and copy','Switch PVC','Restart application'];
 if(r.step==='final')labels[0]='Stop and sync changes';
 const notes=[
  'This stops '+r.deployment+' and keeps it offline through all three steps. Only the copy worker may write to the empty destination. Both shares are checked before you can switch.',
  'The copy passed independent verification. Keep the app stopped. Switch the original claim name to the destination volume. The old volume will be retained.',
  'The new binding and both shares have been checked. Open only the destination for writes, verify access again and restore the Deployment.'
 ];
 if(r.kubernetesOnly){
  notes[0]='K8ator will stop the selected app, block new mounts of these claims and verify the copy. Share permissions stay unchanged.';
  notes[2]='K8ator will check the new claim and data again, remove its mount restrictions and restart the application.';
 }
 const problems={
  worker:'K8ator could not safely resume the interrupted copy. Check whether the old worker is isolated, the verifier is running and the partial file is intact. Leave both shares and the mount rules in place.',
  cluster:'Kubernetes could not confirm exclusive use of these claims. Check other Pods, duplicate share mappings, node health and admission rules before retrying.',
  expired:'The stop window expired during final checks. Ask the operator to review the private access reservation.',
  setup:'Check the approved server, credentials and share paths. On shared servers, check other active users against the operator policy.',
  workload:'The Deployment, claims or active writers did not match the approved plan. Check the workload and both bindings.',
  freeze:'Exclusive access could not be confirmed. Check both shares for active sessions, open files and accounts with extra write rights. K8ator does not force clients off.',
  copy:'The worker could not verify the copy. Inspect the private worker and use a fresh empty destination for another attempt.',
  audit:'The destination could not preserve audit rules for new files or folders. Choose a compatible destination. The application data was not copied.',
  nonempty:'The destination contains data. Choose an empty share. No files were overwritten.',
  identity:'A server-local identity cannot be transferred safely. Check owners and groups on both servers.',
  metadata:'Windows permissions, attributes or timestamps could not be preserved. Review the destination capabilities.',
  seal:'Write protection could not be confirmed. Check both shares before allowing application access.',
  readback:'Independent verification did not pass. Check the observer and access to both shares.',
  switch:'The claim switch did not finish safely. Check the saved binding and both volumes before retrying.',
  release:'Destination access or its final verification did not complete. Check the journal before restarting.',
  restart:'The destination was released but application readiness was not confirmed. Check the Deployment.',
  group:'A group check failed. Keep the applications stopped if already offline. Review all claims and their saved journals before continuing.',
  interrupted:'The executor was interrupted. Have the storage administrator review its journal.'
 };
 const s=r.summary||{};
 const message=r.issue==='expired'&&r.status==='Ready'?'Stop window missed. The app was left running. Choose another time or start manually.':
  r.status==='Ready'&&r.step==='final'?'The first copy was checked. The application is still running. Stop it to sync changes and verify both shares.':
  r.status==='Ready'&&r.step==='stage'&&r.twoStage?'Copy while running keeps the application online for the first pass. Stop app and copy takes it offline for the entire copy.':
  r.step==='seed'&&!blocked&&r.kubernetesOnly?'Copying while the app runs. K8ator blocks new mounts of the destination claim during this pass.':
  r.step==='seed'&&!blocked?'Copying while the application runs. The destination stays closed to application writes.':
  done?'Application ready on the destination. The staging claim was consumed. Keep the retained source until you have checked the app.':
  blocked?(problems[r.issue]||'Ask the storage administrator to inspect both shares and the saved run.'):
  r.status==='Queued'&&r.notBefore?'Stop requested for '+new Date(r.notBefore).toLocaleString()+'. Check Run history for the switch.':
  r.status==='Queued'?'Waiting for the private executor. You can leave this page and return to Run history.':
  r.status==='Working'?['Stopping writers, copying and checking the destination…','Verifying the shares and switching the claim…','Verifying destination access and restarting the app…'][index]:notes[index];
 const data=Number.isInteger(s.bytes)?'<p class="smbProof"><strong>Verified</strong> · '+s.bytes.toLocaleString()+' bytes · '+s.files+' files · '+s.directories+' folders · '+s.streams+' data streams'+(s.directoriesWithAuditInheritance?' · Audit inheritance checked':'')+'</p>':'';
 const warning=s.directoriesWithoutFileInheritance||s.directoriesWithoutFolderInheritance?
   '<p class="note">New files or folders may receive different permissions. Folders without inheritance rules for files: '+(s.directoriesWithoutFileInheritance||0)+'. For subfolders: '+(s.directoriesWithoutFolderInheritance||0)+'. Check destination defaults before switching.</p>':'';
 const peers=r.group?handoffs.filter(p=>p.group===r.group&&p.namespace===r.namespace):[];
 const whole=peers.length>1&&peers.every(p=>p.status==='Ready'&&p.step===r.step);
 const action=!r.group?smbControls(r,r.id):
   '<p class="planHelp">Coordinated group · '+esc(peers.map(p=>p.deployment).join(', '))+'</p>'+
   (whole?smbControls(r,peers.map(p=>p.id).join(','),true):done?'':'<p class="note">Review the other applications in Run history. All must pass the same step before you can continue.</p>');
 const delta=Number.isInteger(s.filesReused)?'<p>Unchanged files reused: '+s.filesReused+' · Replaced entries: '+s.entriesReplaced+' · Removed entries: '+s.entriesRemoved+'</p>':'';
 return '<section class="smbRun" data-smb-run="'+esc(r.runId)+'"><div class="smbTitle"><h3 data-guide="portableSmb">Portable SMB migration</h3><span class="pill '+(blocked?'warn':'')+'">'+esc(done?'Complete':r.status)+'</span></div>'+
  '<p class="meta">'+esc(r.namespace+' / '+r.runId)+'</p><dl class="details">'+keyValue('Application',r.deployment)+keyValue('Source PVC',r.source)+keyValue('Destination PVC',r.destination)+'</dl>'+
  (r.kubernetesOnly?'<p class="note"><strong>Kubernetes only</strong> · Only the selected application may use these shares. K8ator checks mounts in this cluster. It cannot block direct clients or other clusters.</p>':'')+
  (r.automatic?'<p class="planHelp">K8ator matched the application’s claim to the unused claim and set up independent SMB checks. Confirm the names before starting.</p>':'')+
  '<ol class="smbSteps">'+labels.map((title,i)=>'<li'+(i===index&&!done?' aria-current="step"':'')+'>'+((done||i<index)?'✓ ':i+1+'. ')+title+'</li>').join('')+'</ol>'+
  data+delta+(s.workersReplaced===1&&s.reconnects===0&&Number.isInteger(s.verifiedPrefixBytes)?'<p>A replacement worker continued the copy after '+(s.outOfServiceRecoveries===1?'Kubernetes marked the original worker out of service':'a confirmed node reboot')+'. K8ator rechecked '+s.verifiedPrefixBytes.toLocaleString()+' bytes before continuing.</p>':s.reconnects>0&&Number.isInteger(s.verifiedPrefixBytes)?'<p>'+(s.workersReplaced===1?'A replacement worker continued the copy. ':'SMB reconnected. ')+s.reconnects+(s.reconnects===1?' recovery check':' recovery checks')+' passed. K8ator rechecked '+s.verifiedPrefixBytes.toLocaleString()+' bytes before continuing.</p>':'')+warning+'<p role="'+(blocked?'alert':'status')+'">'+esc(message)+'</p>'+
  (blocked?'<p class="planHelp">Keep both volumes. Check the application and writer access before recovery. Do not switch or restart manually.</p>':'')+
  action+'<div class="inlineActions">'+(view!=='history'?'<button data-view="history">Run history</button>':'')+'</div></section>';
}
function portablePanel(claim){
 const runs=handoffs.filter(r=>r.profile==='Portable SMB'&&r.sourceUid===claim.uid&&r.namespace===claim.ns);
 if(runs.length&&!privateWarning)return runs.map(portableCard).join('');
 const incoming=handoffs.find(r=>r.profile==='Portable SMB'&&r.destinationUid===claim.uid);
 const note=privateWarning||(!privateEnabled?'The managed dashboard needs private handoffs enabled and an approved storage connection.':
   incoming?'This is the staging claim for '+incoming.source+'. Select that source claim or open Run history.':
   'No approved destination is available yet. Automatic pairing needs one active application and one unused, empty SMB claim in the same approved group. Refresh after discovery or ask your storage administrator to check the site policy.');
 return '<section class="smbRun"><h3 data-guide="portableSmb">Portable SMB migration</h3><p>'+esc(note)+'</p><button data-view="history">Run history</button></section>';
}
function handoffPanel(sourceUid='',otherOnly=false){
 if(!privateEnabled)return '';
 const rows=handoffs.filter(r=>(!otherOnly||r.profile!=='Portable SMB')&&(!sourceUid||r.sourceUid===sourceUid));
 if(otherOnly&&!rows.length&&handoffs.some(r=>r.profile==='Portable SMB'&&r.sourceUid===sourceUid))return '';
 if(!rows.length&&!privateWarning)return sourceUid?'<p class="planHelp">For dashboard execution, register the binding with the private executor. Approved work appears in Run history.</p>':'';
 return '<article class="card pad"><h2>Private storage handoffs</h2>'+
  (privateWarning?'<p role="alert">'+esc(privateWarning)+'</p>':'')+
  rows.map(r=>{
    if(r.profile==='Portable SMB')return portableCard(r);
    const help={stage:'Keep both applications stopped. Copy and verify the selected volumes over separate connections.',
      switch:'Check both identities and read back both volumes. Retain the old PV and rebind the original PVC name to the verified target.',
      release:'Verify the new binding and release the target. Restart the application only after release succeeds.'};
    const label={stage:'Start staging',switch:'Switch PVC',release:'Release target'};
    const note=r.status==='Released'?'Target released. Verify the application before retiring the retained source.':
      r.status==='Blocked'?'Keep writers stopped. Inspect the executor log and retained volumes before recovery.':help[r.step];
    const action=r.status==='Ready'&&!privateWarning?'<button data-handoff="'+esc(r.id)+'" data-step="'+esc(r.step)+'">'+esc(label[r.step])+'</button>':'';
    return '<section class="section"><strong data-guide="private">'+esc(r.namespace+'/'+r.runId)+' · '+esc(r.profile)+'</strong><p>'+esc(r.source)+' → '+esc(r.destination)+' · '+esc(r.step)+' · '+esc(r.status)+'</p><p class="planHelp">'+esc(note)+'</p>'+action+'</section>';
  }).join('')+'</article>';
}
document.addEventListener('click',async event=>{
 const button=event.target.closest('[data-handoff]');
 if(!button)return;
 const ids=button.dataset.handoff.split(','),step=button.dataset.step;
 const runs=ids.map(id=>handoffs.find(x=>x.id===id&&(x.step===step||step==='seed'&&x.step==='stage'&&x.twoStage)));
 if(runs.some(r=>!r||r.status!=='Ready')||privateWarning)return;
 const r=runs[0],field=button.closest('.smbActions')?.querySelector('[data-smb-time]');
 const together=button.hasAttribute('data-together');
 if(together&&field?.value){alert('Clear the stop time for a coordinated stop. Scheduled applications move separately.');return}
 let when;
 try{if(field?.value)when=futureTime(field.value)}catch(e){alert(e.message);return}
 const schedule=when?' at '+new Date(when).toLocaleString():'';
 const action=together?'Stop all listed applications now. Keep them offline until the whole group is verified and released. Claim switches cannot be rolled back automatically.':step==='seed'?'Copy now while applications run. '+(when?'Stop and sync'+schedule+'.':'Approve the final stop later in Run history.'):
   r.profile==='Portable SMB'&&['stage','final'].includes(step)?'Stop the listed application(s)'+schedule+' until you switch and restart.':'This changes live storage.';
 if(runs.some(x=>!!x.kubernetesOnly!==!!r.kubernetesOnly)){alert('Select runs with the same protection mode.');return}
 const protection=r.kubernetesOnly?'Kubernetes only. By continuing, I confirm that only the listed applications use these shares. K8ator cannot stop direct connections or other clusters.\n\n':'';
 if(!confirm(protection+action+'\n'+runs.map(x=>x.namespace+'/'+x.source+' → '+x.destination+' ('+x.deployment+')').join('\n')+'\nContinue?'))return;
 button.disabled=true;
 try{
  await postJSON('/api/handoff',{namespace:r.namespace,...(ids.length===1?{id:r.id}:{ids}),step,confirm:true,...(r.kubernetesOnly?{confirmClusterOnly:true}:{}),...(together?{together:true}:{}),...(when?{notBefore:when}:{})});
  liveView('history');await refreshHistory();
 }catch(e){button.disabled=false;alert(e.message)}
});
async function refreshHistory(){
 const request=++refreshSequence;
 if(browseOnly()){if(view==='history')liveHistory();return}
 try{
  const data=await getJSON('/api/activity');
   if(privateEnabled&&!discoveryMode){
   try{data.private=(await Promise.all(watched.map(namespace=>postJSON('/api/handoff',{namespace})))).flatMap(x=>x.items)}
   catch{data.privateError='Private executor requests are unavailable. Refresh to check their status.'}
  }
  if(request!==refreshSequence)return;
  historyLoaded=true;
  // A namespace name can be reused. Never attach actions from a new
  // namespace to a row opened under the previous namespace identity.
  const current=discoveryMode?data.items.filter(row=>namespaceUids.has(row.namespace)&&namespaceUids.get(row.namespace)===row.namespaceUid):data.items;
  const note=current.length!==data.items.length?'Namespace access changed. Refresh Inventory before opening other runs.':data.unreadable?'Some migration records could not be read.':'';
  const signature=JSON.stringify(data);
  const changed=signature!==runSignature||activityWarning!==note;
  handoffs=data.private||[];privateWarning=data.privateError||'';
  activity=current;activityWarning=note;runSignature=signature;
  if(view==='history'&&changed)liveHistory();
 }catch(e){
  if(request!==refreshSequence)return;
  activityWarning='Cannot refresh cluster history. Any displayed results are from the previous check.';
  if(view==='history')liveHistory();
 }
}
async function cancelPlanned(button){
 const run=button.dataset.cancelRun,ns=button.dataset.ns;
 if(!confirm('Cancel scheduled migration '+ns+'/'+run+'? This does not stop a running migration.'))return;
 button.disabled=true;
 try{
  const result=await postJSON('/api/schedule/cancel',{namespace:ns,runId:run});
  await refreshHistory();
  if(!result.canceled){activityWarning='The schedule is already '+result.status+'.';liveHistory()}
 }catch(e){activityWarning=e.message;liveHistory()}
}


let inventoryRows=[], watched=[], clusterMode='', selectedUID='', inventoryError='', invReady=false;
let passes=[], unreadableRuns=[], selectedPass='', runError='', runSignature='';
const picked=new Set(), profiles=new Map();
let planName='storage-stage', parallelism=2;
let storageClasses=[], targetClass='', planResult=null, planProblem='';
let destKind='storageClass', destNamespace='', destName='', destUid='', destResourceVersion='';
let runId='', destClaim='', quiesce='manual', pauseManager='', scaleKind='Deployment', scaleName='', callerToken='', notBefore='', cutoverResult=null, cutoverProblem='';
let externalWriterSelection='';
const evictions=new Set();
let groupClass='',wantPoint=false;
function standalonePods(rows){
  const refs=new Map();
  for(const row of rows)for(const c of row.consumers||[]){
    if(c.owner==='Pod/'+c.pod&&c.podUID&&!c.terminating)refs.set(c.podUID,{name:c.pod,uid:c.podUID});
  }
  return refs;
}
function shutdownControls(rows){
  if(!managed||groupRestrictions(rows)||rows.some(c=>c.volumeSource?.type!=='csi'))return '';
  const bare=[...standalonePods(rows).values()];
  const pods=bare.length?`<div class="pad runFields" data-guide="evictions">
   <strong>Standalone pods</strong><p class="planHelp">Choose pods to stop just before the final copy. They stay off until you recreate them from their saved definitions. Stop any unchecked writers yourself.</p>
   ${bare.length>1?'<button id="allStandalone">Select all standalone pods</button>':''}
   ${bare.map(p=>`<label class="planCheck"><input type="checkbox" data-evict="${esc(p.uid)}" ${evictions.has(p.uid)?'checked':''}>Stop ${esc(p.name)} gracefully</label>`).join('')}</div>`:'';
  return pods+(rows.length<2?'':`<div class="pad runFields" data-guide="groupPoint">
   <label class="planCheck"><input type="checkbox" id="wantPoint" ${wantPoint?'checked':''}>Keep a recovery snapshot of all source disks together</label>
   ${wantPoint?`<label class="field">VolumeGroupSnapshotClass<input id="groupClass" placeholder="Class provided by your storage administrator" value="${esc(groupClass)}"></label>
   <p class="planHelp">Before the final copy, save pending changes and stop outside writers. Only the selected sources may share the group label. The snapshot stays in this namespace and uses storage until you retire it.</p>`:''}</div>`);
}
let cutoverProof=null, blockGeometry='exact', manualReservation=null, manualRequest=0;
let groupNamespace='', groupRun='', groupExecutor='', groupLookup=0, groupProblem='', groupStatusView=null;
const parentQuiesce=new Map();
const warmDestinations=new Map();
const gatedClaim=c=>!!(c.readOnly||c.risk);
const keyValue=(key,value)=>'<dt>'+esc(key)+'</dt><dd>'+esc(value||'—')+'</dd>';
async function getJSON(path){
 const response=await consoleFetch(path,{cache:'no-store'});
 if(!response.ok)throw Error('HTTP '+response.status);
 return response.json();
}
async function postJSON(path,body,token){
 const headers={'Content-Type':'application/json','Accept':'application/json'};
 if(discoveryMode&&body?.namespace)headers['X-K8ator-Namespace-Uid']=namespaceIdentity(body.namespace);
 if(managed)headers['X-K8ator-Request']='console';
 else if(token)headers.Authorization='Bearer '+token;
 const response=await consoleFetch(path,{method:'POST',cache:'no-store',headers,body:JSON.stringify(body)});
 let payload=null;
 try{payload=await response.json()}catch(error){payload=null}
 if(!response.ok)throw Error((payload&&payload.error)||('HTTP '+response.status));
 return payload;
}
function filteredClaims(){
 return inventoryRows.filter(c=>(!selectableOnly||!gatedClaim(c))&&(!storageFilter||(c.sc||'__manual')===storageFilter)&&(namespace==='All namespaces'||namespace===c.ns)&&
  (volumeMode==='All modes'||c.mode===volumeMode)&&
  [c.name,c.ns,c.pv,c.sc,...(c.pods||[]).flat(),c.driver,...(c.labels||[]).flat()].join(' ').toLowerCase().includes(search.toLowerCase()));
}
function workloadClaims(ns,owner){
 return inventoryRows.filter(c=>c.ns===ns&&!gatedClaim(c)&&(c.pods||[]).some(pod=>pod[1]===owner));
}
function claimOwners(c){
 if(c.readOnly)return ['Read-only PVCs'];
 const owners=[...new Set((c.pods||[]).map(p=>p[1]).filter(Boolean))];
 return owners.length?owners:['Unmounted'];
}
function emptyInventory(){
 if(!discoveryMode)return 'No matching PVCs.';
 const all=namespace==='All namespaces';
 if(!inventoryRows.some(c=>all||c.ns===namespace))
   return all?'No PVCs found in this cluster. Refresh after creating a claim.':'No PVCs in this namespace. Refresh after creating a claim.';
 return selectableOnly?'No selectable PVCs match. Clear Selectable only to inspect read-only claims.':'No matching PVCs. Clear the search or change the filters.';
}
function liveRows(){
 const items=filteredClaims();
 const selectable=items.filter(c=>!gatedClaim(c));
 if(discoveryMode&&!items.some(c=>c.uid===selectedUID)){
   selectedUID=selectable[0]?.uid||items[0]?.uid||'';
   inspector();
 }
 const groups=new Map();
 for(const claim of items){
  for(const owner of claimOwners(claim)){
   const key=claim.ns+'\n'+owner;
   if(!groups.has(key))groups.set(key,{owner,claims:[]});
   groups.get(key).claims.push(claim);
  }
 }
 const rows=Array.from(groups.values(),({owner,claims:groupItems})=>{
  const sample=groupItems[0];
  const choose=owner==='Unmounted'||sample.readOnly||!groupItems.some(c=>!gatedClaim(c))?'':'<button type="button" data-workload="'+esc(owner)+'" data-workload-ns="'+esc(sample.ns)+'">Select workload</button>';
  return '<tr class="group"><td></td><td colspan="5"><span class="groupTitle">' +esc(owner)+'</span><span class="groupMeta">'+esc(sample.ns)+'</span> '+choose+'</td></tr>'+
   groupItems.map(c=>{
    const status=c.readOnly?'<span class="pill">Read-only</span> '+esc(c.phase||''):
      gatedClaim(c)?'<span class="pill warn">Review</span> '+esc(c.risk):esc(c.phase);
    return `<tr class="${c.uid===selectedUID?'current':''}">
      <td class="checkcell"><input type="checkbox" data-pick="${esc(c.uid)}" aria-label="Select ${esc(c.ns+'/'+c.name)}" ${picked.has(c.uid)?'checked':''} ${gatedClaim(c)?'disabled':''}></td>
      <td><button class="claim-name" data-uid="${esc(c.uid)}">${esc(c.name)}</button><div class="meta">${esc(c.pvClassPresent===false||!c.sc?'Classless':c.sc)}</div></td>
      <td>${esc(c.ns)}</td><td>${esc(c.mode||'—')}<div class="meta">${esc(c.access||'')}</div></td>
      <td>${esc(c.capacity||'—')}</td><td>${status}${c.warning?' · '+esc(c.warning):''}</td>
    </tr>`;
   }).join('');
 }).join('');
 const count=selectable.filter(c=>picked.has(c.uid)).length;
 const mixed=discoveryMode&&new Set(selectable.map(c=>c.ns)).size>1;
 const scopeLabel=mixed?'Choose a namespace to select all':selectable.length||!discoveryMode?'Select all '+selectable.length+' matching PVCs':'No selectable PVCs in this view';
 const hidden=picked.size-count;
 const actions=`<div class="inventoryActions"><label><input type="checkbox" id="pickVisible" ${count&&count===selectable.length?'checked':''} ${!selectable.length||mixed?'disabled':''}> ${scopeLabel}</label>
   <div class="inlineActions">${discoveryMode&&hidden>0?'<span class="meta">'+hidden+' selected outside this filter</span>':''}
   ${picked.size?'<button class="clearSelection" id="clearPicks">Clear selection</button>':''}
   <button class="primary" id="viewSelected" ${!picked.size?'disabled':''}>Plan migration (${picked.size})</button></div></div>`;
 el('liveRows').innerHTML=(browseOnly()?'':actions)+'<div class="tablewrap"><table><thead><tr><th></th><th>PVC / class</th><th>Namespace</th><th>Mode</th><th>Capacity</th><th>Status</th></tr></thead><tbody>'+rows+'</tbody></table></div>'+
  (!items.length?'<p class="empty">'+(clusterMode==='local'?'Local mode shows worker passes under Run history.':inventoryError?'Inventory unavailable.':invReady?emptyInventory():'Loading…')+'</p>':'');
 if(el('pickVisible'))el('pickVisible').indeterminate=count>0&&count<selectable.length;
}
function controllerReadiness(parent){
 const retry={requested:' · Requested one retry for a failed volume mount',draining:' · Waiting for the disk to detach',restarted:' · Restarted after the disk detached',unconfirmed:' · Mount retry unconfirmed. Check Pod events.'}[parent.mountRetry]||'';
 const data=parent.readiness;
 if(!data)return retry;
 const labels={ready:'Kubernetes reports ready',starting:'Waiting for Kubernetes readiness',unavailable:'Readiness unavailable','identity-changed':'Controller identity changed','replicas-changed':'Recorded replica count changed','zero-requested':'Zero replicas requested'};
 const label=labels[data.state];
 if(!label)return '';
 const counts=Number.isInteger(data.ready)&&Number.isInteger(data.desired)?' ('+data.ready+'/'+data.desired+')':'';
 const checked=Date.parse(data.checkedAt);
 const startup={'mount-wait':' · Kubernetes is retrying a volume mount. Check Pod events and CSI health. K8ator left the application unchanged.','container-restarted':' · Check application startup and volume identity before continuing.'}[data.startup]||'';
 return retry+' · '+esc(label+counts+startup)+(Number.isFinite(checked)?' · '+esc(new Date(checked).toLocaleString())+' local time':'');
}
function privateHandoffPanel(status){
 const phases={'ready-to-reopen':'Binding verified, release pending',complete:status.released?'Release complete':'Release requires review',aborting:'Abort in progress',aborted:'Aborted'};
 const checks=[['Frozen source and destination',status.frozenReadback],['Post-bind readback',status.postBindReadback]];
 if(['Two-node raw block','Two-node filesystem'].includes(status.profile))checks.push(['Pre-release readback',status.releaseReadback]);
 return '<div class="pad" id="privateHandoffStatus"><h3 data-guide="private">'+esc(status.profile)+'</h3><p>'+esc(phases[status.phase]||status.phase)+'</p><dl class="details"><dt>Application claim</dt><dd>'+esc(status.namespace+'/'+status.claim)+'</dd>'+
  (status.targetPv?'<dt>Verified target PV</dt><dd>'+esc(status.targetPv)+'</dd>':'')+
  checks.map(([name,done])=>'<dt>'+esc(name)+'</dt><dd>'+(done?'Verified':'No saved readback')+'</dd>').join('')+
  '<dt>Writer release</dt><dd>'+(status.released?'Authorized':'No completed release')+'</dd></dl>'+
  (status.profile==='Two-node filesystem'&&status.released?'<p>Remove the temporary transfer policies before restarting the workload. Confirm the application can read its data on the new node.</p>':'')+'</div>';
}
const isSmbClaim=claim=>claim?.mode==='Filesystem'&&(claim.volumeSource?.protocol==='smb'||/^(cifs|smb3?)$/.test(claim.volumeSource?.fsType));
const isLocalTree=claim=>claim?.volumeSource?.type==='local'&&claim.mode==='Filesystem'&&!claim.sc&&
 /^\/var\/lib\/k8ator-local\/[a-z0-9][a-z0-9._-]{0,125}$/.test(claim.volumeSource.path||'');
function storageBindingPanel(claim){
 const type=claim.volumeSource?.type,raw=type==='local'&&claim.mode==='Block';
 const smb=isSmbClaim(claim),files=isLocalTree(claim);
 if(smb)return portablePanel(claim);
 if(!raw&&!files)return '';
 const choices=inventoryRows.filter(row=>row.ns===claim.ns&&row.uid!==claim.uid&&row.volumeSource?.type===type&&(!smb||isSmbClaim(row))&&(!files||isLocalTree(row))&&row.mode===claim.mode&&row.phase==='Bound');
 if(!choices.length)return '';
 return handoffPanel(claim.uid,true)+'<details class="section"><summary>'+(files?'Move local files between nodes':'Two-node raw block binding')+'</summary><form id="storageBindingForm">'+
  (files?'<p class="planHelp">Choose an empty, same-size local ext4 or XFS PVC on another node. Stop writers on both nodes. Mixed ownership needs an approved file-owner namespace. Set the target annotation <code>k8ator.example/stream-target</code> to the run ID.</p><p>This download records the selected volumes. Use a registered private executor or the two-node procedure in the private package.</p>':'')+
  '<label class="field">Destination PVC<select name="destination" required><option value="">Choose a claim</option>'+
  choices.map(row=>'<option value="'+esc(row.uid)+'">'+esc(row.name)+'</option>').join('')+'</select></label>'+
  (raw?'<label class="field">Target geometry<select name="rawGeometry"><option value="exact">Match source capacity</option><option value="zero-tail">Larger target, zero and verify extra bytes</option></select></label>':'')+
  '<label class="field">Run ID<input name="runId" required maxlength="40"></label>'+
  operatorToken()+
  '<button type="submit">Download binding receipt</button><p role="status" aria-live="polite"></p></form></details>';
}
document.addEventListener('submit',async event=>{
 const form=event.target;
 if(form.id!=='storageBindingForm')return;
 event.preventDefault();
 const fields=form.elements,source=inventoryRows.find(row=>row.uid===selectedUID);
 const target=inventoryRows.find(row=>row.uid===fields.destination.value&&row.ns===source?.ns);
 const status=form.querySelector('[role=status]'),button=form.querySelector('button[type=submit]');
 if(!source||!target){status.textContent='Refresh the inventory and select both claims again.';return}
 button.disabled=true;status.textContent='Checking both bindings…';
 try{
  const body={namespace:source.ns,runId:fields.runId.value.trim(),sourceClaim:source.name,sourceUid:source.uid,
   destinationClaim:target.name,destinationUid:target.uid};
  const raw=source.mode==='Block'&&source.volumeSource?.type==='local';
  if(raw){body.transferProtocol='checksums-v2';body.blockGeometry=fields.rawGeometry?.value||'exact'}
  const receipt=await postJSON(raw?'/api/remote-block-plan':isLocalTree(source)?'/api/remote-files-plan':isSmbClaim(source)?'/api/smb-binding-plan':'/api/nfs-binding-plan',body,fields.token?.value.trim());
  if(!form.isConnected||selectedUID!==source.uid)return;
  if(receipt.source?.claimUid!==source.uid||receipt.destination?.claimUid!==target.uid)
   throw Error('A selected binding changed. Refresh the inventory.');
  download(body.runId+(raw?'-block-binding.json':isLocalTree(source)?'-files-binding.json':isSmbClaim(source)?'-smb-binding.json':'-nfs-binding.json'),receipt);
  status.textContent='Downloaded the live PVC and PV identities for '+source.name+' and '+target.name+'.';
 }catch(error){status.textContent=error.message}
 finally{button.disabled=false}
});
function snapshotPanel(claim){
 if(claim.volumeSource?.type!=='csi'||!claim.sc)return '';
 return '<details class="section"><summary>Snapshot source</summary><form id="snapshotSeedForm">'+
  '<label class="field">Step<select name="action"><option value="snapshot">Plan snapshot</option><option value="restore">Plan restored claim</option><option value="inspect">Verify restored binding</option></select></label>'+
  '<label class="field">Run ID<input name="runId" required maxlength="40"></label>'+
  '<label class="field">VolumeSnapshotClass<input name="snapshotClass" required></label>'+
  '<label class="field" data-snapshot-uid hidden>Snapshot UID<input name="snapshotUid"></label>'+
  '<label class="field" data-restore-uid hidden>Restored claim UID<input name="restoreUid"></label>'+
  operatorToken()+
  '<button type="submit">Get plan</button><p role="status" aria-live="polite"></p></form></details>';
}
document.addEventListener('change',event=>{
 const form=event.target.form;
 if(form?.id!=='snapshotSeedForm'||event.target.name!=='action')return;
 const restore=event.target.value!=='snapshot',inspect=event.target.value==='inspect';
 form.querySelector('[data-snapshot-uid]').hidden=!restore;
 form.querySelector('[data-restore-uid]').hidden=!inspect;
 form.elements.snapshotUid.required=restore;
 form.elements.restoreUid.required=inspect;
 form.querySelector('button[type=submit]').textContent=inspect?'Verify binding':'Get plan';
 form.querySelector('[role=status]').textContent='';
});
document.addEventListener('submit',async event=>{
 const form=event.target;
 if(form.id!=='snapshotSeedForm')return;
 event.preventDefault();
 const claim=inventoryRows.find(item=>item.uid===selectedUID);
 if(!claim)return;
 const fields=form.elements,action=fields.action.value;
 const body={namespace:claim.ns,sourceClaim:claim.name,sourceUid:claim.uid,action,
  runId:fields.runId.value.trim(),snapshotClass:fields.snapshotClass.value.trim()};
 if(action!=='snapshot')body.snapshotUid=fields.snapshotUid.value.trim();
 if(action==='inspect')body.restoreUid=fields.restoreUid.value.trim();
 const status=form.querySelector('[role=status]'),submit=form.querySelector('button[type=submit]');
 submit.disabled=true;status.textContent='Checking Kubernetes…';
 try{
  const result=await postJSON('/api/snapshot-source-plan',body,fields.token?.value.trim());
  if(!form.isConnected||selectedUID!==claim.uid)return;
  if(result.sourceUid!==claim.uid)throw Error('The source claim changed. Refresh the inventory.');
  if(result.manifest){
   download(result.manifest.metadata.name+'.json',result.manifest);
   status.textContent=result.manifest.kind+' manifest downloaded for '+result.manifest.metadata.name+'.';
  }else if(result.readyForReadOnlySeed){
   status.textContent='Verified '+result.restoredClaim+' for a read-only seed. Final cutover still requires a frozen check.';
  }
 }catch(error){status.textContent=error.message}
 finally{submit.disabled=false}
});
function inspector(){
 const c=inventoryRows.find(row=>row.uid===selectedUID);
 if(!c){el('liveDetails').innerHTML='<div class="pad" data-guide="inspector">'+(discoveryMode?'Open a claim name to check its storage and migration access.':'Select a claim to inspect its binding and consumers.')+'</div>';return}
 // A discovery-only row deliberately omits workload and driver evidence.
 // Do not infer an empty disk, an unmounted volume or an available destination.
 if(c.readOnly){
  const reason=c.readOnlyReason||c.risk||'Migration access is disabled';
  const protectedArea=/protected namespace/i.test(reason);
  const fields=[['Namespace',c.ns],['Status',c.phase],['StorageClass',c.sc||'Classless'],['Volume mode',[c.mode,c.access].filter(Boolean).join(' · ')],['Capacity',c.capacity]];
  el('liveDetails').innerHTML=`<div class="detailHead"><strong>Claim inspector</strong><h2 data-guide="discovery">${esc(c.name)}</h2></div>
   <div class="detailBody"><h3 data-guide="discovery">Read-only</h3><p>${esc(reason)}</p>
   <p>${protectedArea?'This namespace is protected to keep cluster services and the migration controller safe. Choose an application namespace.':accessInstructions()}</p>
   <dl class="details">${fields.map(pair=>keyValue(...pair)).join('')}</dl>
   <p class="meta">App and disk details are unavailable here. A Pod may still be using this claim.</p></div>`;
  return;
 }
 const className=c.classDisplay||(c.pvClassPresent===false?'no class':(c.sc||'—'));
 const source=c.volumeSource||{type:'unknown'};
 const sourceText=source.type+(source.fsType?' · '+source.fsType:'')+(source.driver?' · '+source.driver:'')+(source.path?' · '+source.path:'')+(source.server?' · '+source.server:'');
 const bind=c.binding||{};
 const bindText=(bind.claimNamespace||c.ns)+'/'+(bind.claimName||c.name)+(bind.claimUID?' · '+bind.claimUID:'');
 const details=[['Namespace',c.ns],['Bound PV',c.pv],['StorageClass',className],['Volume source',sourceText],['Volume mode',c.mode+' · '+c.access],['Affinity',(c.affinity&&c.affinity.summary)||'unknown'],['Claim binding',bindText],['Requested / bound',c.request+' / '+(c.capacity||'—')],['Driver',c.driver],['Reclaim policy',c.reclaim]];
 if(c.pvcClassPresent!==undefined)details.push(['PVC storageClassName',c.pvcClassPresent?(c.pvcClass||'(empty)'):'(absent)']);
 if(c.warning)details.push(['Warning',c.warning]);
 const pods=c.pods.map(([name,owner,node,direct,mount])=>{
  const consumer=(c.consumers||[]).find(item=>item.pod===name);
  const lines=[['Owner',owner],...(direct?[['Controller',direct]]:[]),['Pod',name],['Node',node]];
  if(consumer?.declaredAccess){
   lines.push(['Pod phase',consumer.phase+(consumer.terminating?' · terminating':'')],['Declared volume access',consumer.declaredAccess]);
   for(const site of consumer.sites){
    const kind={containers:'Container',initContainers:'Init container',ephemeralContainers:'Ephemeral container'}[site.containerGroup]||'Container';
    const sub=site.subPath||site.subPathExpr;
    lines.push([kind+' '+site.container,site.path+(sub?' · subPath '+sub:'')+' · '+(site.readOnly?'read-only':'write-capable')]);
   }
  }else{lines.push(['Mount/device',mount])}
  return '<dl class="details section">'+lines.map(pair=>keyValue(...pair)).join('')+'</dl>';
 });
 if(source.type==='nfs')details.push(['Writer exclusion','Kubernetes lists pod consumers. External NFS writers require a separate storage check.']);
 el('liveDetails').innerHTML='<div class="detailHead"><strong>Claim inspector</strong><h2>'+esc(c.name)+'</h2></div><div class="detailBody"><dl class="details">'+details.map(pair=>keyValue(...pair)).join('')+'</dl><div class="section"><h3>Consumers ('+c.pods.length+')</h3>'+pods.join('')+'</div>'+storageBindingPanel(c)+snapshotPanel(c)+'<details class="section"><summary>Labels and annotation keys</summary>'+[...c.labels,...c.annotations].map(([k,v])=>'<p><code>'+esc(k)+'</code> '+esc(v)+'</p>').join('')+'</details></div>';
}
function inventoryIntro(){
 if(clusterMode==='local')return 'Local staging workspace';
 if(discoveryMode)return browseOnly()?accessInstructions():'Choose a PVC or select an app’s storage in one namespace. Pick a destination in Plan migration, preview the move and confirm only when it is safe to copy.';
 return watched.length?'Find your app below. Open a storage name to see who uses it. Check its box or choose Select workload, then Plan migration.':'Kubernetes inventory';
}
function discoveryGuide(){
 if(!discoveryMode)return '';
 return `<details class="guideIntro"><summary data-guide="discovery">Why are some claims read-only?</summary>
   <p>Inventory shows namespaces across the cluster. Open a claim name to see its access. Protected namespaces stay read-only to keep cluster services safe.</p>
   <p>Quickstart includes current and future app namespaces automatically. Choose Refresh to load new claims. Only trusted cluster administrators should open the port forward.</p>
   <p>Run <code>kubectl get pvc -A</code>. Find the claim under NAME and read NAMESPACE on that row. To restrict access, list the approved namespaces in Helm’s <code>watchNamespaces</code>. With an empty list, <code>quickstart=false</code> gives inventory only.</p></details>`;
}
function liveInventory(){
 el('inventory').innerHTML='<div class="heading"><div><h1>Storage inventory</h1><p class="sub">'+inventoryIntro()+'</p></div><div class="actionlist"><button id="reloadInventory">Refresh</button><button id="exportLive">Export JSON</button></div></div>'+
 inventorySummary()+
 discoveryGuide()+(clusterMode==='cluster'&&!browseOnly()?'<details class="guideIntro"><summary>New here? How to move an app</summary><p>Each PVC is a named storage request. The app keeps that name after the move. Have a tested backup, the exact destination class from your storage administrator and a time when the app can stop.</p><p>Choose the app’s storage here. In Migration plan, set where to copy it and who stops the app. Review every destination before starting. Finish and verify the move in Run history.</p><p>Use any question mark for instructions. The top one opens the glossary and supported storage list.</p></details>':'')+
 (selectionWarning?'<p class="note" role="alert">'+esc(selectionWarning)+'</p>':'')+
 (inventoryError?'<p class="note" role="alert">'+esc(inventoryError)+'</p>':'')+
 '<div class="layout"><article class="card"><div class="panelhead"><h2>Persistent volume claims</h2>'+(discoveryMode&&!browseOnly()?'<label class="meta"><input type="checkbox" id="selectableOnly" '+(selectableOnly?'checked':'')+'> Selectable only</label>':'')+'</div><div class="tools"><input type="search" id="liveSearch" value="'+esc(search)+'" placeholder="'+(browseOnly()?'Search PVC, namespace or class':'Search PVC, PV, label or workload')+'" aria-label="Search inventory"><select id="liveScope" aria-label="Filter by namespace">'+['All namespaces',...inventoryNamespaces].map(n=>'<option'+chosen(n,namespace)+'>'+esc(n)+'</option>').join('')+'</select>'+storageSelector()+'<select id="liveMode" aria-label="Filter by volume mode">'+['All modes','Filesystem','Block'].map(n=>'<option'+chosen(n,volumeMode)+'>'+esc(n)+'</option>').join('')+'</select></div><div id="liveRows"></div></article><aside class="card" id="liveDetails"></aside></div>';
 liveRows();inspector();
}
let inventoryRequest=0, selectionWarning='';
function namespaceIdentity(ns){
 const uid=namespaceUids.get(ns);
 if(!uid)throw Error('This namespace is read-only. Refresh inventory and check migration access.');
 return uid;
}
function inventorySnapshot(data){
 const mode=managed&&data.mode==='cluster'?data.discoveryMode||'':'';
 const names=data.namespaces||[];
 if(!mode)return {mode,names,allowed:names,claims:data.claims,uids:new Map()};
 // Use the current inventory response for grants. A controller status read may
 // predate a namespace re-creation. Missing or unknown scope means browse only.
 const uids=new Map();
 if(mode==='quickstart')for(const ns of data.writableNamespaces||[]){
   const uid=data.namespaceUids?.[ns];
   if(typeof uid==='string'&&uid)uids.set(ns,uid);
 }
 const claims=data.claims.map(c=>{
   if(uids.has(c.ns)&&!c.readOnly&&c.namespaceUid===uids.get(c.ns))return c;
   const reason=c.readOnlyReason||c.risk||'Migration access is disabled';
   return {...c,readOnly:true,readOnlyReason:reason,risk:reason};
 });
 return {mode,names,allowed:[...uids.keys()],claims,uids};
}
function setInventoryScope(snapshot){
 const previous=namespaceUids;
 namespaceUids=snapshot.uids||new Map();
 const changed=ns=>previous.get(ns)!==namespaceUids.get(ns);
 if(discoveryMode!==snapshot.mode||watched.join()!==snapshot.allowed.join()||watched.some(changed)){
  // Discard actions and pending history responses from the previous scope.
  accessConsent={};
  refreshSequence++;
  historyLoaded=false;activity=[];handoffs=[];
  runSignature=activityWarning=privateWarning='';
  if(groupNamespace&&changed(groupNamespace)){
    groupLookup++;groupStatusView=null;groupRun='';awaitingRun=false;
    groupProblem='Namespace identity or access changed. Check the namespace and original run ID again.';
  }
 }
 discoveryMode=snapshot.mode;
 inventoryNamespaces=snapshot.names;
 watched=snapshot.allowed;
 inventoryRows=snapshot.claims;
 if(!discoveryMode||browseOnly())selectableOnly=false;
 if(!inventoryNamespaces.includes(namespace))namespace='All namespaces';
 if(!inventoryRows.some(c=>(c.sc||'__manual')===storageFilter))storageFilter='';
}
// Keep selections by UID across refreshes. A PVC recreated at the same name must be
// reviewed again, even if the visible row looks identical.
async function readInventory(){
 const request=++inventoryRequest;
 if(managed){
  try{controllerState=await getJSON('/api/controller')}
  catch{controllerState={ready:false,problems:['Controller unavailable']}}
  if(request!==inventoryRequest)return;
 }
 try{
  const data=await getJSON('/api/inventory');
  if(request!==inventoryRequest)return;
  const selectedBefore=new Map(inventoryRows.filter(c=>picked.has(c.uid)).map(c=>[c.uid,c.ns+'/'+c.name]));
  clusterMode=data.mode;
  const previousUids=namespaceUids;
  setInventoryScope(inventorySnapshot(data));
  invalidatePlan();
  const available=new Set(inventoryRows.filter(c=>!gatedClaim(c)&&previousUids.get(c.ns)===namespaceUids.get(c.ns)).map(c=>c.uid));
  const lost=[];
  for(const uid of picked){
    if(available.has(uid))continue;
    if(!switchedClaims.has(uid))lost.push(selectedBefore.get(uid)||uid);
    picked.delete(uid);
  }
  switchedClaims.clear();
  // Refreshing a completed run drops the pre-switch UIDs. Stay on that run
  // until the return draft has verified its replacement claims and volumes.
  if(selectedBefore.size!==picked.size)selectionChangedLive(view==='plan'&&planPage==='existing'?'existing':'edit');
  if(lost.length){
    selectionWarning='Inventory changed. Removed '+lost.length+' selected PVC'+(lost.length===1?'':'s')+' that disappeared, changed identity or became unavailable. Review the remaining selection and downtime settings. '+lost.join(', ');
  }
  if(!inventoryRows.some(c=>c.uid===selectedUID))selectedUID=discoveryMode?'':inventoryRows[0]?.uid||'';
  document.querySelector('.env').textContent=clusterMode==='local'?'Local staging workspace':discoveryMode?'Kubernetes · Cluster inventory':'Kubernetes · '+(watched.join(', ')||'cluster');
  inventoryError='';
 }catch(e){
  if(request!==inventoryRequest)return;
  inventoryError='Cannot read Kubernetes inventory ('+e.message+').';
  setInventoryScope({mode:discoveryMode||controllerState?.discoveryMode||'',names:[],allowed:[],claims:[]});
  selectedUID='';invalidatePlan(true);
  if(picked.size){
    picked.clear();
    selectionChangedLive(view==='plan'&&planPage==='existing'?'existing':'edit');
    selectionWarning='Selection cleared. Refresh inventory and check the claims again.';
  }
 }
 try{
  const classes=await getJSON('/api/storageclasses');
  if(request!==inventoryRequest)return;
  storageClasses=classes.classes||[];
  if(targetClass&&!storageClasses.some(sc=>sc.name===targetClass))targetClass='';
 }catch(e){if(request!==inventoryRequest)return;storageClasses=[];planProblem='Cannot read StorageClasses ('+e.message+').'}
 if(privateEnabled&&!discoveryMode&&inventoryRows.some(isSmbClaim)){await refreshHistory();if(request!==inventoryRequest)return}
 invReady=true;if(view==='inventory')liveInventory();else if(view==='plan')livePlan();
 else if(managed&&view==='history'){liveHistory();refreshHistory()}
 return true;
}
function liveHistory(){
 if(managed){el('history').innerHTML=historyEntries();return}
 const current=passes.find(p=>p.id===selectedPass)||passes[0];
 const rows=passes.map(p=>'<tr class="'+(current?.id===p.id?'current':'')+'"><td><button class="linkish" data-pass="'+esc(p.id)+'">'+esc(p.name)+'</button></td><td>'+esc(progressTitle(p))+'</td><td>'+esc(p.started)+'</td><td>'+esc(p.updated)+'</td><td>'+esc(p.status)+(p.status==='Running'&&Date.now()-Date.parse(p.updated)>30000?' · check worker':'')+'</td><td>'+meter(p.claims,'Overall job completion')+'</td></tr>').join('');
 const bad=unreadableRuns.length?'<p class="note" role="alert">'+unreadableRuns.length+' unreadable run record'+(unreadableRuns.length===1?'':'s')+': '+esc(unreadableRuns.map(item=>item.file+': '+item.error).join('; '))+'</p>':'';
 el('history').innerHTML='<div class="heading"><div><h1>Run history</h1><p class="sub">A verified pass compares bytes read from the source with staging. The worker’s staging comparison is not a fresh-client readback.</p></div></div>'+
 (runError?'<p class="note">'+esc(runError)+'</p>':'')+bad+
 (current?'<div class="stack"><div class="card tablewrap"><table><thead><tr><th>Job</th><th>Pass</th><th>Started</th><th>Last report</th><th>Status</th><th>Overall</th></tr></thead><tbody>'+rows+'</tbody></table></div>'+progressPanel(current)+'</div>':'<p class="card empty">No staging passes recorded.</p>');
}
// Schedule the next poll after this one finishes. Avoid replacing a run panel while an
// operator is editing a time, reading Help or confirming an action.
async function poll(){
 if(managed){
  if(view==='history'&&!document.hidden)await refreshHistory();
  if(view==='plan'&&planPage==='existing'&&!document.hidden&&!submitting&&!groupExecutor&&
     !readingRun&&needsUpdate(groupStatusView)&&!pendingTime&&!document.querySelector('dialog[open]')&&
     !['INPUT','SELECT','TEXTAREA'].includes(document.activeElement?.tagName)&&
     !el('reviewRunResult')?.textContent)el('readGroup').click();
  setTimeout(poll,5000);return
 }
 if(view==='history'){
  try{
   const data=await getJSON('/api/runs');
   const signature=JSON.stringify(data);
   const changed=signature!==runSignature||runError||data.runs.some(r=>r.status==='Running'&&Date.now()-Date.parse(r.updated)>30000);
   passes=data.runs||[];unreadableRuns=data.unreadable||[];runSignature=signature;runError='';
   if(view==='history'&&changed)liveHistory();
  }catch(e){runError='Run feed unavailable ('+e.message+'). Showing the last received counters.';if(view==='history')liveHistory()}
 }
 setTimeout(poll,1000);
}
function liveView(name){
 view=name;for(const item of ['inventory','plan','history'])el(item).hidden=item!==name;
 document.querySelectorAll('[data-view]').forEach(b=>{b.classList.toggle('active',b.dataset.view===name);if(b.dataset.view===name)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')});
 document.title='k8ator · '+title(name);
 if(name==='inventory'){liveInventory();if(switchedClaims.size)readInventory()}else if(name==='plan')livePlan();else{liveHistory();if(managed)refreshHistory()}
}
function selectedLive(){return inventoryRows.filter(c=>picked.has(c.uid)&&!gatedClaim(c))}
function chainText(consumer){
 return ((consumer.chain&&consumer.chain.length)?consumer.chain:[consumer.owner]).join(' → ');
}
function renderMigrationPreview(plan){
 if(!plan)return '';
 if(plan.progress!=null)return '<p class="note">This response included progress data. A preview must not display copy progress.</p>';
 if(plan.writes!==false)return '<p class="note">Preview refused because the response did not set writes to false.</p>';
 const claims=(plan.claims||[]).map(c=>{
  const consumers=(c.consumers||[]).map(consumer=>'<div class="chain"><span>Chain</span><b>'+esc(chainText(consumer))+'</b><span>Pod</span><b>'+esc(consumer.pod)+'</b><span>Mounts</span><b>'+esc((consumer.volumeMounts||[]).join(', ')||'—')+'</b><span>Devices</span><b>'+esc((consumer.volumeDevices||[]).join(', ')||'—')+'</b></div>').join('')||'<p class="muted">No pod mounts or volumeDevices.</p>';
  const blockers=(c.blockers||[]).map(item=>'<p class="note">'+esc(item)+'</p>').join('');
  const unknowns=(c.unknowns||[]).map(item=>'<p class="note info">'+esc(item)+'</p>').join('');
  const fields=[['Namespace',c.namespace],['Source class',c.sourceClass||'—'],['Destination class',c.destinationClass||'—'],['Volume mode',c.volumeMode],['Requested',c.requested||'—'],['Access modes',(c.accessModes||[]).join(', ')||c.access||'—'],['Bound capacity',c.capacity||'—']];
  return '<article class="card"><div class="panelhead"><h2 data-guide="inspection"><code>'+esc(c.namespace+'/'+c.name)+'</code></h2><span class="pill '+(c.blockers&&c.blockers.length?'warn':'neutral')+'">'+esc(c.volumeMode||'')+'</span></div><div class="pad"><dl class="details">'+fields.map(pair=>keyValue(...pair)).join('')+'</dl><div class="section"><h3>Consumers</h3>'+consumers+'</div>'+blockers+unknowns+'</div></article>';
 }).join('');
 const top=(plan.blockers||[]).map(item=>'<p class="note">'+esc(item)+'</p>').join('')+(plan.unknowns||[]).map(item=>'<p class="note info">'+esc(item)+'</p>').join('');
 const gates=(managed?[]:plan.eligibility||[]).map(item=>'<p class="note'+(item.eligible?' info':'')+'">'+(item.eligible?'Eligible':'Ineligible')+': '+esc(item.capability)+(item.reason?' — '+esc(item.reason):'')+'</p>').join('');
 const held=(managed?[]:plan.eligibility||[]).filter(item=>!item.eligible).map(item=>'<button type="button" disabled title="'+esc(item.reason)+'">'+esc(item.capability)+' ineligible</button>').join('');
 return '<div class="stack"><p class="runhint">Read-only preview. No StorageClass, PVC, snapshot, or binding writes. Per-PVC and weighted job progress stays on Run history for an actual copy or sync. This preview does not switch workloads.</p><p class="sub">Status '+esc(plan.status||'')+' · no copy progress</p>'+top+gates+(held?'<div class="actionlist">'+held+'</div>':'')+claims+'</div>';
}
const planClasses = new Map();
const excludedEdits = new Set();
let copySharing='auto', manualCopies='';
function copyMaximum(rows){
 return Math.min(rows.length,controllerState?.planCopyMax||200);
}
function planLimit(rows){
 if(!managed||rows.length<2||copySharing==='auto')return 'auto';
 const value=Number(manualCopies);
 if(!Number.isInteger(value)||value<1||value>copyMaximum(rows))
   throw Error('Enter a maximum from 1 to '+copyMaximum(rows)+' concurrent copies in Run settings.');
 return value;
}
let seedClass='', linkAware=false, cloneSeed=false, copyMode='', autoProvision=managed, timedCutover=false, pendingTime='', awaitingRun=false;
let batchClass = '', planFilter = '', planMode = '', namePattern = '', bulkProfile = '';
let planPage = 'edit', planNotice = '', previewRequest = 0, previewPending = false;
let pendingFirstRead=0, readingRun=false;
const restoring = new Map();
const switchedClaims = new Set();
function rememberSwitch(status){
  if(!managed||!status?.cutover)return;
  const names=new Set((status.claims||[]).map(row=>row.name));
  for(const row of inventoryRows){
    if(row.ns===status.namespace&&names.has(row.name))switchedClaims.add(row.uid);
  }
}
function restartPending(status){
  return !status.restored || (status.parents||[]).some(p=>!p.readiness||p.readiness.state==='starting') ||
    !!(status.ownership&&!status.ownership.resumed);
}
const runKey = () => groupNamespace+'/'+groupRun;
function waitingForRestart(){return (restoring.get(runKey())||0)>Date.now()}
function followNewRun(){
  groupStatusView=null;
  pendingFirstRead=Date.now()+45000;
  awaitingRun=true;
  pendingTime='';
  planPage='existing';
}
function needsUpdate(status){
  if(awaitingRun||restoring.has(runKey()))return true;
  if(['waiting','active'].includes(status?.coordinatorRetry))return true;
  if(!status||['Failed','Cancelled'].includes(status.status))return false;
  if(status.cutover)return false;
  return !status.canFinalize||!!status.scheduledFor;
}
let groupNotice = '', runNotice = '', submitting = false;

// Invalidate both the displayed proof and any pending request. Otherwise a slow response
// could attach a valid review to a different set of destinations.
function invalidatePlan(storageChanged=false){
  nfsConsent={};accessConsent={};
  if(storageChanged){nativeNfs4Acl=false;sharedPosix=false;}
  planResult=null;
  planProblem=planNotice=cutoverProblem=runNotice='';
  cutoverResult=cutoverProof=null;
  previewPending=false;
  previewRequest++;
  if(planPage==='review') planPage='edit';
}
function classNetwork(sc){
  if(!sc)return '';
  if(/^(cifs|smb3?)$/.test(sc.fsType))return 'SMB';
  return /^nfs4?$/.test(sc.fsType)?'NFS':'';
}
function classDescription(sc){
  const network=classNetwork(sc);
  if(network)return network==='NFS'?'NFS share · check Unix permissions':network+' share · separate procedure';
  const parts=[];
  if(sc.fsType)parts.push(sc.fsType);
  if(sc.volumeBindingMode==='WaitForFirstConsumer')parts.push('waits for a pod');
  if(sc.default)parts.push('cluster default');
  return parts.join(' · ');
}
function classOptions(current,placeholder){
  return `<option value="">${placeholder}</option>`+storageClasses.map(sc=>
    `<option value="${esc(sc.name)}"${chosen(sc.name,current)}>${esc(sc.name)}${classDescription(sc)?' · '+esc(classDescription(sc)):''}</option>`
  ).join('');
}
function editRows(rows){
  const query=planFilter.trim().toLowerCase();
  return rows.filter(c=>(!planMode||c.mode===planMode) &&
    [c.ns,c.name,c.sc,c.pv,...claimOwners(c)].join(' ').toLowerCase().includes(query));
}
function profileOptions(value){
  return [['','Choose model'],['posix','POSIX'],['nfs4','NFSv4'],['smb','SMB']].map(
    ([key,label])=>`<option value="${key}"${chosen(key,value)}>${label}</option>`).join('');
}
function planToolbar(){
  return `<div class="editbar">
    <div class="scope" data-guide="bulk"><b id="editCount"></b><span>for bulk edit</span></div>
    <label class="field">Target StorageClass<select id="batchClass">${classOptions(batchClass,'Leave as set')}</select></label>
    <details ${namePattern?'open':''}><summary>Custom staging names</summary>
    <label class="field">Pattern for checked PVCs<input id="batchPattern" value="${esc(namePattern)}" placeholder="{pvc}-new"></label>
    <p class="planHelp">Use {pvc} for each source name. For example, {pvc}-new gives orders-new. Clear this field to keep existing choices.</p></details>
    <button id="applyDestinations" class="primary">Apply to checked</button>
    </div><div class="filterline">
    <input type="search" id="planFilter" aria-label="Filter selected PVCs" placeholder="Filter by PVC, class or workload" value="${esc(planFilter)}">
    <select id="planMode" aria-label="Filter by volume mode"><option value="">All modes</option>
     ${['Filesystem','Block'].map(mode=>`<option${chosen(mode,planMode)}>${mode}</option>`).join('')}</select>
    <span id="showCount" class="meta"></span><button id="clearFilter">Clear filters</button></div>
    <p class="planHelp">Review includes every selected PVC, even rows hidden by filters.</p>`;
}
function mappingTable(rows){
  const bulk=rows.length>1;
  const visible=editRows(rows);
  const chosenCount=visible.filter(c=>!excludedEdits.has(c.uid)).length;
  const options=bulk?`<th class="checkcell"><input type="checkbox" id="editAll" aria-label="Check all visible PVCs" ${chosenCount&&chosenCount===visible.length?'checked':''}></th>`:'';
  const indexByUid=new Map(rows.map((c,index)=>[c.uid,index]));
  const tableRows=visible.map(c=>{
    const index=indexByUid.get(c.uid);
    const target=warmDestinations.get(c.uid)||'';
    const full=esc(c.ns+'/'+c.name);
    const metadata=[...(c.labels||[]),...(c.annotations||[])].map(pair=>esc(pair[0]));
    const checked=!excludedEdits.has(c.uid);
    return `<tr>
      ${bulk?`<td class="checkcell"><input type="checkbox" aria-label="Bulk edit ${full}" data-edit-uid="${esc(c.uid)}" ${checked?'checked':''}></td>`:''}
      <td><strong>${esc(c.name)}</strong><div class="meta">${esc(c.ns)}</div>
        <details class="keylist"><summary>PV &amp; metadata</summary><code>${esc(c.pv)}</code>
        <div>Claim labels and annotation keys</div>${metadata.join('<br>')||'None recorded'}</details></td>
      <td>${esc(c.sc||'No class')}<div class="meta">${esc(c.mode)} · ${esc(c.access)}</div></td>
      <td>${esc(c.capacity||c.request||'—')}</td>
      ${bulk?`<td><select data-row-class="${esc(c.uid)}" aria-label="Target StorageClass for ${full}">${classOptions(planClasses.get(c.uid),'Use bound class')}</select></td>
      <td><input id="warmDest${index}" data-warm-dest="${esc(c.uid)}" aria-label="Staging PVC for ${full}" value="${esc(target)}" list="availableClaims" placeholder="${esc(automaticName(c))}"></td>
      <td><button type="button" class="linkBtn" data-remove-pvc="${esc(c.uid)}" aria-label="Remove ${full} from plan">Remove</button></td>`:''}
    </tr>`;
  }).join('');
  return `<table class="mapTable"><thead><tr>${options}<th>Source PVC</th><th>Current storage</th><th>Capacity</th>
    ${bulk?'<th>Target StorageClass</th><th>Staging PVC</th><th></th>':''}</tr></thead>
    <tbody>${tableRows||'<tr><td colspan="7" class="empty">No matching claims. Clear the filters to see all rows.</td></tr>'}</tbody></table>`;
}
function syncEdits(rows){
  if(rows.length<2)return;
  const visible=editRows(rows);
  const n=visible.filter(c=>!excludedEdits.has(c.uid)).length;
  el('editCount').textContent=String(n)+' PVC'+(n===1?'':'s');
  el('showCount').textContent=visible.length+' of '+rows.length+' shown';
  el('applyDestinations').disabled=!n;
  el('editAll').indeterminate=n>0&&n<visible.length;
  el('editAll').checked=n>0&&n===visible.length;
  el('editAll').disabled=!visible.length;
}
function applyDestinations(){
  const rows=editRows(selectedLive()).filter(c=>!excludedEdits.has(c.uid));
  invalidatePlan(true);
  const pattern=namePattern.trim();
  if(pattern&&!pattern.includes('{pvc}')){
    planProblem='Include {pvc} in the name pattern so each source gets a distinct destination.';
  }else if(!pattern&&!batchClass){
    planProblem='Choose a StorageClass or enter a name pattern.';
  }else{
    for(const c of rows){
      if(batchClass)planClasses.set(c.uid,batchClass);
      if(pattern)warmDestinations.set(c.uid,pattern.replaceAll('{pvc}',c.name));
    }
    planNotice=`Updated ${rows.length} destination${rows.length===1?'':'s'}. Review individual rows below.`;
  }
  livePlan();
}
function singleDestination(claim){
  const kind=`<label class="field">Destination type<select id="destKind">
    <option value="storageClass"${chosen('storageClass',destKind)}>StorageClass</option>
    <option value="persistentVolumeClaim"${chosen('persistentVolumeClaim',destKind)}>Existing PVC</option>
    <option value="persistentVolume"${chosen('persistentVolume',destKind)}>Available manual PV</option></select></label>`;
  const storage=`<label class="field">Target StorageClass<select id="targetClass">${classOptions(targetClass,'Choose a StorageClass')}</select></label>
     <label class="field">Staging PVC (optional)<input id="destClaim" list="availableClaims" placeholder="${esc(automaticName(claim))}" value="${esc(destClaim)}"></label>`;
  const named=`<label class="field">Namespace<input id="destNamespace" value="${esc(destNamespace||claim.ns)}"></label>
    <label class="field">Existing staging PVC<input id="destName" list="availableClaims" value="${esc(destName)}"></label>`;
  const manual=`<label class="field">Available PV name<input id="destName" value="${esc(destName)}"></label>
    <label class="field">Staging PVC (optional)<input id="destClaim" placeholder="${esc(automaticName(claim))}" value="${esc(destClaim)}"></label></div>
    <p class="planHelp">Use the PV’s current UID and resourceVersion to protect against a competing reservation. A staging PVC will reserve this PV before migration.</p>
    <div class="formrow"><label class="field">PV UID<input id="destUid" value="${esc(destUid)}"></label>
    <label class="field">PV resourceVersion<input id="destResourceVersion" value="${esc(destResourceVersion)}"></label>`;
  return `<div class="formrow pad">${kind}${destKind==='storageClass'?storage:destKind==='persistentVolume'?manual:named}</div>`;
}
function workloadMap(rows){
  const entries=new Map();
  for(const row of rows){
    for(const owner of claimOwners(row)){
      if(owner==='Unmounted')continue;
      const key=row.ns+'/'+owner;
      if(!entries.has(key))entries.set(key,{owner,ns:row.ns,claims:[]});
      entries.get(key).claims.push(row.name);
    }
  }
  return entries;
}
function managedPolicy(ns,owner){
  return managed&&controllerState?.workloads?.find(r=>r.namespace===ns&&r.kind+'/'+r.name===owner);
}
function canScaleOwner(ns,owner){
  return owner.startsWith('Deployment/')||(managed&&owner.startsWith('ReplicaSet/'))||!!managedPolicy(ns,owner);
}
function workloadPanel(rows,entries){
  const single=rows.length===1;
  const canScale=owner=>canScaleOwner(rows[0]?.ns,owner);
  const choices=Array.from(entries.values()).map(row=>row.owner).filter(canScale);
  const target=managed&&choices.length?`<label class="field">Workload<select id="scaleTarget">${choices.map(o=>`<option${chosen(o,scaleKind+'/'+scaleName)}>${esc(o)}</option>`).join('')}</select></label>`:
     `<label class="field">Deployment name<input id="scaleName" value="${esc(scaleName)}"></label>`;
  const controls=single?`<div class="formrow pad">
    <label class="planCheck"><input type="checkbox" id="quiesce" ${quiesce==='selected'?'checked':''}>Have K8ator stop an app for the final copy (scale to zero)</label>
    ${quiesce==='selected'?target:''}</div>`:
    (Array.from(entries.values()).some(x=>canScale(x.owner))?`<div class="inlineActions"><button id="scaleAll">Let K8ator stop supported apps</button><button id="manualAll">I will stop all apps</button></div>`:'');
  const entriesHtml=Array.from(entries,([key,{owner,ns,claims}])=>{
    const action=parentQuiesce.get(key)||'manual';
    return `<div class="workload"><div><strong data-guide="owners">${esc(owner)}</strong><div class="meta">${esc(ns)}</div></div>
     <div>${esc(claims.join(', '))}</div>
     ${!single&&canScale(owner)?`<select data-parent-quiesce="${esc(key)}" aria-label="Stop writers for ${esc(key)}"><option value="manual"${chosen('manual',action)}>I will stop this app</option><option value="selected"${chosen('selected',action)}>K8ator will stop this app</option></select>`:''}
     </div>`;
  }).join('');
  const policies=managed&&new Set(rows.map(c=>c.ns)).size===1?(controllerState?.workloads||[]).filter(p=>p.namespace===rows[0].ns&&p.manager):[];
  const managers=policies.map(p=>{
    const key=p.kind+'/'+p.name;
    return `<option value="${esc(key)}"${chosen(key,pauseManager)}>Pause ${esc(p.manager)} for ${esc(key)}</option>`;
  }).join('');
  return `<article class="card"><div class="panelhead"><div><h2>Applications and GitOps</h2>
     <p class="planHelp">All apps and outside clients must stop writing for the final copy. Choose which apps K8ator should stop. You must stop the others yourself.</p>
     ${entries.size?'':'<p class="meta">No mounted pods detected.</p>'}</div>
     ${single?'':controls}</div>${entriesHtml}${single?controls:''}
     ${shutdownControls(rows)}
     <div class="pad runFields">
     <label class="planCheck"><input type="checkbox" id="suspendGitOps" ${pauseManager?'checked':''} ${managers?'':'disabled'}>Pause the service that manages the app (GitOps or an operator)</label>
     ${pauseManager?`<label class="field">Approved workload<select id="pauseManager">${managers}</select></label>`:''}
     <p class="planHelp">${!managers?'No approved manager is configured here. If another service can restart this app, have its administrator pause it until verification finishes.':pauseManager?'Pause this manager before copying. After verification, resuming applies the approved storage change and can start writers.':'Leave reconciliation and Git unchanged. Keep other controllers from recreating writers during the switch.'}</p></div></article>`;
}

// Keep automatic suggestions distinct, including when a long name needs shortening.
// Rebuild on inventory changes so a new, unrelated PVC never becomes an implicit target.
let suggestionRows, usedNames, suggestions;
// Reserve suggestions within this inventory snapshot so bulk rows cannot suggest the same
// staging name after truncation. Only the server can confirm availability.
function automaticName(c){
  if(!c)return '';
  if(suggestionRows!==inventoryRows){
    suggestionRows=inventoryRows;
    usedNames=new Set(inventoryRows.map(row=>row.ns+'/'+row.name));
    suggestions=new Map();
  }
  if(suggestions.has(c.uid))return suggestions.get(c.uid);
  for(let i=1;;i++){
    const suffix=i===1?'-stage':'-stage-'+i;
    const base=c.name.slice(0,253-suffix.length).replace(/[.-]+$/,'');
    const name=base+suffix, key=c.ns+'/'+name;
    if(usedNames.has(key))continue;
    usedNames.add(key);
    suggestions.set(c.uid,name);
    return name;
  }
}
function destinationFor(c,bulk){
  if(!c)return '';
  if(!bulk&&destKind==='persistentVolumeClaim')return destName;
  return ((bulk?warmDestinations.get(c.uid):destClaim)||'').trim()||automaticName(c);
}
function rememberStaging(uid,name){
  warmDestinations.set(uid,name);
  const rows=selectedLive();
  if(rows.length===1&&rows[0].uid===uid)destClaim=name;
}
function targetsFor(rows){
  const inventory=new Map(inventoryRows.map(c=>[c.ns+'/'+c.name,c]));
  const bulk=rows.length>1;
  const sources=new Set(rows.map(c=>c.ns+'/'+c.name));
  const used=new Set();
  const problems=[];
  const mapping=rows.map(c=>{
    const name=destinationFor(c,bulk);
    const key=c.ns+'/'+name;
    const target=inventory.get(key);
    const sc=bulk?(planClasses.get(c.uid)||target?.sc||''):(destKind==='storageClass'?targetClass:target?.sc||'');
    let issue='';
    if(!name)issue='Enter a destination PVC before starting.';
    else if(sources.has(key))issue='A source PVC cannot also be a destination.';
    else if(used.has(key))issue='Two sources use this destination PVC.';
    else if(!bulk&&destKind==='persistentVolume'){
      if(!selectedReservation() && (!destUid||!destResourceVersion))issue='Enter the PV UID and resourceVersion.';
    }else if(!target)issue=sc&&(bulk||destKind==='storageClass')?'New staging PVC':'Choose a StorageClass or an existing staging PVC in '+c.ns+'.';
    else if(target.phase==='Pending')issue='Waiting for binding';
    else if(target.risk||target.phase!=='Bound')issue=target.risk||'Staging PVC status is '+(target.phase||'unknown')+'. Refresh bindings.';
    else if(target.mode!==c.mode)issue='Source and destination volume modes differ.';
    else if(target.sc!==sc)issue='Destination is bound to a different class.';
    else if(target.pods?.length)issue='Destination is in use. Stop its consumers first.';
    else if(c.migrationOptIn===false||target.migrationOptIn===false)issue='Migration approval required.';
    if(issue)problems.push(c.name+' — '+issue);
    used.add(key);
    return {claim:c,name,target,sc,issue};
  });
  return {mapping,problems};
}
const networkClaim=c=>c.mode==='Filesystem'&&(isSmbClaim(c)||c.volumeSource?.type==='nfs'||c.volumeSource?.protocol==='nfs'||/^(nfs4?|cifs|smb3?)$/i.test(c.volumeSource?.fsType||''));
function groupRestrictions(rows){
  if(new Set(rows.map(c=>c.ns)).size!==1)return 'Each staged migration must use one namespace. Split these claims into separate runs.';
  const block=rows.find(c=>c.mode==='Block');
  if(block)return block.name+' is a raw block device. Stop the app before copying. Independent disk pairs can copy together, but live changes cannot be tracked safely here.';
  const access=rows.find(c=>!['RWO','RWOP','RWX'].includes(c.access));
  if(access)return access.name+' has unsupported access ('+(access.access||'unknown')+'). Choose a writable claim with one supported access mode.';
  if(rows.some(c=>networkClaim(c)||!['RWO','RWOP'].includes(c.access)))
    return 'This group includes shared or network storage. For Unix-only NFS, pair a disk and share with RWO, or two shares with matching RWO or RWX. Keep one direction per group. Split other profiles into separate runs.';
  const other=rows.find(c=>c.volumeSource?.fsType&&!['ext4','xfs'].includes(c.volumeSource.fsType));
  if(other)return other.name+' uses '+other.volumeSource.fsType+'. Disk copies need ext4 or XFS. Use the shared file option for compatible shares.';
  return '';
}
let nfsConsent={},nativeNfs4Acl=false,sharedPosix=false;
// Gate mixed copies on bound endpoint types, never on a driver or class name.
// Each plan has one direction and, for a one-run approval, one kernel type.
const sharedDirections={
 shared:'Between two shared POSIX filesystems',
 'shared-nfs':'From shared POSIX storage to NFS',
 'nfs-shared':'From NFS to shared POSIX storage',
 'shared-disk':'From shared POSIX storage to an ext4 or XFS disk',
 'disk-shared':'From an ext4 or XFS disk to shared POSIX storage'
};
const twoExports=side=>['both','shared','shared-nfs','nfs-shared'].includes(side);
function sharedCandidates(rows,mapping){
 if(!managed||!rows.length||mapping.length!==rows.length||(rows.length===1&&destKind==='persistentVolume'))return null;
 const role=v=>{
   const vol=v?.volumeSource;
   if(vol?.type!=='csi'||vol.manual||v.dynamicCSI===false||!['RWO','RWX'].includes(v.access)||v.mode!=='Filesystem')return '';
   const fs=vol.fsType||'';
   if(['ext4','xfs'].includes(fs))return 'disk';
   if(['nfs','nfs4'].includes(fs))return 'nfs';
   if(vol.sharedPosix===true||discoveryMode==='quickstart'&&/^[a-z0-9_-]{1,32}$/.test(fs)&&
      !/^(smb3?|cifs|fuse|overlay|tmpfs)$/.test(fs))return 'shared';
   return '';
 };
 let side='',kernel='';
 for(const {claim,target} of mapping){
   const a=role(claim), b=target?role(target):'shared';
   const dir=a==='shared'&&b==='shared'?'shared':a+'-'+b;
   if(!Object.hasOwn(sharedDirections,dir)||(side&&side!==dir)||(target&&claim.access!==target.access)||
      (!twoExports(dir)&&claim.access!=='RWO')||(!target&&dir!=='shared'))return null;
   for(const v of [claim,target]){
     if(!v||role(v)!=='shared')continue;
     const type=v.volumeSource.fsType||'';
     if((!type&&dir!=='shared')||(kernel&&kernel!==type))return null;
     kernel=type;
   }
   side=dir;
 }
 return {side,kernel};
}
function unixPair(rows,mapping){
 if(!managed||!rows.length||mapping.length!==rows.length||(rows.length===1&&destKind==='persistentVolume'))return null;
 const type=v=>v?.volumeSource?.type==='csi'&&!v.volumeSource.manual&&v.dynamicCSI!==false&&['RWO','RWX'].includes(v.access)&&v.mode==='Filesystem'?v.volumeSource.fsType:'';
 const shared=sharedPosix&&sharedCandidates(rows,mapping);
 const nfs=v=>['nfs','nfs4'].includes(type(v)), disk=v=>['ext4','xfs'].includes(type(v));
 const pins=[];
 let side='',ready=true;
 for(const [i,{claim:c,target,sc,name}] of mapping.entries()){
   if(!c||c.uid!==rows[i].uid||c.access!==rows[i].access||type(c)!==type(rows[i])||c.ns!==rows[0].ns||(target&&target.ns!==c.ns))return null;
   const hint=classNetwork(storageClasses.find(s=>s.name===sc));
   const dir=shared?shared.side:nfs(c)&&(target?nfs(target):hint==='NFS')?'both':
     nfs(c)&&(target?disk(target):!hint)?'source':
     disk(c)&&(target?nfs(target):hint==='NFS')?'destination':'';
   if(!dir||(side&&dir!==side)||(target&&target.access!==c.access)||(c.access==='RWX'&&!twoExports(dir)))return null;
   side=dir;
   if(!target||![c,target].every(v=>v.phase==='Bound'&&v.uid&&v.pvUid&&!v.risk))ready=false;
   else pins.push([c.ns,c.uid,c.pvUid,side,sc,name,target.uid,target.pvUid]);
 }
 const native=side==='both'&&nativeNfs4Acl;
 const key=ready?JSON.stringify([pins,linkAware,native]):'';
 return {side,native,shared,count:rows.length,key,confirmed:!!key&&nfsConsent.permissions===key&&nfsConsent.writers===key};
}
function unixChecks(pair,review){
 if(!pair)return '';
 const direction=pair.shared?sharedDirections[pair.side]:pair.side==='both'?'Between two NFS shares':pair.side==='source'?'From an NFS share to a mounted disk':'From a mounted disk to an NFS share';
 const checks=[['permissions',pair.shared?
   'Both claims use independent whole volumes with compatible numeric owners and Linux access lists. No custom security labels, outside links, hidden rules or special files are required.':pair.native?
   'Both exports use NFSv4 with the same identity mapping. They expose one ordered native access list for each file and folder. There are no symbolic links, separate audit lists, custom labels or special files.':linkAware?
   'Both ends use the same numeric owners. Only Unix modes and Linux POSIX access lists apply. There are no native NFSv4 rules, custom labels or special files.':
   'I checked every source and destination. They use matching numeric owners and ordinary Unix permissions, with no ACLs, custom labels, links or special files.'],
 ['writers','Only the planned applications use these volumes. No other client will write during migration. K8ator checks Kubernetes workloads in this cluster only.']];
 return `<section class="impact" data-guide="unixNfs"><strong>${pair.shared?'Shared POSIX files':pair.native?'Native NFSv4 permissions':'Unix-only NFS copy'}</strong>
  <div>${direction}. ${pair.count} claim${pair.count===1?'':'s'}. The switch waits for all writers to stop and every final file and metadata check to pass. It cannot stop outside clients or translate access rules.</div>
  ${pair.key?checks.map(([id,label])=>`<label class="planCheck"><input type="checkbox" id="unix-${id}" data-nfs-check="${id}" ${nfsConsent[id]===pair.key?'checked':''} ${submitting?'disabled':''}>${label}</label>`).join(''):
  '<div>Connect the new storage first. Confirm the permissions and which applications use the volumes after all claims are bound. Creating the claim alone does not start the copy.</div>'}
  ${review&&pair.key&&!pair.confirmed?'<div role="status">Confirm both checks to start the copy.</div>':''}</section>`;
}

// Approval is an in-memory decision for one reviewed run. No draft, local
// storage, namespace name or replacement binding can carry it forward.
let accessConsent={};
function accessKey(rows,mapping,opts){
 if(!managed||discoveryMode!=='quickstart'||!rows.length||!runId||!namespaceUids.get(rows[0].ns)||
    !watched.includes(rows[0].ns)||mapping.length!==rows.length||
    mapping.some(({claim,target})=>!target||[claim,target].some(v=>!v?.uid||!v.pvUid||v.risk||v.phase!=='Bound'||v.ns!==rows[0].ns)))return '';
 return JSON.stringify([runId,namespaceUids.get(rows[0].ns),opts.mode,opts.timed,opts.nfs?.side,
   mapping.map(({claim:c,target:t})=>[c.ns,c.uid,c.pvUid,t.uid,t.pvUid])]);
}
function accessPanel(rows,mapping,opts){
 const key=accessKey(rows,mapping,opts);
 if(!key||opts.reason)return '';
 const a=accessConsent.key===key?accessConsent:{};
 const raw=rows.length===1&&rows[0].mode==='Block'&&!opts.timed&&destKind!=='persistentVolume';
 const file=rows.every(c=>c.mode==='Filesystem')&&(opts.stopFirst||opts.mode==='online');
 if(!raw&&!file)return '';
 const field=(id,text)=>'<label class="planCheck"><input type="checkbox" data-run-access="'+id+'" id="grant-'+id+'" '+(a[id]?'checked':'')+'>'+text+'</label>';
 const disk=raw?field('raw','Allow the copy and check Pods to join the Unix group that can access both raw devices for this run.')+
    (a.raw?'<label>Device group number (GID)<input type="number" min="1" max="2147483647" id="deviceGroup" data-run-access="gid" value="'+esc(a.gid||'')+'"></label><p class="planHelp">Ask the cluster administrator for the numeric group. Do not guess it. The source device stays read-only.</p>':''):'';
 const owners=file?field('owners','Allow owner access on the selected volumes for this run. The copy Pod runs as user 0 to preserve owners and modes. It can read private files, including recovery folders, and change files on the destination. The source stays read-only.'):'';
 const scratch=opts.nfs?'<label>Temporary records StorageClass<select id="accessScratch" data-run-access="scratch"><option value="">Choose a writable disk class</option>'+
    storageClasses.map(s=>'<option value="'+esc(s.name)+'" '+(a.scratch===s.name?'selected':'')+'>'+esc(s.name)+'</option>').join('')+'</select></label><p class="planHelp">Shared copies need owner access and a separate disk for the transfer record. Use a class that provisions a writable filesystem for this worker.</p>':'';
 const list=file&&rows.length>=16?field('inventory','Allow this run’s coordinator and restore account to list every PV in this cluster, including unrelated namespaces, to speed up repeated checks.')+
   '<p class="planHelp">Optional. Quickstart grants the controller this read access at installation. Selecting this also grants it to the run account until the run’s access binding is removed, even after its Job ends. Anyone able to use that account gets the same access. Leave unchecked for named volume checks. Writes stay limited to selected PVs.</p>':'';
 return '<section class="impact" data-guide="workerAccess"><strong>Access for '+esc(rows[0].ns)+' / '+esc(runId)+'</strong><p class="planHelp">Review these approvals for the bound storage below. Cluster security policy still applies. Data Pods have no Kubernetes token.</p>'+owners+scratch+disk+list+'</section>';
}
function accessRequest(rows,mapping,opts){
 const key=accessKey(rows,mapping,opts);
 const a=key&&key===accessConsent.key?accessConsent:{};
 const identity={namespaceUid:namespaceUids.get(rows[0].ns),runId};
 const payload={};
 if(a.inventory&&rows.length>=16)payload.inventoryApproval={...identity,mode:'list-cluster-volumes'};
 if(a.owners&&rows.every(c=>c.mode==='Filesystem')){
   payload.volumeAccess={...identity,mode:'preserve-file-owners'};
   if(opts.nfs){
     if(!storageClasses.some(c=>c.name===a.scratch))throw Error('Choose a disk StorageClass for temporary transfer records.');
     payload.volumeAccess.scratchClass=a.scratch;
     if(opts.nfs.shared)payload.volumeAccess.sharedFilesystem=opts.nfs.shared.kernel;
   }
 }
 if(opts.nfs&&discoveryMode==='quickstart'&&!payload.volumeAccess)throw Error('Shared storage needs owner access for this run. Check the access settings on this review.');
 if(a.raw&&rows.length===1&&rows[0].mode==='Block'&&!opts.timed){
   if(!/^[1-9][0-9]{0,9}$/.test(a.gid||'')||Number(a.gid)>2147483647)throw Error('Enter the verified positive device group number.');
   payload.volumeAccess={...identity,mode:'read-write-device-group',group:Number(a.gid)};
 }
 return payload;
}

function executionRestriction(rows,mapping,pair=unixPair(rows,mapping)){
  if(rows.length===1&&destKind==='persistentVolumeClaim'&&destNamespace&&destNamespace!==rows[0].ns)
    return 'Choose a destination in '+rows[0].ns+'. Both claims must be in the same namespace.';
  if(new Set(rows.map(c=>c.ns)).size>1)return 'Split the selection by namespace. Each plan can use only one namespace.';
  if(pair){
    const ns=rows[0].ns;
    if(controllerState?.unixNfsNamespaces?.includes(ns)||managed&&discoveryMode==='quickstart'&&namespaceUids.has(ns))return '';
    if(!controllerState?.fileOwnerNamespaces)return 'Refresh controller permissions for '+ns+'. NFS requires a file owner policy and temporary state storage.';
    if(!controllerState.fileOwnerNamespaces.includes(ns))
      return 'K8ator lacks permission to preserve file owners in '+ns+'. Ask an administrator to enable file owner access for this namespace.';
    if(controllerState.labelNamespaces?.includes(ns))
      return ns+' requires SELinux labels that shared file copies cannot preserve. Use a compatible migration workflow.';
    return 'Shared file copies need a scratch StorageClass for temporary state. Ask an administrator to check that setting for '+ns+'.';
  }
  for(const [i,c] of rows.entries()){
    const {target:t,sc}=mapping[i]||{};
    const name=c.name+' — ';
    const hint=t?'':classNetwork(storageClasses.find(s=>s.name===sc));
    if(t&&c.mode!==t.mode)return name+'choose a destination with the same volume mode.';
    if(c.mode==='Block')continue;
    if(t?.access&&t.access!==c.access)return name+'the source uses '+c.access+' and the destination uses '+t.access+'. Choose matching access modes.';
    const ends=t?[c,t]:[c];
    if(ends.some(v=>isSmbClaim(v)||/^(smb3?|cifs)$/i.test(v.volumeSource?.fsType))||hint==='SMB')
      return name+'use the SMB migration workflow in the claim inspector. This file copy cannot preserve SMB permissions.';
    if(c.access==='RWOP'&&ends.some(v=>v.volumeSource?.type!=='csi'||!['ext4','xfs'].includes(v.volumeSource.fsType)))
      return name+'single-pod (RWOP) migrations need matching RWOP claims on CSI ext4 or XFS volumes.';
    if(c.access==='RWX'||ends.some(networkClaim)||hint){
      if(!managed)return name+'open the managed dashboard to plan shared file copies.';
      if(ends.some(v=>v.dynamicCSI===false||v.volumeSource?.manual||v.volumeSource?.type!=='csi'))
        return name+'shared copies need dynamically provisioned CSI claims.';
      if(c.access==='RWX'){
        if(sharedCandidates(rows,mapping)&&!sharedPosix)
          return name+'confirm the shared POSIX filesystem checks below if your storage meets those requirements.';
        return name+'RWX needs two compatible NFS or shared POSIX volumes. A disk and a share require RWO. Keep each copy direction in a separate plan.';
      }
      return name+'choose an RWO disk and NFS share, or two NFS shares with matching RWO or RWX. Separate mixed directions.';
    }
  }
  return rows.length>1?groupRestrictions(rows.concat(mapping.map(m=>m.target).filter(Boolean))):'';
}
// The driver allowlist is an administrator declaration. Binding and mount
// checks still run on the server before a helper can read the first byte.
function cloneBlocker(rows,isolated){
 if(!managed)return 'Open the managed dashboard to use temporary copies.';
 const allowed=(document.body.dataset.cloneDrivers??'').split(',').filter(Boolean);
 for(const c of rows){
   const sc=storageClasses.find(item=>item.name===c.sc), name=c===isolated?'':c.name+' — ';
   if(c.volumeSource?.type!=='csi'||c.dynamicCSI===false||c.volumeSource.manual||!['ext4','xfs'].includes(c.volumeSource.fsType))
     return name+'Temporary copies need dynamically provisioned CSI ext4 or XFS storage.';
   if(!sc||!sc.provisioner||sc.provisioner!==c.driver)return name+'The source StorageClass and its driver could not be matched. Refresh inventory.';
   if(c.driver!==rows[0].driver)return name+'Split the plan by source driver to use temporary copies.';
   if(!allowed.includes(c.driver))return name+'The administrator has not enabled temporary copies for this driver.';
   if(sc.volumeBindingMode!=='Immediate')return name+'Temporary copies need a StorageClass with Immediate binding.';
   if(sc.reclaimPolicy!=='Delete')return name+'Temporary copies need a StorageClass with the Delete reclaim policy.';
 }
 return '';
}
// Explain the first unmet prerequisite for this selection. Capability checks in the
// browser guide planning only. Admission rechecks the live pair before issuing work.
function copyOptions(rows,mapping){
 const single=rows.length===1, manual=single&&destKind==='persistentVolume';
 const volumes=rows.concat(mapping.map(m=>m.target).filter(Boolean));
 const nfs=unixPair(rows,mapping);
 const restriction=executionRestriction(rows,mapping,nfs);
 const profile=restriction||(manual?'An unclaimed PV must be reserved first. Choose a compatible bound PVC or a StorageClass for two stages.':
   nfs?'':groupRestrictions(volumes));
 const stopFirst=!!nfs||managed&&!profile&&volumes.every(d=>d.volumeSource?.type==='csi'&&
    (!d.volumeSource.fsType||['ext4','xfs'].includes(d.volumeSource.fsType)));
 const offline=!restriction&&(single||stopFirst);
 const schedule=!restriction&&!manual;
 const create=managed&&(rows.length>1||destKind==='storageClass')&&!restriction;
 let isolated,why='';
 for(const c of rows){
   if(twoExports(nfs?.side)&&c.access==='RWX')continue;
   const nodes=new Set((c.consumers||[]).filter(p=>!['Succeeded','Failed'].includes(p.phase)).map(p=>p.node));
   const issue=c.access==='RWOP'?'only one pod can use this claim':
     !nfs&&c.volumeSource?.separateOnlineMount&&c.publishedForWrite?'the active disk needs a separate read-only copy':
     [...nodes].some(n=>!n||n==='Unscheduled')?'an application pod is waiting for a node':
     nodes.size>1?'the claim is in use on several nodes':'';
   if(issue){
     isolated=c;
     why=c.name+' — '+issue+'. ';
     break;
   }
 }
 const required=!!isolated;
 const cloneIssue=nfs||profile?'':cloneBlocker(rows,isolated);
 const canClone=!nfs&&!profile&&rows.length>0&&!cloneIssue;
 const busy=mapping.find(m=>m.target?.pods?.length);
 let onlineReason=profile;
 if(!onlineReason&&busy)onlineReason=busy.target.name+' is in use. Stop its consumers or choose an unused staging PVC.';
 if(!onlineReason&&required&&!canClone){
   const issue=nfs?'Wait until all disk users are on one node. Shared copy plans cannot use temporary clones.':cloneIssue;
   onlineReason=why+issue;
 }
 const online=!onlineReason;
 // Keep the requested method on a changed or imported plan. Never silently
 // convert a requested live copy into a full outage.
 const mode=copyMode||(nfs?'offline':online?'online':offline?'offline':'');
 const cloneEligible=canClone&&mode==='online';
 const clone=cloneEligible&&(required||cloneSeed);
 const reason=restriction||(mode==='online'?onlineReason:mode==='offline'&&offline?'':onlineReason||'Choose a compatible copy method.');
 const explanation=nfs&&mode==='online'?'The first pass reads each source through a read-only mount. For a disk in use, the copy runs on the application node. In Run history, choose Start final sync & switch to stop all writers, copy changes and verify every pair.':mode==='offline'?
     'The application stays stopped through the entire copy, checks and switch.':
   clone?why+'K8ator reads a temporary '+(seedClass?'snapshot restore':'clone')+' for each volume while the app runs. Check free space in the storage pool as well as the volume. Copies can retain old data as the app writes changes. The final pass reads the stopped originals.':
   'K8ator reads the original volume without writing to it. For an active RWO volume the copy runs on the same node as the app. The final pass waits for writers to stop.';
 const labels=online&&rows.some(c=>controllerState?.labelNamespaces?.includes(c.ns));
 const linkEligible=!labels&&stopFirst&&(!!nfs||volumes.every(c=>['ext4','xfs'].includes(c.volumeSource?.fsType))&&
   mapping.every(m=>m.target||['ext4','xfs'].includes(storageClasses.find(s=>s.name===m.sc)?.fsType)));
 return {mode,nfs,onlineReason,labels,linkEligible,links:linkEligible&&(linkAware||!!nfs?.native||!!nfs?.shared),online,offline,stopFirst,cloneEligible,clone,required,explanation,schedule,timed:schedule&&timedCutover,manual,create,reason};
}
// Refresh the method without replacing the destination field while typing.
function destinationChanged(){
 invalidatePlan(true);
 const panel=el('copyMethod');
 if(panel)panel.outerHTML=methodPanel(selectedLive());
}
function methodPanel(rows){
 const {mapping}=targetsFor(rows);
 const opts=copyOptions(rows,mapping);
 const choice=(value,label,description,allowed)=>`<label class="methodChoice">
    <input type="radio" name="copyMode" value="${value}" ${allowed&&opts.mode===value?'checked':''} ${allowed?'':'disabled'}>
    <span><strong>${label}</strong><span class="planHelp">${description}</span></span></label>`;
 return `<article id="copyMethod" class="card"><div class="panelhead"><div><h2>Copy method</h2><p class="planHelp">Choose one pass if the app can stay offline for the whole copy. Two stages can shorten the outage by copying most files before the app stops.</p></div></div>
  <div class="pad runFields"><div class="methodGrid">
  ${choice('online','Two-stage copy',opts.online?'Copy while applications run, then stop writers and sync changes at cutover.':'Unavailable. '+esc(opts.onlineReason),opts.online)}
  ${choice('offline','One-pass copy',opts.offline?'Stop writers before copying. The full transfer and verification take place during downtime.':'Run separately for this storage type.',opts.offline)}
  </div>
  ${!opts.reason?`<p class="planHelp">${esc(opts.explanation)}</p>`:''}
  ${sharedCandidates(rows,mapping)?`<label class="planCheck" data-guide="unixNfs"><input type="checkbox" id="sharedPosix" ${sharedPosix?'checked':''}>Use the shared POSIX filesystem checks</label>
    <p class="planHelp">Choose this for a qualified Linux kernel share. A disk and a share require matching RWO claims. Two shares can also use matching RWX claims. For mixed types, bind both claims first. K8ator checks both mounts before writing and verifies links, owners and Linux access lists.</p>`:''}
  ${!opts.reason?unixChecks(opts.nfs,false):''}
  ${opts.labels?'<p class="planHelp"><strong>SELinux checks enabled.</strong> Files and folders must use the same security label as the app’s namespace. This method stops on links. If the app uses a filesystem group (fsGroup), ask its administrator to check OnRootMismatch before migrating so the restart preserves permissions.</p>':''}
  ${opts.nfs?.side==='both'?`<label class="planCheck"><input type="checkbox" id="nativeNfs4Acl" ${opts.nfs.native?'checked':''}>Preserve native NFSv4 access lists</label><p class="planHelp">Choose only when both servers use the same user identities and support ordered NFSv4 rules. K8ator checks every file and folder. Symbolic links and separate audit lists stop this copy.</p>`:''}
  ${opts.linkEligible&&!opts.nfs?.native&&!opts.nfs?.shared?`<label class="planCheck"><input type="checkbox" id="linkAware" ${opts.links?'checked':''}>${opts.nfs?'Preserve links and Linux POSIX access lists':'Preserve links on ext4 or XFS'}</label>
    <p class="planHelp">Recreate hard links and copy symbolic links without following them. The link index uses up to 16 GiB of temporary disk space per worker. Allow space on the worker node for large trees. The standard scanner stops if it finds links.</p>`:''}
  ${opts.cloneEligible?`<label class="planCheck"><input type="checkbox" id="cloneSeed" ${opts.required?'disabled':''} ${opts.clone?'checked':''}>Use temporary CSI copies while applications run</label>
    ${opts.clone?`<label class="field">VolumeSnapshotClass (optional)<input id="seedClass" value="${esc(seedClass)}" placeholder="Leave empty for direct PVC cloning"></label>
    <p class="planHelp">Leave this blank for a direct copy if your storage supports cloning. Only enter a snapshot class supplied by your administrator for this driver with Delete retention.</p>`:''}
    <p class="planHelp">Each online pass needs space for one extra copy per source. K8ator reads that copy, then requests its removal. Final sync reads the original after the app stops.</p>`:''}
  <label class="planCheck"><input type="checkbox" id="scheduleCutover" ${opts.timed?'checked':''} ${opts.schedule?'':'disabled'}>Schedule ${opts.mode==='online'?'final sync and cutover':'one-pass migration'}</label>
  ${opts.timed?`<div class="formrow"><label class="field">${opts.mode==='online'?'Final sync':'Start copy'} · local time<input id="notBefore" type="datetime-local" value="${esc(notBefore)}"></label>
    <p class="planHelp">${opts.mode==='online'?'The first copy starts now. Only the final sync and switch are scheduled.':'The full offline copy starts at this time.'} The start window is 15 minutes. Stop manual writers before the window.</p></div>`:''}
  ${opts.reason?`<div class="note">${opts.reason===opts.onlineReason?(opts.offline?'Choose one pass or resolve the issue above before continuing.':'Change the selection or destination before continuing.'):esc(opts.reason)} ${rows.some(networkClaim)&&rows.some(c=>!networkClaim(c))?'<button id="excludeNetwork">Remove network PVCs from plan</button>':''}</div>`:''}
  ${opts.nfs&&!opts.nfs.key?'<p class="planHelp">You can request the staging PVC on the review screen.</p>':managed?`<label class="planCheck"><input type="checkbox" id="autoProvision" ${autoProvision&&opts.create?'checked':''} ${opts.create?'':'disabled'}>Automatically create and bind missing target PVCs</label>
    <p class="planHelp">${opts.create&&autoProvision?'When you start, use the source capacity, access modes and volume mode. Existing staging claims are never recreated.':'Use existing claims or prepare the volumes separately.'}</p>`:''}
  </div></article>`;
}
function additionalOptions(rows){
 const single=rows.length===1, raw=single&&rows[0].mode==='Block';
 const manual=single&&destKind==='persistentVolume';
 const manualLun=raw&&[rows[0],targetsFor(rows).mapping[0].target].some(c=>c?.volumeSource?.type==='iscsi');
 return `<details class="card extraPlan" ${raw||manual||!managed?'open':''}><summary>${raw?'Block copy settings':manual?'Manual PV reservation':'Run settings'}</summary>
   <div class="pad runFields"><div class="formrow"><label class="field">Run ID<input id="runId" value="${esc(runId)}" placeholder="${managed?'Generated at review':'e.g. orders-move'}"></label>${runLogin()}</div>
   ${managed&&!single?`<div class="formrow"><label class="field">Concurrent copies · advanced<select id="copySharing">
     <option value="auto"${chosen('auto',copySharing)}>Automatic · share across plans</option>
     <option value="manual"${chosen('manual',copySharing)}>Manual · set a maximum</option>
   </select></label><label class="field" id="copyCountField" ${copySharing==='manual'?'':'hidden'}>Maximum copies for this plan
   <input id="manualCopies" type="number" min="1" max="${copyMaximum(rows)}" step="1" value="${esc(manualCopies)}"></label></div>
   <p class="planHelp">Automatic shares capacity across running plans. Copies for stopped apps get priority. Manual limits this plan to 1–${copyMaximum(rows)} copies. Storage checks, worker capacity and administrator limits can reduce either choice. Claim switches have a separate limit.</p>`:''}
   ${raw?`<label class="field">Destination capacity<select id="blockGeometry">
    <option value="exact">Require the same size</option><option value="zero-tail"${chosen('zero-tail',blockGeometry)}>Zero and verify extra space</option></select></label>
    <label ${managed&&!manualLun&&!manual?'hidden':''}><input type="checkbox" id="externalWritersStopped" ${externalWriterSelection===writerSelection()?'checked':''}> I stopped or fenced all external writers to the manual iSCSI LUN</label>`:''}
   ${manual?`<div><button id="stageManualPv">Reserve PV for the staging PVC</button> ${esc(selectedReservation()?.phase||'')}</div>${runMessages()}`:''}</div></details>`;
}
function executionPanel(rows,problems,mapping=targetsFor(rows).mapping){
 const opts=copyOptions(rows,mapping);
 if(opts.reason)return `<p class="note" role="alert">${esc(opts.reason)}</p>`;
 if(managed&&!controllerState?.ready)return '<p class="note">Controller permissions need review.</p>';
 const prep=batches(mapping), missing=prep.provision.length;
 const auto=opts.create&&autoProvision&&missing>0&&mapping.every(m=>!m.issue||m.issue==='New staging PVC');
 const needsApproval=prep.approve.length>0;
 const blocked=problems.length&&!auto;
 if((evictions.size||wantPoint)&&opts.mode==='offline'&&!opts.stopFirst)return '<p class="note">The selected shutdown or snapshot needs a managed filesystem group. Edit the plan and check the target volumes.</p>';
 const action=opts.mode==='online'?'startWarm':opts.stopFirst?'startOffline':opts.timed?'saveSchedule':'submitCutover';
 const label={startWarm:opts.timed?'Start copy and schedule cutover':'Start staged copy',startOffline:opts.timed?'Schedule one-pass copy':'Start one-pass copy',submitCutover:'Start one-pass migration',saveSchedule:'Schedule migration'}[action];
 const disabled=submitting||!runId||(opts.timed&&!notBefore)||!!(opts.nfs&&!opts.nfs.confirmed);
 if(managed&&needsApproval)return `<div class="inlineActions"><button data-prepare="approve" ${submitting?'disabled':''}>Approve ${prep.approve.length} PVC${prep.approve.length===1?'':'s'} for migration</button><span class="meta">This marks ${prep.approve.map(p=>esc(p.name)).join(', ')} as allowed to move. No copy starts yet. Check this page again for the Start button.</span></div>`;
 if((opts.nfs||discoveryMode==='quickstart')&&missing&&opts.create&&mapping.every(m=>!m.issue||m.issue==='New staging PVC'))
   return `<button class="primary" data-prepare="provision" ${submitting?'disabled':''}>Create ${missing} staging PVC${missing===1?'':'s'} for review</button>`;
 if(blocked)return `<p class="note">${esc(problems[0])}${problems.length>1?' · Check the other mappings above.':''}</p>${missing&&opts.create&&!autoProvision||missing&&!managed?'<button id="exportDestinations">Download destination PVCs</button>':''}`;
 const probe=!managed&&!['startWarm','startOffline'].includes(action)&&!cutoverProof;
 if(probe)return '<button id="checkEligibility">Check volumes</button>';
 return `<div class="reviewbar"><span class="meta">${esc(runId||'Enter a run ID in Run settings.')}</span>
   <button class="primary" ${auto?'data-prepare="start"':'id="'+action+'"'} ${disabled?'disabled':''}>${auto?'Create '+missing+' PVC'+(missing===1?'':'s')+' and '+label.toLowerCase():label}</button></div>`;
}
function verifiedIdentities(){
  const ids=cutoverResult?.identities;
  if(!ids)return '';
  const pairs=[['Source PVC UID',ids.source.uid],['Source PV UID',ids.source.pvUid],['Staging PVC UID',ids.destination.uid],['Staging PV UID',ids.destination.pvUid]];
  return `<details><summary>Verified Kubernetes identities</summary><dl class="details">${pairs.map(pair=>keyValue(...pair)).join('')}</dl></details>`;
}
function runMessages(){
  const problem=cutoverProblem||groupProblem;
  return (problem?`<p class="note" role="alert">${esc(problem)}</p>`:'')+
    (runNotice||groupNotice?`<p class="okline" role="status">${esc(runNotice||groupNotice)}</p>`:'');
}
function durationLabel(seconds){
 if(!Number.isFinite(seconds)||seconds<0)return '—';
 const value=Math.ceil(seconds);
 return value<60?value+' s':Math.floor(value/60)+' min '+value%60+' s';
}
function recoveryHistory(status){
 const count=n=>Number.isSafeInteger(n)&&n>0?n:0;
 const coordinators=count(status?.coordinatorRestarts),workers=count(status?.workerFailovers);
 const readers=status?.readerHistory||[];
 if(!coordinators&&!workers&&!readers.length)return '';
 const fields=[];
 for(const r of [...readers].reverse()){
  const when=new Date(r.at*1000).toLocaleString();
  const stage=r.stage==='restart'?'Before restart':'Before handoff';
  const result=r.result==='failed'?'Read failed':'New read requested';
  fields.push([stage+' · '+result+' · '+when,r.claim+' · '+(r.node||'Worker unknown')+' · Reader '+r.readerUid]);
 }
 if(coordinators)fields.push(['Coordinator changes',String(coordinators)]);
 if(workers)fields.push(['Copy worker replacements',String(workers)]);
 const details=[
   coordinators?'A new coordinator took over the saved run. It checks completed work before continuing.':'',
   workers?'A copy worker was replaced after the cluster isolated the previous worker. A replacement rechecks any partial copy.':'',
   readers.length?'The last eight unsuccessful disk reads are shown here when available. Only a fresh successful check can clear a failure.':'',
   'Check the current step above before restarting an application.'
 ].filter(Boolean).join(' ');
 return '<section class="section"><h3 data-guide="recovery">Recovery history</h3><dl class="details">'+
   fields.map(pair=>keyValue(...pair)).join('')+'</dl><p class="planHelp">'+esc(details)+'</p></section>';
}
function performancePanel(status){
 const p=status?.performance;
 if(!p)return '';
 const fields=[['Copy and verification',durationLabel(p.seconds)],['Logical volume data',(p.logicalBytes/1048576).toFixed(2)+' MiB']];
 if(p.bytesPerSecond)fields.push(['Effective throughput',(p.bytesPerSecond/1048576).toFixed(2)+' MiB/s']);
 if(p.remainingSeconds)fields.push(['Estimated time left',durationLabel(p.remainingSeconds)+(p.capacityEstimate?' at full capacity':' based on the last pass')]);
 if(p.copyShare||p.copyLimit)fields.push(['Copy setting',p.copyLimit?'Maximum '+p.copyLimit+' for this plan':'Automatic']);
 for(const [title,share] of [['Copy allocation',p.copyShare],['Claim switch allocation',p.switchShare]]){
   if(share){
     const allocation=share.slots+(share.slots===1?' slot':' slots');
     const plans=share.plans?' · '+share.plans+' participating plan'+(share.plans===1?'':'s'):'';
     fields.push([title,allocation+plans+' · '+share.reason]);
   }
 }
 if(p.slotReason)fields.push(['Automatic limits','Copy slots '+p.ceiling+' · Claim switch slots '+p.bindingCeiling+' · '+p.slotReason]);
 if(p.ceiling>1)fields.push(['Concurrent helpers','Peak '+p.peak+' of '+p.ceiling+(p.reason&&(!p.copyPressure||p.reason==='waiting for progress')?' · '+p.reason:'')]);
 for(const [phase,limit,report,done] of [['Copy',p.limit,p.copyPressure,p.finished],['Claim switch',p.switchLimit,p.switchPressure,p.boundSeconds!=null]]){
   if(!limit || (phase==='Copy' && p.ceiling===1 && !report))continue;
   const line=[(done?'Last limit ':'Limit ')+limit+(limit===1?' pair':' pairs')];
   if(report){
     line.push(report.reason,report.cuts+' slot reduction'+(report.cuts===1?'':'s')+' (low '+report.low+')');
     line.push(report.holding?(done?'Limited at completion':'Waiting for faster responses'):'Responses recovered');
   }
   fields.push([phase+' slots',line.join(' · ')]);
 }
 const t=status.coordinatorTimings;
 if(t?.queue)fields.push(['Average wait for a copy slot',durationLabel(t.queue.meanMs/1000)]);
 if(t?.api)fields.push(['Cluster requests',t.api.samples+' · average '+t.api.meanMs+' ms · longest '+t.api.maxMs+' ms']);
 if(t?.switch)fields.push(['Switching claim names',durationLabel(t.switch.seconds)]);
 if(t?.release)fields.push(['Releasing claims',durationLabel(t.release.seconds)]);
 if(t?.reserve)fields.push(['Reserving storage',durationLabel(t.reserve.seconds)]);
 if(t?.create)fields.push(['Recreating claims',durationLabel(t.create.seconds)]);
 if(t?.bindWait)fields.push(['Confirming bindings',durationLabel(t.bindWait.seconds)]);
 if(p.boundSeconds!=null)fields.push(['Writer stop to rebind',durationLabel(p.boundSeconds)]);
 if(p.readySeconds!=null)fields.push(['Writer stop to readiness',durationLabel(p.readySeconds)]);
 const estimate=status.canFinalize&&p.priorSeconds?
  '<p class="planHelp">Allow roughly '+durationLabel(p.priorSeconds)+' for the frozen transfer based on the last '+(p.priorPass==='warm'?'refresh':'online copy')+'. Add time for stopping writers, rebinding, independent verification and restart. Refresh near cutover for a newer estimate.</p>':'';
 const note=t?'<p class="planHelp">These samples cover copy and switching attempts recorded so far. Requests and checks can overlap. The switch includes the steps below it. A worker interruption can leave gaps.</p>':'';
 return '<section class="section"><h3 data-guide="performance">Transfer performance</h3><dl class="details">'+fields.map(pair=>keyValue(...pair)).join('')+'</dl>'+note+estimate+'</section>';
}
function returnDraft(pages,ns){
 const first=pages[0], rows=[], ids=new Set();
 if(!first?.completed||!first.journalUid||!first.version||first.total>200)throw Error('Only a completed, verified storage switch can be planned for return.');
 for(const page of pages){
   if(!page.completed||page.journalUid!==first.journalUid||page.version!==first.version||page.offset!==rows.length||page.total!==first.total)
     throw Error('The run changed during review. Recheck all storage before continuing.');
   for(const row of page.rows){
     if(row.state!=='switched'||!row.currentUid||!row.currentPvUid||ids.has(row.currentUid)||!row.oldRetained||!row.targetRetained)
       throw Error('Check the binding and both retained volumes for '+row.claim+' before starting a new plan.');
     ids.add(row.currentUid);
     rows.push({namespace:ns,name:row.claim,uid:row.currentUid,pvUid:row.currentPvUid,storageClass:row.originalClass||'',
       staging:'',stagingUid:'',stagingPvUid:''});
   }
 }
 if(!rows.length||rows.length!==first.total||pages[pages.length-1].hasMore)throw Error('Review all claims together before a return migration.');
 return {format:'k8ator/draft-v1',rows,copyMode:'offline',autoProvision:true};
}
async function planReturn(button){
 const ns=groupNamespace,id=groupRun,lookup=groupLookup,pages=[];
 if(!ns||!id||submitting||!confirm('Open a new plan using the current volumes? This replaces any unsaved selection. No application will stop and no data will move.'))return;
 button.disabled=true;
 try{
   let offset=0;
   while(offset<200){
     const page=await postJSON('/api/group-review',{namespace:ns,runId:id,offset});
     if(lookup!==groupLookup||view!=='plan'||planPage!=='existing')return;
     pages.push(page);
     if(!page.hasMore||!page.rows.length)break;
     offset+=page.rows.length;
   }
   const draft=returnDraft(pages,ns);
   const refreshed=await readInventory();
   if(lookup!==groupLookup||view!=='plan'||planPage!=='existing')return;
   if(!refreshed)throw Error('Inventory refreshed again. Review current storage before preparing a return migration.');
   if(inventoryError)throw Error(inventoryError);
   loadDraft(draft);
   groupProblem=groupNotice='';
   planNotice='Return plan only. Copy from the current disks, including later writes, to fresh storage. Review the suggested classes and choose how to stop each app. Keep both older sets of disks.';
   livePlan();
 }catch(e){if(lookup===groupLookup){groupProblem=e.message;livePlan()}}
 finally{button.disabled=false}
}
function storageReviewPanel(r){
 const note=r.partial?'Keep the entire group stopped. Retain both copies. Resume the saved migration after resolving any identity warnings. Recheck every claim and run independent verification before restarting.':
  r.blocked?'A failed helper may have written partial data. Inspect the staging copy before retrying. Avoid deleting the run state.':
  r.completed?'Verify the application and its recovery policy before retiring the original volumes. Check your storage system for snapshots or temporary copies that still depend on the original.':
  'Keep both volumes until the group has completed and the application has been verified.';
 const rows=r.rows.map(v=>'<tr><td>'+esc(v.claim)+'<div class="meta">'+esc(v.step)+'</div></td><td>'+esc(v.oldPv||'—')+'<div class="meta">'+esc(v.oldStatus||'Unrecorded')+(v.oldRetained?' · Retain':'')+'</div></td><td>'+esc(v.staging)+'<div class="meta">'+esc(v.state==='switched'&&v.stagingStatus==='missing'?'Temporary name removed':v.stagingStatus||'Unrecorded')+'</div></td><td>'+esc(v.targetPv||'—')+'<div class="meta">'+esc(v.targetStatus||'Unrecorded')+'</div></td><td>'+esc(v.action)+'</td></tr>').join('');
 const first=r.offset,last=first+r.rows.length;
 const returning=r.completed?'<section class="section" data-guide="returnPlan"><h3>Has the application written new data?</h3><p>Assume it has if you are unsure. The original disks do not contain later changes. Back up the current disks together and check that the application data is healthy. If it is damaged, keep both copies and arrange database recovery before copying.</p><p>To move healthy data back, use a new migration from today’s disks to fresh storage. The earlier disks and snapshots stay untouched. Review all volumes, stop writers, verify, then restart.</p><button id="planReturn">Prepare a return migration</button></section>':'';
 return '<p class="note">'+esc(note)+'</p>'+returning+'<div class="tablewrap"><table><thead><tr><th>PVC</th><th>Original PV</th><th>Staging PVC</th><th>Target PV</th><th>Recovery guidance</th></tr></thead><tbody>'+rows+'</tbody></table></div>'+
 r.resources.map(x=>'<p>'+esc(x.kind)+' · '+esc(x.name)+' · '+esc(x.kind==='Online clone'&&x.state==='missing'&&x.cleanupConfirmed===true?'Temporary copy removed after the online pass':x.state)+'</p>').join('')+
 '<div class="inlineActions">'+(first?'<button data-check-run="'+Math.max(0,first-12)+'">Previous</button>':'')+(first+1)+'–'+last+' of '+r.total+(r.hasMore?'<button data-check-run="'+last+'">Next</button>':'')+'</div>';
}
function runGuidance(status,verified,restart,releaseText){
 if(!managed||groupExecutor||status?.kind==='PrivateHandoffStatus')return '';
 const links={readBack:'Show Verify data',restoreCutover:'Show '+releaseText,
   finalizeWarm:'Show Start final sync & switch',timeSettings:'Review the schedule',storageReview:'Show storage and recovery'};
 const panel=(topic,title,message,jump='')=>`<section class="nextStep" role="status">
   <h3 data-guide="${topic}">${esc(title)}</h3><p>${esc(message)}</p>
   ${jump?'<a href="#'+jump+'">'+esc(links[jump])+' ↓</a>':''}</section>`;
 if(submitting&&status?.cutover)return '';
 if(!status&&awaitingRun&&waitingForRestart())return panel('restart','Restart requested','Waiting for the saved result. This page checks automatically.');
 if(!status)return awaitingRun?panel('progress','Migration submitted','Waiting for the saved run. This page checks automatically. You can also return through Run history.'):'';
 const scheduled=status.scheduledFor, active=status.status==='Running';
 if(status.status==='Cancelled')return panel('cancel','Run cancelled','Check the original bindings and application before reusing any temporary storage.');
 if(status.waitingForDiskIO?.length)return panel('recovery','Waiting for disk I/O','No progress for four minutes on '+status.waitingForDiskIO.join(', ')+'. The original copy worker is still running. Keep applications stopped. Check storage and CSI events. When I/O returns the same worker can continue. Do not start another copy or force a detach.');
 if(status.waitingForMount?.length)return panel('recovery','Waiting for storage','Kubernetes is still trying to mount storage for '+status.waitingForMount.join(', ')+'. The copy worker has no write approval. K8ator waits up to 30 more minutes and rechecks the volumes and stopped apps before continuing automatically. Keep the apps stopped.');
 if(status.recheckingRawCopy?.length)return panel('recovery','Recovering the interrupted disk copy','A disk reported an input or output error while copying '+status.recheckingRawCopy.join(', ')+'. Keep the apps stopped. After Kubernetes releases both disks, the new worker must verify the entire source before rewriting the destination from the beginning. A mismatch or another error stops this run.','storageReview');
 if(status.recheckingFinalCopy?.length&&status.transferStep==='offline')return panel('recovery','Checking the interrupted one-pass copy','Storage access failed while copying '+status.recheckingFinalCopy.join(', ')+'. Keep the apps stopped. After Kubernetes releases the old mounts, a new worker checks that the source is unchanged and every byte already copied matches. If either check fails, the original claims stay in place.','storageReview');
 if(status.recheckingFinalCopy?.length)return panel('recovery','Checking the interrupted final copy','Storage access failed during the final copy of '+status.recheckingFinalCopy.join(', ')+'. Keep the apps stopped. After Kubernetes releases the old mounts, a new worker checks the source and the partial copy before continuing. If either check fails, the claims stay in place.','storageReview');
 if(status.recoveringFilesystem)return panel('recovery','Reconnecting storage','A copy worker lost access before writing. K8ator is waiting for Kubernetes to release it and will try once with a new worker. Leave the app in its current state.');
 if(status.recoveringWorker)return panel('recovery','Checking the copy on a different worker','The cluster confirmed that the previous worker is isolated and released its volumes. K8ator checks the partial copy against the source before continuing. If the app has stopped, leave it stopped until verification finishes.','storageReview');
 if(status.recoveringDevice&&status.monitoredReader&&status.deviceCheck?.state==='checking')return panel('block','Waiting for the disk to reconnect','Keep the app stopped. K8ator is waiting for Kubernetes to release the old connection. CSI must finish detaching the old volume. K8ator will then check the disk again before letting the app use it.');
 if(status.recoveringDevice)return panel('block','Waiting for storage','A disk disappeared. Kubernetes and its CSI storage driver must release the old attachment before a new Pod can try again. Keep the app stopped. K8ator cannot repair the node or storage system.');
 if(status.deviceCheck?.state==='checking')return panel('block','Checking the new disk','K8ator is reading the disk through the original claim name. Keep the app stopped until the check finishes.');
 if(status.coordinatorRetry==='active')return panel('block','Disk check failed · retry running','A replacement coordinator is running. The last disk check failed. Keep the app stopped and both disks intact until a fresh check succeeds. This page updates automatically.');
 if(status.coordinatorRetry==='waiting')return panel('block','Disk check failed · waiting for retry','The job has not finished. No replacement is confirmed running yet. Keep the app stopped. This page updates automatically.');
 if(status.coordinatorRetry==='unknown')return panel('block','Disk check failed · retry status unknown','K8ator could not confirm whether a replacement is running. Keep the app stopped and check the migration job before retrying.','storageReview');
 if(status.deviceCheck?.state==='failed')return panel('block','The disk check failed',(status.deviceCheck.reason||'Keep the app stopped.')+' Keep both disks. Ask the storage administrator to check the connection and data before retrying.','storageReview');
 if(status.preflightStopped&&status.reason)return panel('recovery','Destination check stopped this run',status.reason+' K8ator left the app running. Check the original volumes and resolve the problem before resuming.','resumeCutover');
 if(status.preflightStopped)return panel('recovery','Checks stopped before copying','K8ator has not stopped the selected apps or copied any data. Check the migration Job for the reason. Even a finished Pod can still reference a volume. Confirm the blocker is gone and the original apps and volumes still match the plan. Then choose Resume interrupted migration.','resumeCutover');
 if(status.status==='Failed')return panel('recovery','Migration needs attention','Keep both copies. If the switch began, keep the entire app stopped. Review storage and recovery before retrying.','storageReview');
 if(status.cutover){
   if(status.deviceCheck?.state==='ready'&&!status.restored&&verified){
     if(waitingForRestart())return panel('restart','Restart requested','K8ator will check the disk again before starting the app.');
     if(restart)return panel('block','Disk check passed','K8ator verified the copy and read the disk through its original claim name. Restart workloads repeats the disk check before starting the app.','restoreCutover');
     return panel('block','Disk check passed','The original claim name now points to the new disk. Start the app you stopped and check a known record before allowing normal traffic.','storageReview');
   }
   if(!verified){
     if(status.freshClient)return panel('recovery','Verification needs attention','The independent check did not confirm a match. Keep all writers stopped. Inspect both copies before retrying.','storageReview');
     return panel('verify','Storage switched. Verify before restarting','The copy finished and the original names point to the new storage. Keep apps stopped. Choose Verify data to read the data through those names.','readBack');
   }
   if(restart){
     if(waitingForRestart())return panel('restart','Restart requested','Waiting for the saved result. Leave the apps under K8ator control and do not submit another restart.');
     return panel('restart','Independent check passed','Choose '+releaseText+' to let the approved app or manager run again. Restart other apps yourself after the switch.','restoreCutover');
   }
   const parents=status.parents||[];
   if(waitingForRestart()&&restartPending(status))return panel('restart','Waiting for app readiness','The restart was accepted. This page checks automatically. Keep normal traffic paused until the app reports ready.');
   if(parents.some(p=>p.readiness?.state==='starting'))return panel('restart','App readiness unconfirmed','The last check found the app still starting. Check its health in Kubernetes before allowing traffic.');
   if(parents.some(p=>p.readiness?.state!=='ready'))return panel('restart','Storage verified. Check the app','The saved readiness report does not confirm every app is running. Check the requested replica count and app health before continuing.');
   return panel('after',parents.length?'Migration verified. App reported ready':'Storage verified. Check the app',
     'Restart any apps you stopped yourself. Open a known record, then save and reopen a test change. Check backups on the new storage. Keep the old disk for recovery. The staging name was removed automatically.','storageReview');
 }
 if(status.window==='missed')return panel('reschedule','Start window missed','Check that the app and storage are ready, then choose another local time.','timeSettings');
 if(status.canFinalize){
   if(scheduled)return panel('schedule','Online copy ready. Switch scheduled','Stop any apps or outside clients you manage before '+new Date(scheduled).toLocaleString()+' (local time). K8ator will start the switch automatically.','timeSettings');
   const stop=status.quiesce==='selected'?'K8ator will stop the selected apps. Stop all other writers yourself.':'Stop all apps and outside clients that can change this data first.';
   return panel('switch','Online copy ready. The app still uses its original storage',stop+' When ready for downtime, choose Start final sync & switch. To finish later, set a time or come back through Run history. Copy changes is optional.','finalizeWarm');
 }
 if(status.transferStep==='cancelling')return panel('cancel','Cancellation requested','Wait for the run to show Cancelled. The original volumes remain in use.');
 if(status.transferStep==='final'||status.transferStep==='switch')return panel('switch','Finishing the copy and changing storage','Keep writers stopped. Wait for Verify data. The percentage below measures copy work only.');
 if(status.scheduleKind==='offline')return panel('schedule',scheduled?'One-pass copy scheduled':'Waiting for a start time',scheduled?'K8ator will start automatically. Stop any apps or outside clients you manage before '+new Date(scheduled).toLocaleString()+' (local time).':'Set a local start time for the copy and switch.','timeSettings');
 if(status.transferStep==='offline')return panel('offline','One-pass migration in progress','Leave writers stopped while K8ator copies and switches the storage. Wait for Verify data.');
 return panel('progress',active?'Copy in progress':'Checking the next step','No action is needed yet. This page updates while open. You can return through Run history.');
}

function existingRun(){
  const status=groupStatusView;
  const owner=status?.ownership;
  const coordination=owner?`<div class="prepareBatch"><b data-guide="gitops">${esc(owner.workload)} · ${esc(owner.phase)}</b>
    <p>${esc(owner.manager||'Template management')}${owner.commit?' · Historical Git commit '+esc(owner.commit.slice(0,12)):''}</p>
    ${Object.entries(owner.changes||{}).map(([key,c])=>`<div>${esc(key)} · ${esc(c.old)} → ${esc(c.new)}</div>`).join('')}</div>`:'';
  const diskChecked=status?.deviceCheck?.state==='ready'&&status.deviceCheck.count===status.claims?.length;
  const retryDisk=status?.deviceCheck?.state==='failed'&&status.deviceCheck.stage==='restart';
  const verified=diskChecked||(status?.freshClient?.matched===true&&
    (status.kind!=='GroupStatus'||independentMatch(status.freshClient)));
  const staged=!managed||status?.canFinalize;
  const canTime=managed&&status?.scheduleKind;
  const timeText=status?.scheduledFor?new Date(status.scheduledFor).toLocaleString():'';
  const timed=canTime?`<div class="runFields" id="timeSettings" tabindex="-1"><h3>${canTime==='final'?'Final sync and cutover':'One-pass migration'}</h3>
   <p class="planHelp">${timeText?`${status.window==='missed'?'Window missed. Choose another time.':status.window==='due'?'Waiting for readiness during the start window.':'Scheduled for'} ${esc(timeText)} (local time).`:canTime==='offline'?'Set the time when the app can go offline.':'Optional. Leave the time blank to finish manually.'} A scheduled start has a 15-minute window.</p>
   <div class="inlineActions"><label class="field">Local time<input id="pendingTime" type="datetime-local" value="${esc(pendingTime)}"></label>
   <button id="scheduleStep">${timeText?'Reschedule':canTime==='offline'?'Schedule copy':'Schedule cutover'}</button>
   ${timeText?'<button id="unscheduleStep">Cancel schedule</button>':''}</div></div>`:'';
  const verify=!managed||(status?.cutover&&!status?.restored&&!verified);
  const resumeOnly=owner&&!status.parents?.length;
  const retryBusy=['waiting','active'].includes(status?.coordinatorRetry);
  const restart=!retryBusy&&(!managed||retryDisk||(status?.cutover&&verified&&((!status.restored&&status.parents?.length)||(owner&&!owner.resumed))));
  const releaseText=retryDisk?'Retry disk check and restart':resumeOnly?'Resume reconciliation':'Restart workloads';
  const recover=!retryBusy&&(!managed||(!retryDisk&&status?.status==='Failed')||(status?.status==='Running'&&canTime!=='offline'&&!status.deviceCheck)||(!status&&!!groupProblem));
  const body=status?(status.kind==='PrivateHandoffStatus'?privateHandoffPanel(status):progressPanel(status)):'';
  const hooks=Object.entries(status?.applicationHooks||{}).map(([phase,hook])=>`<p data-guide="restart">${phase==='flush'?'Application flush':'Application health'} · ${esc(hook.name)} · ${esc(hook.state)}</p>`).join('');
  const parents=(status?.parents||[]).map(p=>`<p data-guide="scale">${esc((p.kind?p.kind+'/':'')+(p.name||p.key||''))} · ${esc(p.quiesce||status.quiesce||'')}${controllerReadiness(p)}</p>`).join('');
  return `<div class="planStack"><article id="groupCard" class="card"><div class="panelhead"><div><h2 data-guide="lookup">${status||awaitingRun?'Migration details':'Find a migration'}</h2>
   <p class="planHelp">${managed?status||awaitingRun?'This is your saved run. Use Load run for an immediate update or find it later in Run history.':'Enter the namespace and run ID, or open the migration directly from Run history.':'Enter the namespace and run ID from the original request. Use a short-lived token over HTTPS or a local port forward.'}</p></div></div>
   <div class="pad runFields"><div id="runAdvice">${runMessages()}${runGuidance(status,verified,restart,releaseText)}</div>
   <div class="formrow">
   <label class="field">Namespace<input id="groupNamespace" value="${esc(groupNamespace)}"></label>
   <label class="field">Run ID<input id="groupRun" value="${esc(groupRun)}"></label>
   ${runLogin()}</div>
   <details ${groupExecutor?'open':''}><summary>Private NFS, SMB or two-node run</summary>
    <label class="field">Executor namespace<input id="groupExecutor" value="${esc(groupExecutor)}"></label></details>
   <p><button id="readGroup" class="primary">Load run</button></p>
   <div id="savedResults">${coordination}${parents}${hooks}${body}${recoveryHistory(status)}${performancePanel(status)}
    ${managed&&status&&!groupExecutor?'<div class="section"><button id="storageReview" data-check-run="0">Review storage and recovery</button><div id="reviewRunResult" aria-live="polite"></div></div>':''}</div></div></article>
   <article class="card" id="manageSaved" ${groupExecutor||!(canTime||staged||verify||restart||recover)?'hidden':''}><div class="panelhead"><div><h2>Manage this run</h2>
   <p class="planHelp">These actions apply to the run shown above. Follow the highlighted step. Use Load run if you need an update.</p></div></div>
   <div class="pad runFields">
   ${status?.groupSnapshot?`<p data-guide="groupPoint" class="planHelp">Group snapshot recorded · ${esc(status.groupSnapshot)}. Check availability in Storage and recovery.</p>`:''}
    ${status?.stoppedPods?.length?`<p data-guide="evictions" class="planHelp">Eviction requested for ${esc(status.stoppedPods.join(', '))}. Check each pod. Recreate missing pods from your saved definitions only after verification.</p>`:''}
    ${status?.snapshotDeletes?`<p class="planHelp">Snapshot deletion requests · ${esc(status.snapshotDeletes)}. Review storage and recovery for current status. Driver retention can delay removal. Keep driver finalizers intact.</p>`:''}
   ${status?.managerSetupStopped?'<p class="planHelp">This attempt stopped before K8ator could pause the app manager. The app may still be running. Check that the manager has finished applying changes and that the app, claims and storage still match the saved plan. Then resume this run. If the approved settings changed, review a new plan.</p>':''}
   ${status?.temporaryClones?`<p class="planHelp">Temporary online clones · ${esc(status.temporaryClones)}. Keep these PVCs while copying or recovering the run.</p>`:''}
   ${status?.unixNfs?'<div class="meta" data-guide="unixNfs">'+(Object.hasOwn(sharedDirections,status.unixNfs)?sharedDirections[status.unixNfs]:(status.nativeNfs4Acl?'Native NFSv4 ACLs':'Unix-only NFS')+' · '+(status.unixNfs==='both'?'between shares':status.unixNfs==='source'?'from the share':'to the share'))+' · Keep outside writers blocked through verification.</div>':''}
   ${status?.linkAware?'<div class="meta">Link preservation enabled</div>':''}
   ${timed}
   <div class="runAction" ${staged?'':'hidden'}><div><h3>Refresh staged data</h3><p class="planHelp">Copy changes while the source is still online.</p></div><button id="refreshWarm">Copy changes</button></div>
   <div class="runAction" ${staged?'':'hidden'}><div><h3>Switch claims</h3><p class="planHelp">${timeText?'This starts the switch now and replaces your scheduled time. ':''}Stop writers as planned, finish copying and connect the original names to their new storage.</p></div><button id="finalizeWarm">Start final sync &amp; switch</button></div>
   <div class="runAction" ${managed&&status?.canCancelSeed?'':'hidden'}><div><h3>Cancel this migration</h3><p class="planHelp">Keep the app on its original storage. The staged copy stays in place for inspection. Any scheduled switch is cancelled.</p></div><button id="cancelSeed" ${submitting?'disabled':''}>Cancel migration</button></div>
   <div class="runAction" ${verify?'':'hidden'}><div><h3>Verify the new volumes</h3><p class="planHelp">Use a separate reader to check the new storage through the names your app uses. Leave the app stopped.</p></div><button id="readBack" ${submitting?'disabled':''}>Verify data</button></div>
   <div class="runAction" ${restart?'':'hidden'}><div><h3>${releaseText}</h3><p class="planHelp">${resumeOnly?'Apply the approved storage change and release the manager. It can start writers according to its configuration. K8ator does not set replicas.':'Restart the apps K8ator stopped with the same number of copies as before. Then check that the app works.'}</p></div><button id="restoreCutover" ${waitingForRestart()||submitting?'disabled':''}>${releaseText}</button></div>
   <details ${recover?'':'hidden'}><summary>Recovery and schedules</summary><p class="planHelp">Resume an interrupted job using its saved plan. An active job keeps running. You can also check due schedules in this namespace.</p>
    <div class="inlineActions">${status?.partialWrite?'<p class="planHelp">A staging disk may contain a partial copy. Keep it for inspection. Cancel to keep the original bindings, then plan a new run with fresh staging.</p>':'<button id="resumeCutover">Resume interrupted migration</button>'}${status?.canCancel?'<button id="cancelManaged">Cancel and keep original claims</button>':''}<button id="reconcileSchedule">Check due schedules</button></div></details>
   </div></article></div>`;
}
function stagingExport(rows){
  const controls=rows.filter(c=>c.mode!=='Block').map(c=>
    `<label class="field">${esc(c.ns+'/'+c.name)}<select data-profile="${esc(c.uid)}">${profileOptions(profiles.get(c.uid))}</select></label>`).join('');
  const ready=rows.every(c=>c.mode==='Block'||profiles.has(c.uid));
  return `<details class="card extraPlan" id="exportDetails"><summary>Advanced · Export for the command-line worker</summary>
    <div class="pad runFields"><p class="planHelp">This JSON is for the standalone copy and sync commands. Use Save draft to reopen your plan here. For migrations already started, open Run history. Filesystems need a permissions model. Raw volumes use whole-device bytes.</p>
    <div class="formrow"><label class="field">File name<input id="jobName" value="${esc(planName)}" maxlength="63"></label>
    <label class="field">Parallel copies<input id="workers" type="number" min="1" max="32" value="${parallelism}"></label></div>
    ${controls?`<div class="inlineActions"><select id="bulkProfile" aria-label="Permissions model">${profileOptions(bulkProfile)}</select><button id="applyProfile">Set for all filesystems</button></div><div class="formrow">${controls}</div>`:''}
    <p><button id="exportPlan" ${ready?'':'disabled'}>Download JSON</button></p><p class="note" id="badPlan" hidden>Use a lowercase DNS-style file name and 1–32 parallel copies.</p></div></details>`;
}

function missingClaims(mapping){
  const used=new Set();
  const items=[];
  for(const {claim,name,sc,target} of mapping){
    const key=claim.ns+'/'+name;
    if(used.has(key))return [];
    used.add(key);
    if(target||!name)continue;
    if(!sc||!claim.capacity||!claim.accessModes?.length||
       !storageClasses.some(row=>row.name===sc)||name.length>253||
       !name.split('.').every(part=>/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$/.test(part)))return [];
    items.push({
      apiVersion:'v1',kind:'PersistentVolumeClaim',
      metadata:{name,namespace:claim.ns,annotations:{'k8ator.example/group-cutover':'opt-in'}},
      spec:{storageClassName:sc,volumeMode:claim.mode,accessModes:claim.accessModes,
            resources:{requests:{storage:claim.capacity}}}
    });
  }
  return items;
}
function batches(mapping){
 const missing=missingClaims(mapping);
 const absent=new Set(missing.map(item=>item.metadata.namespace+'/'+item.metadata.name));
 const provision=[], approvals=new Map();
 for(const {claim,target,name,sc} of mapping){
  if(absent.has(claim.ns+'/'+name))provision.push({name:claim.name,uid:claim.uid,destination:name,storageClass:sc});
  for(const pvc of [claim,target]){
   if(pvc&&!pvc.risk&&pvc.phase==='Bound'&&pvc.migrationOptIn===false)
    approvals.set(pvc.uid,{name:pvc.name,uid:pvc.uid});
  }
 }
 return {provision,approve:[...approvals.values()]};
}
 function warmPost(path, body){
  groupProblem=groupNotice=runNotice='';
  if(path!=='/api/group-warm'&&groupExecutor){groupProblem='Use the private workflow to manage this run.';livePlan();return}
  if(!body.namespace||!body.runId){groupProblem='Enter a namespace and run ID.';livePlan();return}
  if(!managed&&!callerToken){groupProblem='Enter your Kubernetes bearer token for this run.';livePlan();return}
  const token=callerToken;
  if(submitting)return;
  submitting=true;
  groupNotice=path==='/api/group-readback'?'Requesting an independent check. Keep the app stopped.':
     body.action==='finalize'?'Requesting final sync and switch…':path==='/api/group-warm'?'Submitting the migration. Keep this page open until you see the run.':'Updating your run…';
  livePlan();
  const lookup=++groupLookup;
  postJSON(path, body, token).then(async result=>{
   if(lookup!==groupLookup)return;
   if(path==='/api/group-readback'&&result.issued){
    const request={namespace:body.namespace,runId:body.runId,jobName:result.jobName,collect:true};
    groupNotice='A separate reader is checking the new storage through the original app names. Keep the app stopped…';livePlan();
    let recovering=false, mountProgress='', staggered=false;
    for(let attempt=0;attempt<(staggered?1200:recovering?300:150);attempt++){
     if(lookup!==groupLookup)return;
     result=await postJSON(path,request,token);
     if(lookup!==groupLookup)return;
     if(!result.pending)break;
     if(result.verificationMounts){
      staggered=true;
      recovering=true;
      const {ready,total}=result.verificationMounts;
      const progress=`K8ator has prepared ${ready} of ${total} read-only mounts. The independent reader mounts the remaining volumes and verifies all data and metadata. Keep the apps stopped until it finishes.`;
      if(progress!==mountProgress){mountProgress=progress;groupNotice=progress;livePlan()}
     }else if(result.recoveringFilesystem&&!recovering){
      recovering=true;
      groupNotice='The reader lost its connection or could not mount the storage. K8ator is waiting for Kubernetes to release the old connection before trying a new reader. Keep the app stopped.';
      livePlan();
     }
     await new Promise(resolve=>setTimeout(resolve,2000));
    }
    if(result.pending)throw new Error('The independent check is still pending. Keep the app stopped and check the verifier Job before trying again.');
    groupNotice=result.matched?'The independent data check matched.':'';
    groupProblem=result.matched?'':'Readback completed: verification did not match. Review the digest and metadata before restart.';
   }else{groupProblem='';if(path==='/api/group-warm'&&result.created){groupNamespace=body.namespace;groupRun=body.runId;groupExecutor='';followNewRun();groupNotice=body.notBefore?'Schedule saved. Check the local start time below.':''}else if(result.updated)groupNotice='Request accepted. Updating the saved run…'}
   if(managed&&(result.updated||path==='/api/group-readback')){
    groupStatusView=null;
    const status=await getJSON('/api/group-status?namespace='+encodeURIComponent(body.namespace)+'&runId='+encodeURIComponent(body.runId));
    if(lookup!==groupLookup)return;
    if(result.updated&&['refresh','finalize','cancel'].includes(body.action)){delete status.canFinalize;delete status.canCancelSeed}
    if(result.updated&&body.action==='finalize')status.transferStep='final';
    rememberSwitch(status);
    groupStatusView=status;
   }else if(result.claims)groupStatusView=result;
   livePlan();
  }).catch(error=>{if(lookup===groupLookup){groupNotice='';groupProblem=error.message}}).finally(()=>{submitting=false;livePlan()});
 }
 function warmSelection(){
  const selection=selectedLive();
  if(!selection.length)throw new Error('Select a source PVC.');
  const {mapping,problems}=targetsFor(selection);
  const pair=unixPair(selection,mapping);
  if(pair&&!pair.confirmed)throw Error('Confirm both NFS checks for all selected pairs before starting.');
  const restriction=pair?'':groupRestrictions(selection);
  if(restriction)throw Error(restriction);
  if(problems.length)throw Error(problems[0]);
  const members=mapping.map(({claim,target,sc})=>({
    sourceClaim:claim.name,sourceUid:claim.uid,destinationClaim:target.name,destinationUid:target.uid,
    ...(managed?{sourcePvUid:claim.pvUid,destinationPvUid:target.pvUid}:{}),
    volumeMode:claim.mode,targetStorageClass:sc,
  }));
  const scale=[];
  if(selection.length===1&&quiesce==='selected')scale.push({apiVersion:'apps/v1',kind:scaleKind,name:scaleName});
  for(const [key,{owner}] of workloadMap(selection)){
    if(selection.length===1)break;
    if(parentQuiesce.get(key)!=='selected')continue;
    const [kind,name]=owner.split('/');
    scale.push({apiVersion:'apps/v1',kind,name});
  }
  const opts=copyOptions(selection,mapping);
  if(opts.reason)throw Error(opts.reason);
  if(wantPoint&&!groupClass)throw Error('Enter a VolumeGroupSnapshotClass, or turn off the recovery snapshot.');
  const pods=standalonePods(selection);
  const evictPods=[...evictions].map(uid=>pods.get(uid));
  if(evictPods.some(p=>!p))throw Error('A selected pod disappeared or changed. Review the current writers again.');
  const limit=planLimit(selection);
  return {namespace:selection[0].ns,runId,...accessRequest(selection,mapping,opts),...(limit==='auto'?{}:{copyLimit:limit}),quiesce:(scale.length||evictPods.length)?'selected':'manual',scale,members,
    ...(evictPods.length?{evictPods}:{}),...(wantPoint?{groupSnapshotClass:groupClass}:{}),
    ...(pair?{unixNfs:pair.side,unixModeOnly:!opts.links,...(pair.native?{nativeNfs4Acl:true}:opts.links?{unixPosixAcl:true}:{}),externalWriterExclusion:'operator-asserted',stopFirst:opts.mode==='offline'}:{}),
    ...(opts.links?{linkAware:true}:{}),cloneSeed:opts.clone,...(opts.clone&&seedClass?{snapshotClass:seedClass}:{}),
    ...(opts.timed?{notBefore:futureTime(notBefore)}:{}),...(pauseManager?{pauseManager}:{})};
 }

function checkPrepared(mapping,current,ids,observed=new Map()){
  const live=new Map(current.map(c=>[c.ns+'/'+c.name,c]));
  let pending=0;
  for(const m of mapping){
    const src=live.get(m.claim.ns+'/'+m.claim.name), dst=live.get(m.claim.ns+'/'+m.name);
    if(!src||src.uid!==m.claim.uid||src.pvUid!==m.claim.pvUid||src.risk||src.phase!=='Bound')
      throw Error('Source changed during provisioning. Review '+m.claim.name+' again.');
    const uid=m.target?.uid||ids[m.name], volume=m.target?.pvUid||observed.get(m.name)?.pvUid;
    const changed=()=>{throw Error('The identity or settings of '+m.name+' changed. K8ator stopped before copying. Refresh bindings and confirm the destination before retrying.')};
    if(!dst){
      if(m.target||observed.has(m.name))changed();
      pending++;continue;
    }
    if(!uid||dst.uid!==uid||(volume&&dst.pvUid!==volume)||
       (dst.pvcClassPresent&&dst.pvcClass!==m.sc))changed();
    // Until a PV is assigned, inventory exposes the requested class only on the
    // claim. Its verified class is deliberately blank and risk mirrors Pending.
    // Wait only for this new claim. Never treat a pending object as ready.
    const waiting=!m.target&&dst.phase==='Pending'&&(!dst.risk||dst.risk==='Pending')&&
      !dst.warning&&(dst.sc===m.sc||(!dst.sc&&!dst.pv&&dst.pvcClass===m.sc));
    if(waiting){
      if(observed.get(m.name)?.bound)changed();
      observed.set(m.name,{pvUid:dst.pvUid||'',bound:false});
      pending++;continue;
    }
    if(dst.phase!=='Bound'||dst.sc!==m.sc||dst.risk||!dst.pvUid)changed();
    observed.set(m.name,{pvUid:dst.pvUid,bound:true});
  }
  return pending;
}
async function prepareBatch(action){
 if(submitting||!managed||planPage!=='review')return;
 const selected=selectedLive();
 if(!selected.length||new Set(selected.map(c=>c.ns)).size!==1)return;
 const mapping=targetsFor(selected).mapping, start=action==='start';
 const opts=copyOptions(selected,mapping);
 if(opts.reason||(start&&(!autoProvision||!opts.create||!runId||batches(mapping).approve.length||
     mapping.some(m=>m.issue&&m.issue!=='New staging PVC'))))return;
 if(start)action='provision';
 const rows=batches(mapping)[action];
 if(!rows?.length)return;
 const ns=selected[0].ns;
 const message=action==='approve'?'Allow migration of '+rows.map(row=>row.name).join(', '):'Create '+rows.length+' temporary storage claim'+(rows.length===1?'':'s');
 if(!confirm(message+' in '+ns+'? '+(start?(opts.mode==='online'?(opts.timed?'Start copying and schedule final sync.':'Start the first copy once bound. Cutover is a separate action.'):opts.timed?'Schedule the one-pass migration once bound.':'Stop selected workloads, copy and switch once bound.'):'This will not start the migration.')))return;
 const targetPage=previewRequest, originalRun=runId;
 const unchanged=()=>targetPage===previewRequest&&view==='plan'&&planPage==='review'&&originalRun===runId;
 let submitted=false;
 submitting=true;cutoverProblem='';runNotice=action==='approve'?'Saving approval. No data is moving yet.':'Creating destination storage. Copying will start after all checks pass.';livePlan();
 try{
  const reply=await postJSON('/api/prepare',{namespace:ns,action,rows});
  if(!unchanged())return;
  if(action==='provision'){
   const ids=reply.claimUids||{}, observed=new Map();
   for(const row of rows){
     if(!Object.hasOwn(ids,row.destination)||!ids[row.destination])throw Error('No identity returned for '+row.destination+'. Refresh inventory.');
     rememberStaging(row.uid,row.destination);
   }
   for(let attempt=0;attempt<40;attempt++){
    const fresh=await getJSON('/api/inventory');
    if(!unchanged())return;
    const snapshot=inventorySnapshot(fresh);
    if(snapshot.mode!==discoveryMode||(snapshot.mode&&snapshot.uids.get(ns)!==namespaceUids.get(ns))){
      await readInventory();
      throw Error('Migration access changed. Check the original and staging claims before continuing.');
    }
    const pending=checkPrepared(mapping,snapshot.claims,ids,observed);
    if(!pending){
     if(start){
       setInventoryScope(snapshot);
       const current=selectedLive(), checked=targetsFor(current);
       const next=copyOptions(current,checked.mapping);
       if(next.nfs){
         await refreshReview();
         runNotice='Storage is ready. Confirm both NFS checks before starting.';
         return;
       }
       if(current.length!==selected.length||checked.problems.length||next.reason||next.mode!==opts.mode||
          next.clone!==opts.clone||next.links!==opts.links||
          checked.mapping.some(m=>m.claim.migrationOptIn!==true||m.target?.migrationOptIn!==true))
         throw Error('Storage or approval changed. Refresh bindings and review again.');
       submitting=false;
       if(opts.mode==='online'||(opts.mode==='offline'&&next.stopFirst)){
         const body=warmSelection();
         if(opts.mode==='offline')body.stopFirst=true;
         warmPost('/api/group-warm',body);
       }else cutoverAction(opts.timed?'saveSchedule':'submitCutover');
       submitted=true;
       return;
     }
     break;
    }
    if(reply.placementWarnings?.length)break;
    runNotice='Waiting for storage for '+pending+' of '+mapping.length+' destinations. Keep this page open. Checking every two seconds…';livePlan();
    await new Promise(resolve=>setTimeout(resolve,2000));
    if(!unchanged())return;
   }
  }
  await refreshReview();
  if(planPage==='review')runNotice=(action==='approve'?'Approved ':'Created ')+reply.updated.length+' PVC'+(reply.updated.length===1?'':'s')+'. '+
    (reply.placementWarnings?.length?'Placement needs review. '+reply.placementWarnings.map(x=>x.claim+' — '+x.issue).join(' · '):
     start?'Copy has not started. Refresh bindings before you retry.':'Review the plan and use the start button to continue.');
 }catch(error){cutoverProblem=error.message;runNotice=''}
 finally{if(!start||!submitted){submitting=false;livePlan()}}
}
let bindingPollCount=0, bindingTimer;
// A newly created PVC may stay Pending during provisioning. Poll only the review that
// created this timer so navigating back to edit cannot submit the draft again.
function scheduleBindingRefresh(rows){
 if(!managed||bindingPollCount>=30||!targetsFor(rows).mapping.some(m=>m.target?.phase==='Pending'))return;
 const page=previewRequest;
 clearTimeout(bindingTimer);
 bindingTimer=setTimeout(async()=>{
   if(view!=='plan'||page!==previewRequest||submitting||planPage!=='review')return;
   bindingPollCount++;
   await refreshReview();
 },3000);
}
async function refreshReview(){
 const prev=selectedLive().map(c=>c.uid).join();
 await readInventory();
 if(view==='plan'&&planPage==='edit'&&prev&&prev===selectedLive().map(c=>c.uid).join())await requestPreview();
}


function metadataReview(plan){
  if(!plan)return '';
  const keys=items=>items?.length?items.map(k=>`<code>${esc(k)}</code>`).join(', '):'None';
  const describe=(heading,part)=>`<p><strong>${heading}</strong><br>Preserve labels · ${keys(part.labels)}
   <br>Preserve annotations · ${keys(part.annotations)}<br>Leave to storage controllers · ${keys(part.controls)}</p>`;
  return `<details class="keylist"><summary>Metadata changes</summary>
    <p>Staging PVCs keep their own identity. Application metadata transfers at cutover.</p>
    ${describe('Original PVC name',plan.finalClaim)}${describe('Destination PV',plan.targetVolume)}
    <p>Values stay private. Conflicting PV metadata stops the switch.</p></details>`;
}

function reviewPlan(rows,workloads){
  const {mapping,problems}=targetsFor(rows);
  const opts=copyOptions(rows,mapping);
  const pending=mapping.filter(m=>m.target?.phase==='Pending').length;
  const policies=new Map((planResult?.claims||[]).map(item=>[item.uid,item.metadataPlan]));
  const changes=mapping.map(({claim,name,sc,issue})=>`<tr>
    <td><strong>${esc(claim.name)}</strong><div class="meta">${esc(claim.ns)}</div>
    <div class="meta">${esc(claim.capacity)} · ${esc(claim.mode)} · ${esc(claim.access)}</div>${metadataReview(policies.get(claim.uid))}</td>
    <td>${esc(claim.sc||'No class')} → ${esc(sc||'No class')}</td>
    <td>${esc(name||'Unassigned')}</td>
    <td>${issue?`<span class="${['New staging PVC','Waiting for binding'].includes(issue)?'pill neutral':'runerror'}">${esc(issue)}</span>`:'Mapped'}</td></tr>`).join('');
  const stopped=new Set([...standalonePods(rows).values()].filter(p=>evictions.has(p.uid)).map(p=>"Pod/"+p.name));
  const stops=Array.from(workloads,([key,{owner}])=>{
    const scale=rows.length===1?quiesce==='selected'&&owner===scaleKind+'/'+scaleName:parentQuiesce.get(key)==='selected';
    return `<div><strong>${esc(key)}</strong> · ${stopped.has(owner)?'K8ator will evict this pod. Recreate it after verification.':scale?'K8ator will stop this app for the final copy':'You must stop this app before the final copy'}</div>`;
  }).join('');
  const policy=pauseManager&&managedPolicy(rows[0].ns,pauseManager);
  const automatic=!opts.nfs&&opts.create&&autoProvision?batches(mapping).provision.length:0;
  const method=(wantPoint?"Keep a group snapshot using "+groupClass+" · ":"")+(opts.mode==='online'?(opts.clone?(seedClass?'Two-stage copy using snapshots · '+seedClass:'Two-stage copy using temporary CSI clones'):'Two-stage copy'):opts.mode==='offline'?'One-pass copy':'Incompatible selection');
  const preview=planResult;

  return `<article class="card"><div class="panelhead"><div><h2>Review migration</h2>
    <p class="planHelp">${esc(method)} · ${managed&&rows.length>1?(copySharing==='manual'?'Up to '+esc(manualCopies)+' concurrent copies':'Automatic copy sharing')+' · ':''}${esc(opts.explanation)} ${opts.nfs?.native?' · Ordered NFSv4 permissions and hard links':opts.links?' · Preserve links':''} · ${rows.length} PVC${rows.length===1?'':'s'}${automatic?` · Create ${automatic} staging PVC${automatic===1?'':'s'}`:''}</p></div>
    <div class="inlineActions"><button id="refreshPrep" ${submitting?'disabled':''}>Refresh bindings</button>
    <button id="backToEdit">Edit plan</button></div></div>
    <div class="tablewrap"><table><thead><tr><th>Original PVC</th><th>StorageClass change</th><th>Staging PVC</th><th>Mapping</th></tr></thead><tbody>${changes}</tbody></table></div>
    <p class="planHelp pad" role="status" data-guide="mapping">${automatic ? (submitting?'Preparing the new storage…':'K8ator will request '+automatic+' new destination'+(automatic===1?'':'s')+' when you start. You can skip manual setup.') :
      mapping.filter(m=>m.target?.phase==='Bound'&&!m.target?.risk).length+' of '+rows.length+' destinations connected to storage.'}
      ${pending?(bindingPollCount>=30?'Still waiting. Ask your administrator to check the storage request and use Refresh bindings to try again.':'Waiting for Kubernetes to connect the new storage. Checking automatically…'):''}</p>
    <div class="pad runFields">
    ${opts.reason?'':`<div class="impact"><strong>When you start</strong><div>${opts.mode==='online'?(opts.timed?'Start copying online.':'Copy now with the app running. Later, open this run in Run history and choose Start final sync &amp; switch.'):opts.timed?'Schedule the full copy and switch.':'Copy and switch during downtime.'}${opts.timed?` <strong>${opts.mode==='online'?'Final sync':'Copy'} scheduled for ${esc(new Date(notBefore).toLocaleString())}</strong> (15-minute start window).`:''} ${mapping.some(m=>m.target)?'Copying overwrites staging data.':''}</div>
    <strong>Applications</strong><div>${stops||'No mounted pods detected.'} Keep all other writers stopped through verification.</div>
    <strong>GitOps and operators</strong><div>${policy?`Pause ${esc(policy.manager)} for ${esc(pauseManager)}. Resuming may start writers.`:'K8ator will not pause other services. Prevent them from restarting the app early.'}</div>
    <strong>After cutover</strong><div>The app keeps its storage names. Temporary names disappear and original disks stay available for recovery. Choose Verify data before restart.</div></div>`}
    ${(policy?.kind==='StatefulSet'||rows.some(c=>claimOwners(c).some(o=>o.startsWith('StatefulSet/'))))?`<p class="planHelp">${policy?.kind==='StatefulSet'?'The stopped StatefulSet will be replaced with the updated claim template.':'Check the storage class for future StatefulSet replicas before scaling out.'}</p>`:''}
    ${preview?`<details id="planPreview"><summary>Inspection details</summary>${renderMigrationPreview(preview)}</details>`:''}
    ${!opts.reason?unixChecks(opts.nfs,true):''}
    ${accessPanel(rows,mapping,opts)}
    ${verifiedIdentities()}${executionPanel(rows,problems,mapping)}${runMessages()}</div></article>`;
}
// A draft can restore mappings, never execution authority or a previously submitted Job.
// A draft preserves mappings and the identities used to review them. Never export
// credentials, an authorization decision or a reusable write permit.
function planDraft(){
 const selected=selectedLive();
 if(!selected.length||selected.length>200)throw Error('A draft needs 1–200 source claims.');
 if(selected.length===1&&destKind==='persistentVolume')throw Error('Reserve the manual PV first and select its bound claim before saving a draft.');
 const rows=targetsFor(selected).mapping.map(({claim,target,sc,name})=>{
   if(!claim.pvUid||target&&!target.pvUid)throw Error('Wait for the PVCs to bind before saving.');
   return {namespace:claim.ns,name:claim.name,uid:claim.uid,pvUid:claim.pvUid,
     storageClass:sc,staging:name,stagingUid:target?.uid||'',stagingPvUid:target?.pvUid||''};
 });
 return {format:'k8ator/draft-v1',rows,copyMode,autoProvision,copyLimit:planLimit(selected)};
}
// Validate every row against one inventory before replacing the current selection. A
// changed destination is significant even if its name still matches.
function loadDraft(draft){
 const rows=draft?.rows;
 if(draft?.format!=='k8ator/draft-v1'||!Array.isArray(rows)||!rows.length||rows.length>200)
   throw Error('Choose a file created with Save draft. Worker exports are for the command line.');
 const live=new Map(inventoryRows.map(c=>[c.ns+'/'+c.name,c]));
 const unique=new Set();
 for(const row of rows){
   if(!row||!['namespace','name','uid','pvUid','storageClass','staging','stagingUid','stagingPvUid'].every(k=>typeof row[k]==='string'&&row[k].length<=253))
     throw Error('Invalid draft mapping.');
   const src=live.get(row.namespace+'/'+row.name), dst=live.get(row.namespace+'/'+row.staging);
   if(!src||src.risk||src.phase!=='Bound'||src.uid!==row.uid||!src.pvUid||src.pvUid!==row.pvUid||unique.has(row.uid))
     throw Error('A source is missing, repeated or changed. Check '+row.name+'.');
   if(row.staging&& !row.staging.split('.').every(part=>/^[a-z0-9](?:[-a-z0-9]*[a-z0-9])?$/.test(part)))
     throw Error('Invalid staging PVC name.');
   if((dst?.uid||'')!==row.stagingUid||(dst?.pvUid||'')!==row.stagingPvUid||dst?.risk)
     throw Error('The staging claim changed. Check '+row.staging+'.');
   if(row.storageClass&&!storageClasses.some(c=>c.name===row.storageClass))
     throw Error('Target StorageClass is unavailable. Check '+row.storageClass+'.');
   unique.add(row.uid);
 }
 picked.clear();planClasses.clear();warmDestinations.clear();profiles.clear();
 for(const row of rows){
   picked.add(row.uid);planClasses.set(row.uid,row.storageClass);warmDestinations.set(row.uid,row.staging);
 }
 runId=notBefore=batchMappings=namePattern=batchClass='';blockGeometry='exact';
 selectionChangedLive();
 nfsConsent={};accessConsent={};nativeNfs4Acl=false;sharedPosix=false;linkAware=false;cloneSeed=false;seedClass='';
 copyMode=['online','offline'].includes(draft.copyMode)?draft.copyMode:'';
 autoProvision=managed&&draft.autoProvision===true;
 if(managed&&rows.length>1&&Number.isInteger(draft.copyLimit)&&draft.copyLimit>0&&draft.copyLimit<=rows.length){
   copySharing='manual';manualCopies=String(draft.copyLimit);
 }
 if(rows.length===1&&rows[0].stagingUid&&!rows[0].storageClass){
   destKind='persistentVolumeClaim';destName=rows[0].staging;destUid=rows[0].stagingUid;
 }
 planNotice='Draft opened. Review the destinations. Check application shutdown, GitOps and scheduling again. No migration has started.';
 livePlan();
}
async function openDraft(file){
 if(!file||submitting)return;
 try{
   if(file.size>512*1024)throw Error('Draft exceeds 512 KiB.');
   const draft=JSON.parse(await file.text());
   if(selectedLive().length&&!confirm('Replace the current selection and mappings with this draft?'))return;
   await readInventory();
   if(view!=='plan'||planPage!=='edit'||submitting)return;
   if(inventoryError)throw Error(inventoryError);
   loadDraft(draft);
 }catch(error){selectionWarning=error.message;livePlan()}
}
function livePlan(){
  if(browseOnly()){
    el('plan').innerHTML='<div class="heading"><h1>Migration plan</h1></div><div class="card empty"><h2 data-guide="discovery">No migration access</h2><p>'+accessInstructions()+'</p><button class="primary" data-view="inventory">Open inventory</button></div>';
    return;
  }
  const rows=planPage==='existing'?[]:selectedLive();
  if(managed&&rows.length&&rows.every(isSmbClaim)){
   el('plan').innerHTML='<div class="heading"><div><h1 data-guide="portableSmb">SMB migration</h1><p class="sub">'+esc(rows.length===1?rows[0].ns+' / '+rows[0].name:rows.length+' sources')+'</p></div><div class="inlineActions"><button data-view="inventory">Edit selection</button><button id="refreshPortable">Refresh</button></div></div>'+(rows.length>1?smbBulk(rows):'<article class="card pad">'+storageBindingPanel(rows[0])+'</article>');
   el('refreshPortable').onclick=()=>readInventory();
   return;
  }
  const bulk=rows.length>1;
  const entries=workloadMap(rows);
  const existing=planPage==='existing';
  const editing=planPage==='edit';
  const showExport=el('exportDetails')?.open;
  const header=`<div class="heading"><div><h1 data-guide="${existing?'manage':'plan'}">${existing?'Migration progress':'Migration plan'}</h1>
    <p class="sub">${existing?'Check progress or continue a saved migration.':`${rows.length} PVC${rows.length===1?'':'s'} · ${new Set(rows.map(c=>c.ns)).size} namespace${new Set(rows.map(c=>c.ns)).size===1?'':'s'} · ${entries.size} workload${entries.size===1?'':'s'}`}</p></div>
    <div class="inlineActions">${editing?`<button id="openDraft">Open draft</button><input id="draftFile" type="file" accept=".json,application/json" hidden>
    ${rows.length?'<button id="saveDraft">Save draft</button>':''}`:''}${existing?managed&&groupStatusView?.cutover?'<button data-view="inventory">View inventory</button>':'<button id="backToEdit">Back to plan</button>':'<button data-view="inventory">Edit selection</button><button id="openExisting">Existing run</button>'}</div></div>`;
  const empty=`<div class="card empty"><h2>Choose the PVCs to move</h2><p class="planHelp">Select individual claims or all claims for a workload in Inventory.</p><button class="primary" data-view="inventory">Open inventory</button></div>`;
  const suggestions=!editing?'':inventoryRows.filter(c=>!picked.has(c.uid)&&!gatedClaim(c)&&(!discoveryMode||c.ns===rows[0]?.ns)).map(c=>`<option value="${esc(c.name)}">${esc(c.ns)} · ${esc(c.sc||'No class')}</option>`).join('');
  const edit=!editing?'':rows.length?`<div class="planStack">
    <article class="card"><div class="panelhead"><div><h2>Volume destinations</h2>
    <p class="planHelp">${bulk?'Choose a target class and Apply to checked. Unchecking a row skips the bulk edit only. Use Remove to leave it out of the move. Use one namespace and up to 200 claims per plan. Choose compatible disks or shared filesystems. Check Copy method for any restrictions.':'For new storage choose StorageClass and the class your administrator approved. The cluster default may be unsuitable. Existing PVC and manual PV are for storage prepared in advance.'}</p>
    <p class="planHelp"><strong>Your application keeps its PVC name.</strong> K8ator copies into a temporary staging PVC, then switches the original name to the new volume. Leave staging names blank to use the suggestions. Choose an existing empty PVC to reuse it.</p></div></div>
    ${bulk?planToolbar():''}
    <div id="editNotice" role="status">${planNotice?`<p class="okline">${esc(planNotice)}</p>`:''}</div>
    <div id="mappingRows" class="tablewrap">${mappingTable(rows)}</div>
    <datalist id="availableClaims">${suggestions}</datalist>
    ${bulk?bulkReservation(rows):singleDestination(rows[0])}</article>
    ${methodPanel(rows)}
    ${workloadPanel(rows,entries)}
    ${additionalOptions(rows)}${verifiedIdentities()}
    <div class="reviewbar"><span>${planProblem?`<span role="alert" class="runerror">${esc(planProblem)}</span>`:'Review checks the entire selection without changing the cluster.'}</span>
    <button id="previewPlan" class="primary" ${previewPending?'disabled':''}>${previewPending?'Checking…':'Review '+rows.length+' PVC'+(bulk?'s':'')+' →'}</button></div>
    ${stagingExport(rows)}</div>`:empty;
  const warning=inventoryError||selectionWarning;
  const alert=warning&&!existing?`<p role="alert" class="note">${esc(warning)}</p>`:'';
  const page=el('plan');
  const screen=existing?'run':planPage;
  const changed=page.dataset?.screen!==screen;
  if(page.dataset)page.dataset.screen=screen;
  page.innerHTML=header+alert+(existing?existingRun():edit+(planPage==='review'&&rows.length?`<div class="planStack">${reviewPlan(rows,entries)}</div>`:''));
  if(managed&&view==='plan'){
    const advice=el('runAdvice');
    if(changed)page.scrollIntoView?.({block:'start'});
    else if(existing&&advice&&submitting&&advice.textContent)advice.scrollIntoView?.({block:'nearest'});
  }
  if(editing&&bulk)syncEdits(rows);
  if(planPage==='review'&&!submitting&&rows.length)scheduleBindingRefresh(rows);
  if(showExport&&el('exportDetails'))el('exportDetails').open=true;
  const field=el('callerToken');
  if(field)field.value=callerToken;
}
// Local calendar input can fall in a daylight-saving gap. Reject a normalized time that no
// longer matches the displayed minute before converting it to UTC.
function futureTime(value){
 const when=new Date(value);
 if(!value||!Number.isFinite(when.getTime())||when.getTime()<=Date.now())throw Error('Choose a future local time for the migration.');
 const two=n=>String(n).padStart(2,'0');
 const local=when.getFullYear()+'-'+two(when.getMonth()+1)+'-'+two(when.getDate())+'T'+two(when.getHours())+':'+two(when.getMinutes());
 if(value.slice(0,16)!==local)throw Error('This time does not exist in your local time zone.');
 return when.toISOString();
}
function previewBody(){
  const rows=selectedLive();
  if(!rows.length||rows.length>200)throw Error('Select between 1 and 200 PVCs per plan.');
  if(discoveryMode&&new Set(rows.map(c=>c.ns)).size!==1)throw Error('Choose claims from one app namespace per plan.');
  if(discoveryMode&&targetsFor(rows).mapping.some(m=>m.target?.readOnly))throw Error('Choose a destination with migration access.');
  if(evictions.size||wantPoint){
    if(!managed||destKind==='persistentVolume'||groupRestrictions(rows)||rows.some(c=>c.volumeSource?.type!=='csi'))
      throw Error('Individual shutdown and group snapshots require a managed CSI filesystem migration.');
    if(wantPoint&&(!groupClass||rows.length<2))throw Error('Choose two or more source disks and enter a group snapshot class.');
    if([...evictions].some(uid=>!standalonePods(rows).has(uid)))throw Error('A selected pod changed. Review the writers again.');
  }
  if(pauseManager){
    const selected=rows.length===1?(quiesce==='selected'?[scaleKind+'/'+scaleName]:[]):
      [...workloadMap(rows)].filter(([key])=>parentQuiesce.get(key)==='selected').map(([,x])=>x.owner);
    if(!managedPolicy(rows[0].ns,pauseManager)?.manager||selected.some(owner=>owner!==pauseManager))
      throw Error('Choose one approved manager and only its workload, or leave GitOps unchanged.');
  }
  if(rows.length>1){
    const {mapping}=targetsFor(rows);
    const targetClasses=Object.fromEntries(mapping.map(({claim,sc})=>[claim.uid,sc]));
    if(mapping.some(item=>!item.sc&&!item.target))
      throw Error('Choose a target class or enter an existing destination PVC for every row. Use Apply to checked for bulk changes.');
    return {uids:rows.map(c=>c.uid),targetStorageClass:'',targetClasses,destination:{kind:'storageClass', name:''}};
  }
  const named=destKind==='persistentVolumeClaim', manual=destKind==='persistentVolume';
  const name=destKind==='storageClass'?targetClass:destName;
  if(!name)throw Error('Choose a destination for the selected PVC.');
  if(named&&!destNamespace)destNamespace=rows[0].ns;
  if(named&&destNamespace!==rows[0].ns)throw Error('Choose a destination PVC in '+rows[0].ns+'.');
  return {targetStorageClass:destKind==='storageClass'?targetClass:'',uids:[rows[0].uid],classless:destKind!=='storageClass',
    destinationPv:manual?destName:'',destinationPvUid:manual?destUid:'',destinationPvResourceVersion:manual?destResourceVersion:'',
    destination:{kind:destKind,namespace:named?destNamespace:'',name,uid:manual?destUid:'',resourceVersion:manual?destResourceVersion:''}};
}
// Only the latest preview may change the page or display an error. The read-only reply is
// separate from submitting the approved migration.
async function requestPreview(){
  const request=++previewRequest;
  planProblem='';
  try{
    const current=selectedLive();
    planLimit(current);
    if(current.length&&timedCutover&&copyOptions(current,targetsFor(current).mapping).timed)futureTime(notBefore);
    const body=previewBody();
    const rows=selectedLive();
    if(managed)body.destinationNames=Object.fromEntries(rows.map(c=>[c.uid,destinationFor(c,rows.length>1)]));
    previewPending=true;
    livePlan();
    const result=await postJSON('/api/migration-plan',body);
    if(request!==previewRequest)return;
    if(result.writes!==false||result.progress!=null)throw Error('The server did not return a read-only preview.');
    planResult=result;
    if(managed&&!runId)runId='move-'+Date.now().toString(36);
    selectionWarning='';
    planPage='review';
  }catch(error){
    if(request!==previewRequest)return;
    planProblem=error.message;
  }
  previewPending=false;
  livePlan();
  el('plan').scrollIntoView?.({block:'start'});
}

function download(name,data){
 const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
 const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
let batchMappings='',batchPending=false,batchOpen=false;
function bulkReservation(rows){
 if(!managed||new Set(rows.map(c=>c.ns)).size!==1)return '';
 return `<details class="pad" ${batchOpen?'open':''}><summary>Reserve existing PVs for multiple claims</summary>
 <p class="planHelp">For manually provisioned storage, including volumes without CSI. Paste one row per source in this namespace. Use spaces, commas or tabs. Enter the source PVC, staging PVC, available PV, PV UID and PV resourceVersion in that order. Get the last two values from the PV metadata. Each source must be approved for migration.</p>
 <label class="field">Manual volume mappings<textarea id="manualRows" rows="5" spellcheck="false" placeholder="orders-0 orders-0-stage local-01 4f70c545-… 125934">${esc(batchMappings)}</textarea></label>
 <button id="reserveMapped" ${batchPending?'disabled':''}>${batchPending?'Checking bindings…':'Review and reserve volumes'}</button>
 <p class="planHelp">This binds volumes to staging claims. It does not copy data or stop applications. Retry with the same mappings if preparation is interrupted.</p></details>`;
}
function parseMappings(rows,text){
 const source=new Map(rows.map(c=>[c.name,c])), names=new Set(), targets=new Set();
 if(!text.trim()||new Set(rows.map(c=>c.ns)).size!==1)throw Error('Enter mappings for claims in one namespace.');
 return text.trim().split(/\r?\n/).filter(line=>line.trim()).map((line,index)=>{
   const fields=line.trim().split(/[\s,]+/);
   const [sourceClaim,destinationClaim,destinationPv,destinationPvUid,destinationPvResourceVersion]=fields;
   const item=source.get(sourceClaim);
   if(fields.length!==5||!item?.pvUid||!item.migrationOptIn||names.has(sourceClaim)||names.has(destinationClaim)||
      source.has(destinationClaim)||targets.has(destinationPv))throw Error('Check row '+(index+1)+'. Each approved source and each staging claim and volume must be unique.');
   names.add(sourceClaim);names.add(destinationClaim);targets.add(destinationPv);
   return {sourceClaim,sourceUid:item.uid,sourcePvUid:item.pvUid,destinationClaim,destinationPv,destinationPvUid,destinationPvResourceVersion};
 });
}
async function reserveMapped(){
 if(batchPending||!managed)return;
 const chosen=selectedLive(),input=batchMappings,selection=chosen.map(x=>x.uid).join();
 const changed=()=>input!==batchMappings||selectedLive().map(x=>x.uid).join()!==selection;
 batchPending=batchOpen=true;planProblem=planNotice='';
 try{
  const rows=parseMappings(chosen,input);
  const body={namespace:chosen[0].ns,runId:'reserve-mapped',rows,execute:false};
  livePlan();
  const review=await postJSON('/api/manual-pv-stage',body);
  if(changed()||review.accepted!==rows.length||!confirm('Reserve '+rows.length+' PVs in '+body.namespace+'?\n'+rows.slice(0,10).map(x=>x.destinationPv+' → '+x.destinationClaim).join('\n')+(rows.length>10?'\n… and '+(rows.length-10)+' more':'')))return;
  const result=await postJSON('/api/manual-pv-stage',{...body,execute:true});
  if(changed())return;
  for(const row of rows){
   warmDestinations.set(row.sourceUid,row.destinationClaim);planClasses.delete(row.sourceUid);
  }
  await readInventory();
  if(!changed())planNotice=result.reservations.length+' reservations accepted. Refresh Inventory to check bindings before starting a migration.';
 }catch(error){if(!changed())planProblem=error.message}
 finally{batchPending=false;livePlan()}
}

function manualSelection(){
 const source=selectedLive()[0];
 return {namespace:source?.ns||'',runId,sourceClaim:source?.name||'',sourceUid:source?.uid||'',
  destinationClaim:destinationFor(source,false),destinationPv:destName,destinationPvUid:destUid,destinationPvResourceVersion:destResourceVersion};
}
function writerSelection(){
 const target=inventoryRows.find(c=>c.ns===(destNamespace||selectedLive()[0]?.ns)&&c.name===destinationFor(selectedLive()[0],false));
 return JSON.stringify([manualSelection(),destKind,destNamespace,target?.uid,selectedReservation()?.claimUid]);
}
function selectedReservation(){
 return manualReservation?.selection===JSON.stringify(manualSelection())?manualReservation.result:null;
}
async function stageManualPv(){
 const selection=manualSelection(), signature=JSON.stringify(selection), token=callerToken, request=++manualRequest;
 cutoverProblem='';
 if(selectedLive().length!==1||(!managed&&!token)||Object.values(selection).some(value=>!value)){
  cutoverProblem='Select one source and enter the PV name, UID, resourceVersion, staging claim and run ID.';
  livePlan();return;
 }
 try{
  for(let attempt=0;attempt<30;attempt++){
   const result=await postJSON('/api/manual-pv-stage',selection,token);
   if(request!==manualRequest||token!==callerToken||destKind!=='persistentVolume'||signature!==JSON.stringify(manualSelection()))return;
   rememberStaging(selection.sourceUid,selection.destinationClaim);
   manualReservation={selection:signature,result};livePlan();
   if(result.phase==='Bound')return;
   await new Promise(resolve=>setTimeout(resolve,2000));
  }
 }catch(error){
  if(request===manualRequest&&signature===JSON.stringify(manualSelection())){manualReservation=null;cutoverProblem=error.message;livePlan()}
 }
}
function cutoverBody(){
 const source=selectedLive()[0];
 const named=destKind==='persistentVolumeClaim';
 const destination=named&&inventoryRows.find(c=>c.ns===destNamespace&&c.name===destName);
 const body={namespace:source?source.ns:'',runId,sourceClaim:source?source.name:'',destinationClaim:destinationFor(source,false),
  targetStorageClass:destKind==='persistentVolume'?(selectedReservation()?.storageClass||''):(named?(destination?.sc||''):targetClass),quiesce};
 if(source?.mode==='Block'&&externalWriterSelection===writerSelection())body.externalWriterExclusion='operator-asserted';
 if(source?.mode==='Block'&&blockGeometry==='zero-tail')body.blockGeometry=blockGeometry;
 if(pauseManager)body.pauseManager=pauseManager;
 if(quiesce==='selected')body.scale=[{apiVersion:'apps/v1',kind:scaleKind,name:scaleName}];
 return body;
}
function cutoverAction(id){
 cutoverProblem='';
 const source=selectedLive()[0];
 if(!managed&&!callerToken){cutoverProblem='Enter your Kubernetes bearer token for this run.';livePlan();return}
 const savedAction=['restoreCutover','resumeCutover','cancelManaged','reconcileSchedule'].includes(id);
 if(savedAction&&groupExecutor){cutoverProblem='Use the private workflow to manage this run.';livePlan();return}
 if(savedAction){
  const ns=groupNamespace, savedId=groupRun;
  const schedule=id==='reconcileSchedule';
  if(!ns||(!schedule&&!savedId)){cutoverProblem=schedule?'Enter the schedule namespace.':'Enter the namespace and run ID.';livePlan();return}
  if(submitting)return;
  const request=++groupLookup;
  if(id==='restoreCutover'&&waitingForRestart())return;
  if(id==='cancelManaged'&&!confirm('Cancel this interrupted run? K8ator will verify both bindings, restore any replica counts it changed and release any manager it paused. Partial copies will stay on the staging claims. Inspect them before reuse.'))return;
  const path=id==='cancelManaged'?'/api/cutover-cancel':schedule?'/api/schedule/reconcile':id==='resumeCutover'?'/api/cutover-resume':'/api/cutover-restore';
  groupProblem=groupNotice=runNotice='';
  submitting=true;
  if(id==='restoreCutover'){runNotice='Requesting restart or reconciliation…';livePlan()}
  postJSON(path,schedule?{namespace:ns}:{namespace:ns,runId:savedId},callerToken).then(()=>{
    if(request!==groupLookup)return;
    if(managed&&!schedule){
      if(id==='restoreCutover')restoring.set(ns+'/'+savedId,Date.now()+120000);
      followNewRun();
    }
    runNotice=schedule?'Checked schedules in '+ns+'.':id==='restoreCutover'?'Restart or reconciliation requested. Checking the saved result…':'Request accepted for '+ns+'/'+savedId+'.';
  }).catch(error=>{if(request===groupLookup){cutoverProblem=error.message;runNotice=''}})
    .finally(()=>{submitting=false;livePlan()});
  return;
 }
 const body=cutoverBody();
 const named=destKind==='persistentVolumeClaim';
 if(selectedLive().length!==1||!runId||!body.destinationClaim||
    !(named?destNamespace===source.ns:(destKind==='persistentVolume'?selectedReservation()?.phase==='Bound':destKind==='storageClass'&&targetClass))){
  cutoverProblem='Select one source and a destination claim in the same namespace, and enter a run id.';livePlan();return;
 }
 const destination=inventoryRows.find(c=>c.ns===source.ns&&c.name===body.destinationClaim);
 const schedule=id==='saveSchedule';
 const when=schedule&&new Date(notBefore);
 if(schedule&&(!notBefore||Number.isNaN(when.getTime()))){cutoverProblem='Choose a valid not-before time.';livePlan();return}
 const manual=destKind==='persistentVolume'?selectedReservation():null;
 const fingerprint=JSON.stringify([body,source.uid,named?destUid:'',destination?.uid||'',manual?.pvUid,manual?.claimUid]);
 const token=callerToken;
 async function submit(){
  // In controller mode the server rechecks the reviewed PVC/PV UIDs before
  // probing. Avoid mounting each volume twice for an immediate submission.
  if(managed&&id!=='checkEligibility'){
   const target=manual?{uid:manual.claimUid,pvUid:manual.pvUid,pv:manual.pv}:destination;
   if(!schedule&&!manual&&source.mode==='Block'){
     const rows=selectedLive(),mapping=targetsFor(rows).mapping;
     Object.assign(body,accessRequest(rows,mapping,copyOptions(rows,mapping)));
   }
   if(!source?.pvUid||!target?.pvUid||!target?.uid)throw Error('Refresh inventory to check both bindings before continuing.');
   body.expected={source:{claimUid:source.uid,pvUid:source.pvUid},destination:{claimUid:target.uid,pvUid:target.pvUid}};
   if(schedule){
    body.sourcePv=source.pv;body.destinationPv=target.pv;
    return postJSON('/api/schedule',{namespace:body.namespace,runId:body.runId,mode:'cutover',notBefore:when.toISOString(),windowSeconds:900,request:body});
   }
   return postJSON('/api/cutover',body);
  }
  let proof=cutoverProof?.fingerprint===fingerprint?cutoverProof.result:null;
  if(!proof||id==='checkEligibility'){
   proof=await postJSON('/api/cutover-eligibility',body,token);
   const ids=proof.identities;
   if(!proof.eligible||!ids?.source?.pvUid||!ids.destination?.pvUid||!ids.destination.uid||
      ids.source.uid!==source.uid||ids.source.name!==body.sourceClaim||ids.destination.name!==body.destinationClaim||
      !ids.source.pv||!ids.destination.pv||(destination&&destination.uid!==ids.destination.uid)||
      (manual&&(ids.destination.uid!==manual.claimUid||ids.destination.pvUid!==manual.pvUid))||
      (named&&destUid&&destUid!==ids.destination.uid))throw Error('The selected claims changed or could not be verified. Refresh inventory and check the selection.');
   const current=selectedLive();
   if(callerToken!==token||current.length!==1||current[0].uid!==source.uid||
      JSON.stringify(cutoverBody())!==JSON.stringify(body))throw Error('The cutover selection changed during eligibility checks.');
   cutoverProof={fingerprint,result:proof};
  }
  if(id==='checkEligibility')return proof;
  const ids=proof.identities;
  body.expected={source:{claimUid:ids.source.uid,pvUid:ids.source.pvUid},destination:{claimUid:ids.destination.uid,pvUid:ids.destination.pvUid}};
  if(schedule){
   body.sourcePv=ids.source.pv;body.destinationPv=ids.destination.pv;
   return postJSON('/api/schedule',{namespace:body.namespace,runId:body.runId,mode:'cutover',notBefore:when.toISOString(),windowSeconds:900,request:body},token);
  }
  return postJSON('/api/cutover',body,token);
 }
 if(submitting)return;
 submitting=true;
 livePlan();
 submit().then(result=>{
   if(token!==callerToken||runId!==body.runId)return;
   cutoverResult=result;
   planPage='review';
   if(id==='checkEligibility'){
     runNotice=result.qualification?.[0]?.probe?.inspection==='isolated-clone'?
       'Volume checks passed using a temporary copy. The app stayed online and the copy was removed. Review the original volumes before cutover.':
       'Volume checks passed. Review the identities before starting.';
   }else{
     groupNamespace=body.namespace; groupRun=body.runId; groupExecutor='';
     if(managed&&!schedule)followNewRun();
     else{planPage='existing'; groupStatusView=null;awaitingRun=false}
     runNotice=schedule?'Migration scheduled. Check Run history for its start time.':managed?'':'Migration submitted. Load this run to see progress.';
   }
 }).catch(error=>{cutoverProof=null;cutoverProblem=error.message})
   .finally(()=>{submitting=false;livePlan()});
}
document.addEventListener('click',e=>{
 const b=e.target.closest('button');if(!b)return;
 if(b.dataset.view){liveView(b.dataset.view);return}
 if(b.dataset.prepare){prepareBatch(b.dataset.prepare);return}
 if(b.id==='excludeNetwork'){
   for(const c of selectedLive())if(networkClaim(c))picked.delete(c.uid);
   selectionChangedLive();return;
 }
 if(b.id==='openDraft'){el('draftFile').click();return}
 if(b.id==='saveDraft'){
   try{download('k8ator-draft.json',planDraft())}catch(error){selectionWarning=error.message;livePlan()}
   return;
 }
 if(b.id==='refreshPrep'){bindingPollCount=0;refreshReview();return}
 if(b.id==='allStandalone'){for(const uid of standalonePods(selectedLive()).keys())evictions.add(uid);invalidatePlan();livePlan();return}
 if(b.id==='clearPicks'){picked.clear();selectionChangedLive();return}
 if(b.id==='findRun'){showSaved(watched.length===1?watched[0]:'','');return}
  if(b.id==='refreshHistory'){if(browseOnly())readInventory();else refreshHistory();return}
 if(b.dataset.openRun){showSaved(b.dataset.ns,b.dataset.openRun);return}
 if(b.dataset.cancelRun){cancelPlanned(b);return}
 if(b.id==='viewSelected'){liveView('plan');return}
 if(b.dataset.workload){
  for(const claim of workloadClaims(b.dataset.workloadNs,b.dataset.workload))picked.add(claim.uid);
  selectionChangedLive();return;
 }
 if(b.dataset.uid){
  selectedUID=b.dataset.uid;liveRows();inspector();
  if(typeof matchMedia==='function'&&matchMedia('(max-width:850px)').matches)el('liveDetails').scrollIntoView({block:'start'});
  return;
 }
 if(b.dataset.pass){selectedPass=b.dataset.pass;liveHistory();return}
 if(b.id==='reloadInventory'){readInventory();return}
 if(planClick(b))return;
 if(b.id==='previewPlan'){requestPreview();return}
 if(b.id==='exportPlan'){
  if(!/^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/.test(planName)||!Number.isInteger(parallelism)||parallelism<1||parallelism>32){el('badPlan').hidden=false;return}
  const rows=selectedLive().map(c=>({namespace:c.ns,name:c.name,sourceUID:c.uid,sourcePV:c.pv,mode:c.mode,...(c.mode==='Filesystem'?{fidelity:profiles.get(c.uid)}:{}),source:'/sources/'+c.ns+'/'+c.name}));
  download(planName+'.json',{name:planName,parallelism,claims:rows});return
 }
 if(b.id==='startWarm'||b.id==='startOffline'){
  let body;
  try{body=warmSelection()}catch(error){groupProblem=error.message;livePlan();return}
  if(b.id==='startOffline')body.stopFirst=true;
  warmPost('/api/group-warm', body);return}
 if(b.id==='scheduleStep'||b.id==='unscheduleStep'){
   const cancel=b.id==='unscheduleStep';
   const request={namespace:groupNamespace,runId:groupRun,action:cancel?'unschedule':'schedule'};
   try{if(!cancel)request.notBefore=futureTime(pendingTime)}
   catch(error){groupProblem=error.message;livePlan();return}
   const effect=groupStatusView?.scheduleKind==='offline'?' This cancels the pending one-pass migration.':' The online copy stays in place. Finish manually or set a new time.';
   if(!confirm((cancel?'Cancel the pending schedule for ':'Set the start window for ')+groupNamespace+'/'+groupRun+(cancel?'?'+effect:' to '+new Date(pendingTime).toLocaleString()+'?')))return;
   pendingTime='';
   warmPost('/api/group-control',request);return;
 }
 if(b.id==='cancelSeed'){
  if(!managed||!groupStatusView?.canCancelSeed||!confirm('Cancel '+groupNamespace+'/'+groupRun+' and keep the app on the original volumes? This also cancels any scheduled switch.'))return;
  warmPost('/api/group-control', {namespace:groupNamespace, runId:groupRun, action:'cancel'});return}
 if(b.id==='refreshWarm'){warmPost('/api/group-control', {namespace:groupNamespace, runId:groupRun, action:'refresh'});return}
 if(b.id==='finalizeWarm'){
  const early=groupStatusView?.scheduledFor?'This replaces the scheduled time. ':'';
  if(managed&&!confirm(early+'Finish copying and switch storage now for '+groupNamespace+'/'+groupRun+'? Stop manual writers before continuing.'))return;
  warmPost('/api/group-control', {namespace:groupNamespace, runId:groupRun, action:'finalize'});return}
 if(b.id==='readBack'){warmPost('/api/group-readback', {namespace:groupNamespace, runId:groupRun});return}
 if(b.id==='reviewLeftovers'){
  const result=el('leftovers');result.textContent='Checking managed namespaces…';b.disabled=true;
  const targets=discoveryMode?[...new Set(inventoryRows.filter(c=>!c.readOnly).map(c=>c.ns))]:watched;
  Promise.all(targets.map(namespace=>postJSON('/api/untracked',{namespace}))).then(rows=>{
    const items=rows.flatMap(x=>x.items);
    result.innerHTML=items.length?'<div class="note">Marked storage without a matching plan or journal. Check ownership and usage before retiring any claim.</div>'+items.map(x=>'<p>'+esc(x.namespace+'/'+x.name)+' · '+esc(x.kind)+'</p>').join(''):'<p class="okline">No untracked K8ator claims found in the managed namespaces.</p>';
  }).catch(e=>{result.textContent=e.message}).finally(()=>{b.disabled=false});return
 }
 if(b.id==='planReturn'){planReturn(b);return}
 if(b.dataset.checkRun!==undefined){
  const result=el('reviewRunResult'),lookup=groupLookup;
  if(!result||!groupStatusView||groupStatusView.namespace!==groupNamespace||groupStatusView.runId!==groupRun)return;
  b.disabled=true;result.textContent='Checking PVC and PV identities…';
  postJSON('/api/group-review',{namespace:groupNamespace,runId:groupRun,offset:Number(b.dataset.checkRun)})
   .then(r=>{if(lookup===groupLookup)result.innerHTML=storageReviewPanel(r)})
   .catch(e=>{result.textContent=e.message}).finally(()=>{b.disabled=false});return
 }
 if(b.id==='readGroup'){
  if(!groupNamespace||!groupRun||groupNamespace.includes('/')||groupRun.includes('/')){groupProblem='Name the namespace and run.';groupStatusView=null;livePlan();return}
  if(submitting)return;
  const lookup=++groupLookup;
  readingRun=true;
  groupNotice=runNotice=cutoverProblem='';
  consoleFetch('/api/group-status?namespace='+encodeURIComponent(groupNamespace)+'&runId='+encodeURIComponent(groupRun)+(groupExecutor?'&executorNamespace='+encodeURIComponent(groupExecutor):''),{cache:'no-store',headers:!managed&&callerToken?{Authorization:'Bearer '+callerToken}:{}}).then(async response=>{
   const payload=await response.json().catch(()=>null);
   if(lookup!==groupLookup)return;
   if(response.status===404&&awaitingRun&&Date.now()<pendingFirstRead)return;
   if(!response.ok)throw Error((payload&&payload.error)||('HTTP '+response.status));
   if(restoring.has(runKey())&&(!restartPending(payload)||['Failed','Cancelled'].includes(payload.status)||!waitingForRestart())){
     if(!payload.restored)groupNotice='Restart is unconfirmed. Check the app and reload this run before retrying.';
     restoring.delete(runKey());
   }
   rememberSwitch(payload);
   groupStatusView=payload;groupProblem='';awaitingRun=false;livePlan();
  }).catch(error=>{if(lookup===groupLookup){
    awaitingRun=false;groupStatusView=null;
    groupProblem=error.message+' Check the namespace and run ID, then choose Load run. Do not start another migration while the result is unknown.';
    livePlan();
  }}).finally(()=>{readingRun=false});
  return;
 }
 if(b.id==='reserveMapped'){reserveMapped();return}
 if(b.id==='stageManualPv'){stageManualPv();return}
 if(b.id==='cancelManaged'||b.id==='checkEligibility'||b.id==='submitCutover'||b.id==='resumeCutover'||b.id==='restoreCutover'||b.id==='saveSchedule'||b.id==='reconcileSchedule'){cutoverAction(b.id);return}
 if(b.id==='exportLive'){
  download('k8ator-pvc-inventory.json',filteredClaims().map(({ns,...claim})=>({namespace:ns,...claim})));
 }
});
function selectionChangedLive(nextPage='edit'){
  selectionWarning='';bindingPollCount=0;awaitingRun=false;pendingTime='';
  planPage=nextPage;
  if(managed)runId='';
  copySharing='auto';manualCopies='';
  invalidatePlan();
  planMode=planFilter='';
  excludedEdits.clear();
  parentQuiesce.clear();
  evictions.clear();wantPoint=false;groupClass='';
  quiesce='manual';pauseManager='';linkAware=false;cloneSeed=false;seedClass='';copyMode='';autoProvision=managed;notBefore='';timedCutover=false;
  scaleName='';scaleKind='Deployment';
  manualReservation=null;
  externalWriterSelection='';nfsConsent={};accessConsent={};nativeNfs4Acl=false;sharedPosix=false;
  const rows=selectedLive();
  if(rows.length===1){
    const row=rows[0];
    destKind='storageClass';
    targetClass=planClasses.get(row.uid)||'';
    destClaim=warmDestinations.get(row.uid)||'';
    destNamespace=row.ns;
    destName=destUid=destResourceVersion='';
  }
  if(view==='inventory')liveRows();
  else livePlan();
}
function refreshEditTable(){
  const rows=selectedLive();
  el('mappingRows').innerHTML=mappingTable(rows);
  syncEdits(rows);
}
function planClick(b){
  switch(b.id){
    case 'editAll':
      for(const c of editRows(selectedLive())){
        if(b.checked)excludedEdits.delete(c.uid);
        else excludedEdits.add(c.uid);
      }
      refreshEditTable();
      return true;
    case 'backToEdit':
      awaitingRun=false;pendingTime='';
      invalidatePlan();
      planPage='edit';
      break;
    case 'openExisting':
      awaitingRun=false;pendingTime='';
      groupNamespace=groupNamespace||selectedLive()[0]?.ns||'';
      groupRun=groupRun||runId;
      planPage='existing';
      previewRequest++;
      previewPending=false;
      break;
    case 'exportDestinations': {
      const mapping=targetsFor(selectedLive()).mapping, items=missingClaims(mapping);
      if(items.length)for(const m of mapping)if(!m.target)rememberStaging(m.claim.uid,m.name);
      if(items.length)download('destination-pvcs.json',{apiVersion:'v1',kind:'List',items});
      return true;
    }
    case 'refreshDestinations':
      readInventory();
      return true;
    case 'applyDestinations':
      applyDestinations();
      return true;
    case 'clearFilter':
      planFilter=planMode='';
      break;
    case 'scaleAll':
    case 'manualAll':
      invalidatePlan();
      for(const [key,entry] of workloadMap(selectedLive())){
        if(canScaleOwner(entry.ns,entry.owner))parentQuiesce.set(key,b.id==='scaleAll'?'selected':'manual');
      }
      break;
    case 'applyProfile':
      for(const c of selectedLive()){
        if(c.mode==='Block')continue;
        if(bulkProfile)profiles.set(c.uid,bulkProfile);
        else profiles.delete(c.uid);
      }
      break;
    default:
      if(!b.dataset.removePvc)return false;
      picked.delete(b.dataset.removePvc);
      selectionChangedLive();
      return true;
  }
  livePlan();
  return true;
}
function clearProof(){
  cutoverProof=cutoverResult=null;
  cutoverProblem=runNotice='';
  for(const name of ['submitCutover','saveSchedule']){
    const button=el(name);
    if(button&&!managed)button.disabled=true;
  }
}
document.addEventListener('input',e=>{
  const t=e.target;
  if(t.dataset?.warmDest){
    warmDestinations.set(t.dataset.warmDest,t.value);
    destinationChanged();
  }
  switch(t.id){
    case 'manualRows': batchMappings=t.value;batchOpen=true;break;
    case 'liveSearch': search=t.value;liveRows();break;
    case 'planFilter': planFilter=t.value;refreshEditTable();break;
    case 'batchPattern': namePattern=t.value;break;
    case 'jobName': planName=t.value;break;
    case 'manualCopies': manualCopies=t.value;invalidatePlan();break;
    case 'workers': parallelism=Number(t.value);break;
    case 'destNamespace': destNamespace=t.value.trim();destinationChanged();break;
    case 'destName': destName=t.value.trim();destinationChanged();break;
    case 'destClaim':
      destClaim=t.value.trim();
      if(selectedLive().length===1)warmDestinations.set(selectedLive()[0].uid,destClaim);
      destinationChanged();break;
    case 'destUid': destUid=t.value.trim();invalidatePlan();break;
    case 'destResourceVersion': destResourceVersion=t.value.trim();invalidatePlan();break;
    case 'scaleName': scaleName=t.value.trim();invalidatePlan();break;
    case 'runId': runId=t.value.trim();clearProof();break;
    case 'notBefore': notBefore=t.value;break;
    case 'pendingTime': pendingTime=t.value;break;
    case 'blockGeometry': blockGeometry=t.value;clearProof();break;
    case 'externalWritersStopped': externalWriterSelection=t.checked?writerSelection():'';clearProof();break;
    case 'callerToken': callerToken=t.value.trim();clearProof();break;
    case 'groupNamespace': groupNamespace=t.value.trim();break;
    case 'groupRun': groupRun=t.value.trim();break;
    case 'groupExecutor': groupExecutor=t.value.trim();break;
  }
  if(['groupRun','groupNamespace','groupExecutor','callerToken'].includes(t.id)){
    groupLookup++;
    awaitingRun=false;
    groupStatusView=null;
    groupNotice=groupProblem=cutoverProblem=runNotice='';
    const manage=el('manageSaved');
    if(manage)manage.hidden=managed||!!groupExecutor;
    const advice=el('runAdvice');
    if(advice)advice.hidden=true;
    const panel=el('savedResults');
    if(panel)panel.hidden=true;
  }
});
document.addEventListener('change',e=>{
  const t=e.target;
  const data=t.dataset||{};
  if(['raw','gid','inventory','scratch','owners'].includes(data.runAccess)){
    const rows=selectedLive(),mapping=targetsFor(rows).mapping;
    const key=accessKey(rows,mapping,copyOptions(rows,mapping));
    if(key&&!submitting){
      if(accessConsent.key!==key)accessConsent={key};
      accessConsent[data.runAccess]=t.type==='checkbox'?t.checked:t.value;
      if(data.runAccess==='raw'){delete accessConsent.gid;livePlan()}
    }
    return;
  }
  if(t.id==='draftFile'){openDraft(t.files?.[0]);return}
  if(t.id==='selectableOnly'){selectableOnly=t.checked;liveRows();return}
  if(t.id==='liveClass'){storageFilter=t.value;liveRows();return}
  if(t.id==='liveScope'){namespace=t.value;liveRows();return}
  if(t.id==='liveMode'){volumeMode=t.value;liveRows();return}
  if(t.id==='editAll'){planClick(t);return}
  if(data.editUid){
    if(t.checked)excludedEdits.delete(data.editUid);
    else excludedEdits.add(data.editUid);
    syncEdits(selectedLive());return;
  }
  if(data.pick||t.id==='pickVisible'){
    if(t.disabled)return;
    const ids=filteredClaims().filter(c=>!gatedClaim(c)&&(!data.pick||c.uid===data.pick)).map(c=>c.uid);
    for(const uid of ids){
      if(t.checked)picked.add(uid);
      else picked.delete(uid);
    }
    selectionChangedLive();return;
  }
  if(t.id==='planMode'){planMode=t.value;refreshEditTable();return}
  if(t.id==='batchClass'){batchClass=t.value;return}
  if(t.id==='bulkProfile'){bulkProfile=t.value;return}
  if(data.rowClass){planClasses.set(data.rowClass,t.value);destinationChanged();return}
  if(['permissions','writers'].includes(data.nfsCheck)){
    const rows=selectedLive(),pair=unixPair(rows,targetsFor(rows).mapping);
    if(!submitting&&pair?.key)nfsConsent[data.nfsCheck]=t.checked?pair.key:'';
    livePlan();return
  }
  if(t.id==='targetClass'){
    targetClass=t.value;
    if(selectedLive().length===1)planClasses.set(selectedLive()[0].uid,targetClass);
    invalidatePlan(true);livePlan();return;
  }
  if(t.id==='destKind'){destKind=t.value;linkAware=false;cloneSeed=false;seedClass='';copyMode='';timedCutover=false;destNamespace=selectedLive()[0]?.ns||'';destName=destUid=destResourceVersion='';invalidatePlan(true);livePlan();return}
  if(t.id==='scaleTarget'){
    [scaleKind,scaleName]=t.value.split('/');invalidatePlan();livePlan();return;
  }
  if(t.id==='copySharing'){
    copySharing=t.value;
    el('copyCountField').hidden=copySharing!=='manual';
    invalidatePlan();return;
  }
  if(t.id==='scheduleCutover'){timedCutover=t.checked;invalidatePlan();livePlan();return}
  if(t.id==='autoProvision'){autoProvision=t.checked;invalidatePlan();livePlan();return}
  if(t.id==='sharedPosix'){sharedPosix=t.checked;nativeNfs4Acl=false;linkAware=false;nfsConsent={};invalidatePlan();livePlan();return}
  if(t.id==='nativeNfs4Acl'){nativeNfs4Acl=t.checked;linkAware=false;nfsConsent={};invalidatePlan();livePlan();return}
  if(t.id==='linkAware'){linkAware=t.checked;invalidatePlan();livePlan();return}
  if(data.evict){t.checked?evictions.add(data.evict):evictions.delete(data.evict);invalidatePlan();return}
  if(t.id==='wantPoint'){wantPoint=t.checked;groupClass='';invalidatePlan();livePlan();return}
  if(t.id==='groupClass'){groupClass=t.value.trim();invalidatePlan();return}
  if(t.id==='seedClass'){seedClass=t.value.trim();invalidatePlan();return}
  if(t.id==='cloneSeed'){cloneSeed=t.checked;seedClass='';invalidatePlan();livePlan();return}
  if(t.name==='copyMode'&&t.checked){cloneSeed=false;seedClass='';copyMode=t.value;invalidatePlan();livePlan();return}
  if(t.id==='suspendGitOps'){
    const ns=selectedLive()[0]?.ns;
    const policy=controllerState?.workloads?.find(p=>p.namespace===ns&&p.manager);
    pauseManager=t.checked&&policy?policy.kind+'/'+policy.name:'';
    invalidatePlan();livePlan();return;
  }
  if(t.id==='pauseManager'){pauseManager=t.value;invalidatePlan();livePlan();return}
  if(t.id==='quiesce'){
    quiesce=t.checked?'selected':'manual';
    const c=selectedLive()[0];
    const owner=claimOwners(c).find(o=>canScaleOwner(c.ns,o));
    if(owner)[scaleKind,scaleName]=owner.split('/');
    invalidatePlan();livePlan();return;
  }
  if(data.parentQuiesce){
    parentQuiesce.set(data.parentQuiesce,t.value);
    invalidatePlan();return;
  }
  if(data.profile){
    if(t.value)profiles.set(data.profile,t.value);
    else profiles.delete(data.profile);
    el('exportPlan').disabled=!selectedLive().every(c=>c.mode==='Block'||profiles.has(c.uid));
  }
});

let consoleSession='',consoleUser='';
const loginNamespace=document.body.dataset.signin;
// Keep the short-lived console session in memory. After a 401 reload into sign-in without
// replaying the failed operation.
async function consoleFetch(path,options={}){
 if(discoveryMode&&path.startsWith('/api/group-status?')){
   const ns=new URL(path,location.origin).searchParams.get('namespace');
   options.headers={...options.headers,'X-K8ator-Namespace-Uid':namespaceIdentity(ns)};
 }
 if(consoleSession)options.headers={...options.headers,'X-K8ator-Session':consoleSession};
 const response=await fetch(path,options);
 if(response.status===401&&consoleSession){consoleSession='';location.reload()}
 return response;
}
function startConsole(){
 document.querySelector('nav [data-view="plan"]').hidden=false;
 liveView('inventory');readInventory();poll();
}
function signIn(){
 const nav=document.querySelector('nav');
 nav.hidden=true;
 document.querySelector('.env').textContent='Local connection';
 el('inventory').innerHTML=`<article class="card pad" style="max-width:600px;margin:7vh auto">
 <div class="eyebrow">Kubernetes access</div><h1>Sign in to k8ator</h1>
 <p>Use your Kubernetes account to request a short-lived token. Replace USER with your console login.</p>
 <pre style="white-space:pre-wrap;word-break:break-word">kubectl -n ${esc(loginNamespace)} create token k8ator-login-USER --audience=k8ator-console.${esc(loginNamespace)} --duration=30m</pre>
 <form id="signinForm" autocomplete="off"><label class="field">Console token
 <input type="password" id="signinToken" required autocomplete="off" spellcheck="false"></label>
 <p role="alert" id="signinError"></p><button class="primary" type="submit">Sign in</button></form>
 <p class="planHelp">Access lasts up to 30 minutes with this command. Closing or reloading the tab clears the session. Migrations keep running.</p></article>`;
 el('signinForm').addEventListener('submit',async e=>{
  e.preventDefault();const input=el('signinToken'), token=input.value.trim();
  if(!token||input.disabled)return;
  input.value='';input.disabled=true;
  try{
   const login=await postJSON('/api/login',{token});
   consoleSession=login.session;consoleUser=login.user;
   const logout=document.createElement('button');
   logout.className='signOut';
   logout.textContent='Sign out · '+consoleUser;
   logout.title='Access expires '+new Date(login.expires*1000).toLocaleTimeString();
   logout.onclick=async()=>{try{await postJSON('/api/logout',{})}finally{consoleSession='';location.reload()}};
   document.querySelector('.mast .top').append(logout);
   setTimeout(()=>location.reload(),Math.max(1000,login.expires*1000-Date.now()));
   nav.hidden=false;startConsole();
  }catch(error){input.disabled=false;el('signinError').textContent=error.message;input.focus()}
 });
}
if(managed&&loginNamespace)signIn();else startConsole();
