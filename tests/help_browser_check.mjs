// Optional browser regression. Run with NODE_PATH pointing at playwright-core.
// Intercept every request. No cluster, credentials or real mutations are used.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
const {chromium} = createRequire(import.meta.url)('playwright-core');
const read = file => readFileSync(new URL('../'+file,import.meta.url),'utf8');
const browser = await chromium.launch({executablePath:process.env.CHROME_PATH});
const page = await browser.newPage({viewport:{width:1440,height:960}});
page.setDefaultTimeout(3800);
const exceptions = [], posts = [], seen = new Set();
let views = 0, clicks = 0, runtime = 'managed', phase = 'staged';
page.on('pageerror',e => { console.error(e); exceptions.push(String(e)); });
let reviewedUid='orders';
const driver='example.csi';
const claim=(name,type='csi',mode='Filesystem',app=false)=>({
  name, uid:name, pvUid:'volume-'+name, ns:'shop', pv:'pv-'+name, sc:type==='csi'?'standard':'',
  mode, access:'RWO', accessModes:['ReadWriteOnce'], capacity:'2Gi', request:'2Gi', phase:'Bound',
  volumeSource:{type,driver:type==='smb'?'shared.example':driver,fsType:type==='smb'?'cifs':'ext4',path:'/var/lib/k8ator-local/data'},
  labels:[['app','store']],annotations:[],driver,reclaim:'Delete', migrationOptIn:true,
  consumers:app?[{pod:'worker-'+name,podUID:'pod-'+name,owner:'Pod/worker-'+name,phase:'Running'}]:[],
  pods:app?[['orders-0','Deployment/orders','worker','ReplicaSet/orders','/data']]:[]
});
const claims=[claim('orders','csi','Filesystem',true),claim('logs','csi','Filesystem',true),
  claim('ledger','iscsi','Block'),claim('media','nfs'),claim('media-new','nfs'),
  claim('windows','smb'),claim('windows-new','smb'),claim('archive','smb'),claim('archive-new','smb'),
  claim('local','local'),claim('local-new','local'),
  claim('raw','local','Block'),claim('raw-new','local','Block')];
const smbPair=(source,deployment)=>({
  namespace:'shop',runId:source+'-move',profile:'Portable SMB',kubernetesOnly:true,twoStage:true,canCoordinate:true,
  id:'approved-'+source,step:'stage',status:'Ready',source,sourceUid:source,destination:source+'-new',
  destinationUid:source+'-new',deployment
});
const status={kind:'GroupStatus',namespace:'shop',runId:'orders-1',stage:'Staged',status:'Staged',canFinalize:true,
  scheduleKind:'final',claims:[{name:'orders',namespace:'shop',done:1024,total:1024,phase:'Verified'}],
  performance:{seconds:10,logicalBytes:1024,ceiling:3,peak:2,bytesPerSecond:100,remainingSeconds:3,
    copyShare:{slots:1,plans:2,reason:'Sharing capacity with other plans'},
    limit:2,finished:true,copyPressure:{reason:'Slow Kubernetes responses',low:1,cuts:1,holding:false},
    switchLimit:1,switchPressure:{reason:'Kubernetes requested a slowdown',low:1,cuts:2,holding:true}},
  parents:[{kind:'Deployment',name:'orders',quiesce:'manual'}]};
await page.route('**/*',async route=>{
  const req=route.request(), path=new URL(req.url()).pathname;
  if(path==='/'){
    const attrs=runtime==='demo'?'data-runtime="preview"':'data-runtime="server"'+
      (runtime==='legacy'?'':' data-controller="true" data-handoffs="true" data-clone-drivers="example.csi"')+
      (runtime==='login'?' data-signin="system"':'');
    return route.fulfill({contentType:'text/html',body:read('docs/k8ator-ui.html').replace('data-runtime="preview"',attrs)});
  }
  if(['/live.js','/progress-ui.js','/k8ator/help.js'].includes(path))
    return route.fulfill({contentType:'text/javascript',body:read(path==='/k8ator/help.js'?'k8ator/help.js':'k8ator'+path)});
  if(req.method()==='POST') {
    if(path==='/api/handoff')assert.deepEqual(req.postDataJSON(),{namespace:'shop'});
    posts.push(path);
  }
  const responses={
    '/api/login':{user:'sample-user1-'+'a'.repeat(36),session:'fixture',expires:Date.now()/1000+600},
    '/api/logout':{},
    '/api/controller':{ready:true,unixNfsNamespaces:['shop'],namespaces:['shop'],workloads:[{namespace:'shop',kind:'Deployment',name:'orders',manager:'Application'}]},
    '/api/storageclasses':{classes:['standard','fast'].map(name=>({name,provisioner:driver,volumeBindingMode:'Immediate',reclaimPolicy:'Delete',fsType:'ext4'}))},
    '/api/inventory':{namespaces:['shop'],mode:'cluster',claims},
    '/api/activity':{items:[{...status,claims:['orders']},{...status,runId:'later',claims:['logs'],stage:'Scheduled'}]},
    '/api/handoff':{items:[smbPair('windows','payments'),smbPair('archive','invoices'),
      {namespace:'shop',runId:'private-files',profile:'Two-node filesystem',id:'transfer',step:'stage',status:'Ready',source:'local',destination:'local-new'}]},
    '/api/runs':{runs:[{...status,name:'test',id:'one'}]},
    '/api/migration-plan':{writes:false,progress:null,claims:[{namespace:'shop',name:'orders',uid:'orders',volumeMode:'Filesystem',
      metadataPlan:{finalClaim:{labels:['app']},targetVolume:{}},consumers:[]}]},
    '/api/group-status':phase==='failedRestart'?{
      ...status,status:'Failed',cutover:true,deviceCheck:{state:'failed',stage:'restart'},
      canFinalize:false,scheduleKind:null
    }:phase==='retry'?{
      ...status,status:'Failed',deviceCheck:{state:'failed',stage:'handoff'},coordinatorRetry:'active',
      canFinalize:false,scheduleKind:null,
      readerHistory:[{readerUid:'33333333-3333-4333-8333-333333333333',node:'reader-a',
        at:1797570000,stage:'handoff',claim:'orders',result:'failed'}],
      coordinatorTimings:{api:{samples:42,meanMs:4,maxMs:22},switch:{seconds:21},queue:{meanMs:43}}
    }:phase==='scheduled'?{...status,status:'Running',canFinalize:false,scheduleKind:'offline',
      scheduledFor:'2099-09-01T07:30:00Z',claims:[{name:'orders',namespace:'shop',phase:'Copying'}]}:phase==='interrupted'?{...status,canCancel:true,status:'Failed',canFinalize:false,scheduleKind:null}:phase==='staged'?{...status,canCancelSeed:true}:phase==='private'?{...status,kind:'PrivateHandoffStatus',profile:'Two-node filesystem',phase:'complete'}:
      {...status,canFinalize:false,scheduleKind:null,cutover:true,status:'Complete',
        freshClient:phase==='restart'?{matched:true,client:'reader',digest:'123',expectedDigest:'123'}:null},
    '/api/group-review':{rows:[{claim:'orders',staging:'stage',stagingStatus:'missing',step:'rebound',state:'switched',currentUid:reviewedUid,
       currentPvUid:'volume-orders',oldRetained:true,targetRetained:true,originalClass:'standard'}],
       journalUid:'journal-one',version:'5',completed:true,offset:0,total:1,resources:[
         {kind:'Online clone',name:'finished',state:'missing',cleanupConfirmed:true},
         {kind:'Online clone',name:'unexpected',state:'missing'},
         {kind:'Online clone',name:'different',state:'replaced'}]}
  };
  if(!responses[path]) return route.abort();
  return route.fulfill({json:responses[path]});
});
const shot=async name=>{
  if(process.env.HELP_SHOTS) await page.screenshot({path:process.env.HELP_SHOTS+'/'+name+'.png'});
};
const click=selector=>page.locator(selector).first().click();
const select=(selector,value)=>page.selectOption(selector,value);
const go=async mode=>{
  runtime=mode;
  await page.goto('http://k8ator.test/');
  await page.waitForSelector(({login:'#signinToken',demo:'#find'})[mode]||'[data-pick=orders]');
};
async function inspect(label) {
  const report=await page.evaluate(()=>{
    const screen=document.querySelector('main section:not([hidden])');
    const missing=[...screen.querySelectorAll('input:not([type=file]),textarea,select,h1,h2,h3,summary,th,dt')]
      .filter(e=>!e.dataset.helpFor&&!e.querySelector('[data-help]'))
      .map(e=>e.outerHTML.slice(0,125));
    const uncovered=[...screen.querySelectorAll('.card,.helpPair:has(> .methodChoice),.workload,.runAction,.section')]
      .filter(e=>!e.querySelector('[data-help]')).map(e=>e.outerHTML.slice(0,95));
    const state=()=>[...screen.querySelectorAll('input,textarea,select,details')].map(e=>[e.value,e.checked,e.open,e.disabled]);
    const before=JSON.stringify(state()),dialog=document.querySelector('#helpDialog');
    const keys=new Set();
    for(const dot of screen.querySelectorAll('button[data-help]')){
      if(keys.has(dot.dataset.help)||!dot.getClientRects().length) continue;
      dot.click();
      if(!dialog.open||!dialog.querySelector('h2').textContent||!dialog.querySelector('aside p').textContent)
        throw Error('No help for '+dot.dataset.help);
      if(dialog.innerText.includes('\\n')) throw Error('Unformatted steps for '+dot.dataset.help);
      keys.add(dot.dataset.help);
      dialog.querySelector('.helpClose').click();
    }
    return {missing,uncovered,unchanged:before===JSON.stringify(state()),keys:[...keys],
      overflow:document.documentElement.scrollWidth-window.innerWidth};
  });
  const {keys,...checks}=report;
  console.log(label,keys.length,JSON.stringify(checks));
  assert.deepEqual(checks,{missing:[],uncovered:[],unchanged:true,overflow:0},label);
  for(const key of keys) seen.add(key);
  clicks+=keys.length;views++;
}
async function inspectParameters() {
  // Open every table through its public Help control. Check both the wide
  // four-column layout and the narrow layout with visible field labels.
  const columns=['Parameter','Input format and possible inputs','Description','Default if omitted'];
  for (const width of [1440,320]) {
    await page.setViewportSize({width,height:800});
    await click('.helpTools [data-parameters]');
    const result=await page.evaluate(({columns,width})=>{
      const dialog=document.querySelector('#helpDialog');
      const links=()=>dialog.querySelectorAll('.helpGroup [data-reference]');
      const count=links().length, helm=[];
      let rows=0;
      for(let i=0;i<count;i++){
        links()[i].click();
        const table=dialog.querySelector('.helpReference table');
        const name=dialog.querySelector('h2').innerText;
        const headings=[...table.querySelectorAll('th[scope=col]')].map(th=>th.textContent);
        if(JSON.stringify(headings)!==JSON.stringify(columns))throw Error(name+' headings');
        if(!table.offsetWidth||dialog.querySelector('.helpBody').scrollWidth>dialog.querySelector('.helpBody').clientWidth)
          throw Error(name+' overflow');
        const records=table.tBodies[0].rows;
        if(!records.length)throw Error(name+' missing rows');
        for(const tr of records) {
          rows++;
          if(tr.cells.length!==4||tr.cells[0].scope!=='row')throw Error(name+' row');
          for(const [n,cell] of [...tr.cells].entries()) {
            const label=cell.querySelector('span[aria-hidden=true]');
            if(label.textContent!==columns[n]||!!label.offsetWidth!==(width===320)||
               !cell.textContent.slice(columns[n].length).trim()||cell.scrollWidth>cell.clientWidth+1)
              throw Error(name+' invalid '+columns[n]);
          }
          if(name.startsWith('Helm chart · '))helm.push(tr.cells[0].textContent.slice(columns[0].length));
        }
        dialog.querySelector('.helpTools [data-parameters]').click();
      }
      return {count,rows,helm};
    },{columns,width});
    assert.equal(result.helm.length,54);
    assert.equal(new Set(result.helm).size,54);
    for (const key of ['watchNamespaces','quickstart','confirmScopeChangeForRevision',
                       'operators[].kind','copyBudget.businessHours.days','workloadPolicies[].manager.classPath'])
      assert.ok(result.helm.includes(key),key);
    console.log(width+'px, '+result.count+' parameter tables, '+result.rows+' rows');
  }
  await page.fill('#helpDialog input','image.pullPolicy');
  await click('.helpMatches [data-reference]');
  const row=page.locator('.helpReference tbody tr').filter({hasText:'image.pullPolicy'});
  assert.equal(await row.count(),1);
  assert.deepEqual(await row.locator('td:first-of-type code').allTextContents(),['Always','IfNotPresent','Never']);
  assert.equal(await row.locator('td:last-child code').textContent(),'IfNotPresent');
  await click('.helpReference p [data-reference]');
  assert.ok(await page.locator('.helpReference tbody tr').count()>1);
  // Identical flags can have different omission rules in different commands.
  for (const [command,rule] of [['serve',/Inherits/],['copy',/Required/]]) {
    await page.fill('#helpDialog input','--state');
    await page.getByRole('button',{name:'CLI · '+command,exact:true}).click();
    assert.match(await page.innerText('.helpReference tbody td:last-child'),rule);
  }
  await page.fill('#helpDialog input','servers.<ip>.shares');
  await click('.helpMatches button');
  assert.equal(await page.locator('.helpReference tbody th code').textContent(),'servers.<ip>.shares');
  assert.equal(await page.locator('.helpReference ip').count(),0);
  await page.fill('#helpDialog input','destinationPvResourceVersion');
  await click('.helpMatches button');
  assert.match(await page.innerText('.helpReference tbody'),/Required/);
  await page.fill('#helpDialog input','Fixed Pod resources');
  await click('.helpMatches button');
  assert.match(await page.innerText('.helpReference'),/no values override/);
  assert.match(await page.innerText('.helpReference tbody'),/50m[\s\S]*64Mi/);
  await click('.helpReference [data-topic=start]');
  assert.match(await page.innerText('#helpTitle'),/first migration/);
  await page.setViewportSize({width:1440,height:960});
}
try {
  await go('managed');
  await shot('inventory');
  await inspect('inventory');
  await click('#inventory h1 .helpDot');
  await shot('dialog');
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#inventory h1 .helpDot').evaluate(b=>document.activeElement===b),true);
  await click('.top .helpDot');
  assert.equal(await page.locator('#helpDialog .helpSteps p').count(),7);
  assert.match(await page.innerText('#helpDialog section'),/temporary installation during a migration project/);
  await inspectParameters();
  seen.add('start');
  await page.fill('#helpDialog input','pvc pv metadata');
  await click('.helpMatches [data-topic=metadataPreservation]');
  assert.equal(await page.innerText('#helpTitle'),'PVC and PV metadata preservation');
  assert.equal(await page.locator('.helpReference table').count(),2);
  assert.equal(await page.locator('.helpReference .language-yaml').count(),6);
  seen.add('metadataPreservation');
  await click('.helpReference [data-topic=start]');
  assert.match(await page.innerText('#helpTitle'),/first migration/);
  await page.fill('#helpDialog input','gitops compatibility');
  await click('.helpMatches [data-topic=workloadMatrix]');
  assert.match(await page.innerText('#helpTitle'),/Workload and GitOps compatibility matrix/);
  assert.equal(await page.locator('.helpReference thead th').count(),6);
  assert.equal(await page.locator('.helpReference tbody tr').count(),13);
  seen.add('workloadMatrix');
  await click('.helpReference [data-topic=start]');
  assert.match(await page.innerText('#helpTitle'),/first migration/);
  await click('.helpTools [data-topic=terms]');
  assert.match(await page.innerText('#helpDialog'),/unique identifier/);
  assert.ok(await page.locator('#helpDialog .helpSteps strong').count()>=5);
  seen.add('terms');
  await page.fill('#helpDialog input','quickstart');
  await click('.helpMatches [data-topic=discovery]');
  assert.match(await page.innerText('#helpDialog'),/kubectl get pvc -A/);
  assert.match(await page.innerText('#helpDialog'),/invented examples/);
  assert.match(await page.innerText('#helpDialog'),/trusted cluster administrators/);
  seen.add('discovery');
  await page.fill('#helpDialog input','shared folder');
  await click('.helpMatches [data-topic=unixNfs]');
  assert.match(await page.innerText('#helpTitle'),/network share/);

  assert.match(await page.innerText('#helpDialog'),/Use the shared POSIX filesystem checks/);
  assert.match(await page.innerText('#helpDialog'),/matching ReadWriteMany/);
  assert.match(await page.innerText('#helpDialog'),/root directory attributes/);
  await click('.helpTools [data-topic=support]');
  assert.equal(await page.locator('#helpDialog .helpSteps p').count(),4);
  seen.add('support');
  assert.match(await page.innerText('#helpDialog'),/KubeVirt/);
  await click('.helpRelated [data-topic=manual]');
  assert.match(await page.innerText('#helpTitle'),/manual/);
  await click('.helpRelated [data-topic=start]');
  assert.match(await page.innerText('#helpTitle'),/first migration/);
  // Operator settings have no form controls. Exercise the links from the
  // public help entry points and verify long option names fit a narrow screen.
  await page.setViewportSize({width:320,height:750});
  const follow=async (key,...requirements)=>{
    await click('#helpDialog .helpRelated [data-topic='+key+']');
    const section=page.locator('#helpDialog section');
    const copy=await section.innerText();
    for(const requirement of requirements) assert.match(copy,requirement,key);
    assert.ok(await section.evaluate(el=>el.scrollWidth<=el.clientWidth),key+' must wrap at mobile width');
    seen.add(key);
  };
  await follow('uninstall',/run is unfinished/,/verification or recovery is pending/,/controller is paused/,
    /Cancel pending schedules/,/replica counts/,/retained PVs/,/journals/,/Find untracked storage/,
    /Never delete a workload namespace/);
  await follow('start',/safe removal checklist/);
  await follow('support',/one Kubernetes cluster/);
  await follow('helm',/watchNamespaces/,/cloneDrivers/,/copyBudget/,/kubectl get pvc -A/,
    /--set quickstart=false/,/REVIEWED_CHART/,/list all PVs/,/Preserve the Job UID/,/check Pod admission separately/);
  const chart=read('deploy/helm/k8ator/Chart.yaml');
  const version=chart.match(/^version:\s*["']?([0-9][-0-9a-zA-Z.+]*)["']?\s*$/m)?.[1];
  const appVersion=chart.match(/^appVersion:\s*["']?([0-9][-0-9a-zA-Z.+]*)["']?\s*$/m)?.[1];
  assert.ok(version && appVersion,'missing chart version');
  assert.equal(version,appVersion,'use matching chart and application versions');
  const helmText=await page.locator('#helpDialog section').innerText();
  const installs=helmText.match(/helm install k8ator oci:[^\n]+/g);
  assert.deepEqual(installs,[`helm install k8ator oci://ghcr.io/wagz123/charts/k8ator --version ${version} -n k8ator-system --create-namespace`]);
  assert.ok(helmText.includes('helm install k8ator "${REVIEWED_CHART:?select the verified archive}" -n k8ator-system --create-namespace'));
  console.log('Verified chart and rendered Help install',version);

  await follow('images',/image.pullPolicy/,/IfNotPresent/,/ErrImageNeverPull/);
  await click('.helpQuick [data-reference]');
  assert.match(await page.innerText('.helpReference table'),/image\.pullSecrets/);
  await click('.helpReference [data-topic=images]');
  await follow('workerAccess',/rawDeviceOwnerNamespaces/,/verifySELinuxLabels/,/user 0/,/2147483647/,/In Quickstart, at 16 or more filesystem pairs/,/bulkVolumeInventory=true grants list access at installation and enables it for eligible groups without this checkbox/,/binding is removed/,/no API token/,
    /Admission is the cluster/,/fileWorkerServiceAccount/,/reader gets only DAC_OVERRIDE/,
    /copy container also gets CHOWN, FOWNER and FSETID/,/state-access initializer/,/probeWorkerServiceAccount/,
    /raw probe normally reads one device as UID 65532/,/all capabilities dropped/,/no fsGroup/,/k8ator-device-owner/,
    /driver mount privileges/,/smbCoordinator\.serviceAccount/,/Cluster admission refused/,/FailedMount/,/Permission denied/);
  await follow('block',/sample sectors/,/entire disk/);
  await follow('rawRecovery',/first sector/,/another writer/,/failed flush/,/independent full read/);
  await follow('recovery',/entire group offline/);
  await follow('fileRecovery',/filesystemStartupRecovery/,/checkpoint/);
  await follow('recovery',/journal/);
  await follow('smbRecovery',/boot ID/,/trustOutOfService/);
  await follow('smbSetup',/privateHandoffs/,/smbCoordinator.enabled/,/site.json/);
  await follow('smbAccess',/SMB 3\.1\.1/,/denied accounts/,/smb-pair/);
  await follow('portableSmb',/Stop app and sync changes/,/Open destination and restart/,/direct clients/);
  await follow('smbGroup',/15 minutes/,/No automatic rollback/);
  await follow('start',/Verify data/);
  await follow('security',/consoleUsers/,/port forward/);
  await page.fill('#helpDialog input','k8s only');
  await click('.helpMatches [data-topic=portableSmb]');
  await page.fill('#helpDialog input','ImagePullBackOff');
  await click('.helpMatches [data-topic=images]');
  await page.fill('#helpDialog input','uninstall');
  await click('.helpMatches [data-topic=uninstall]');
  await page.fill('#helpDialog input','no-such-setting');
  assert.match(await page.innerText('#helpTitle'),/No matches/);
  await page.fill('#helpDialog input','');
  assert.match(await page.innerText('#helpTitle'),/first migration/);
  await page.setViewportSize({width:1440,height:960});
  await page.mouse.click(5,5);
  assert.equal(await page.isVisible('#helpDialog'),false);
  await click('#snapshotSeedForm >> xpath=../summary');
  await select('#snapshotSeedForm [name=action]','inspect');
  assert.equal(await page.innerText('#snapshotSeedForm [type=submit]'),'Verify binding');
  await page.waitForSelector('[name=restoreUid]');
  await inspect('snapshot');
  await shot('snapshot');
  await click('[data-workload]');
  await click('#viewSelected');
  await shot('plan');
  await inspect('bulk');
  await click('#allStandalone');
  assert.equal(await page.locator('[data-evict]:checked').count(),2);
  await click('[data-evict="pod-orders"]');
  await click('#wantPoint');
  await page.fill('#groupClass','snapshot-group');
  await page.locator('#groupClass').blur();
  await inspect('standalone pod and group snapshot');
  await click('#wantPoint');
  await click('[data-evict="pod-logs"]');
  await select('#batchClass','fast');
  await click('.editbar summary');
  await page.fill('#batchPattern','{pvc}-new');
  await click('#applyDestinations');
  await click('#suspendGitOps');
  if(!await page.locator('#cloneSeed').isChecked()||await page.locator('#cloneSeed').isEnabled())
    throw Error("Unresolved writer placement must force an isolated copy");
  await click('#scheduleCutover');
  await page.fill('#notBefore','2099-12-14T10:30');
  await page.evaluate(()=>document.querySelectorAll('#plan details').forEach(d=>d.open=true));
  assert.equal(await page.inputValue('#copySharing'),'auto');
  await select('#copySharing','manual');
  await page.fill('#manualCopies','2');
  assert.equal(await page.locator('#manualCopies').getAttribute('max'),'2');
  await inspect('bulk options');
  await page.setViewportSize({width:390,height:820});
  await page.evaluate(()=>window.scrollTo(0,0));
  await shot('mobileplan');
  await inspect('mobile plan');
  await click('#previewPlan');
  await page.waitForSelector('#refreshPrep');
  await click('#planPreview summary');
  assert.match(await page.innerText('#plan'),/Up to 2 concurrent copies/);
  await inspect('review');
  await page.setViewportSize({width:1440,height:960});
  await shot('review');
  await click('nav [data-view=history]');
  await page.waitForSelector('[data-open-run]');
  await inspect('history');
  await click('[data-open-run]');
  await page.waitForSelector('[data-check-run]');
  await click('[data-check-run]');
  await page.waitForSelector('#reviewRunResult table');
  assert.match(await page.innerText('#savedResults'),/1 slot · 2 participating plans/);
  const storage=await page.innerText('#reviewRunResult');
  assert.match(storage,/Temporary name removed/);
  assert.match(storage,/finished · Temporary copy removed after the online pass/);
  assert.match(storage,/unexpected · missing/);
  assert.match(storage,/different · replaced/);
  const actionLink=async (id,label)=>{
    const jump=page.locator('#runAdvice a');
    assert.match(await jump.innerText(),label);
    assert.equal(await jump.getAttribute('href'),'#'+id);
    const writes=posts.length;
    await jump.click();
    assert.ok(await page.isVisible('#'+id));
    assert.equal(posts.length,writes);
  };
  await actionLink('finalizeWarm',/Show Start final sync/);
  assert.ok(await page.isVisible('#cancelSeed'));
  const beforeCancel=posts.length;
  page.once('dialog',dialog=>dialog.dismiss());
  await click('#cancelSeed');
  assert.equal(posts.length,beforeCancel);
  await inspect('run');
  await click('#savedResults [data-help=performance]');
  assert.match(await page.innerText('#helpDialog'),/Writer stop to readiness/);
  await page.keyboard.press('Escape');
  phase='retry';
  await click('#readGroup');
  await page.waitForFunction(()=>document.querySelector('#runAdvice')?.innerText.includes('retry running'));
  for(const width of [1440,320]){
    await page.setViewportSize({width,height:860});
    const visible=await page.innerText('#savedResults');
    assert.match(visible,/reader-a/);
    assert.match(visible,/Cluster requests/);
    assert.match(visible,/Last limit 2 pairs · Slow Kubernetes responses · 1 slot reduction .*Responses recovered/);
    assert.match(visible,/Limit 1 pair · Kubernetes requested a slowdown · 2 slot reductions .*Waiting for faster responses/);
    assert.match(visible,/average 4 ms/);
    assert.match(visible,/Average wait for a copy slot/);
    assert.match(visible,/Switching claim names/);
    assert.equal(await page.locator('#resumeCutover:visible').count(),0);
    await inspect('reader retry '+width);
  }
  await page.setViewportSize({width:1440,height:960});
  phase='failedRestart';
  await click('#readGroup');
  await page.waitForSelector('#restoreCutover + [data-help=rawRecovery]');
  await inspect('failed disk check at restart');
  await click('#restoreCutover + [data-help=rawRecovery]');
  assert.match(await page.innerText('#helpDialog'),/start the application immediately/);
  await page.keyboard.press('Escape');
  phase='scheduled';
  await click('#readGroup');
  await page.waitForSelector('#timeSettings #unscheduleStep');
  await actionLink('timeSettings',/Review the schedule/);
  assert.equal(await page.locator('#pendingTime').evaluate(input=>input===document.activeElement),false);
  assert.match(await page.innerText('#savedResults'),/Copying has not started/);
  assert.equal(await page.locator('#savedResults progress').count(),0);
  await inspect('scheduled one-pass');
  await click('#timeSettings [data-help=reschedule]');
  assert.match(await page.innerText('#helpDialog'),/Never create a replacement Job/);
  await page.keyboard.press('Escape');
  phase='interrupted';
  await click('#readGroup');
  await page.waitForSelector('#manageSaved details:not([hidden])');
  await click('#manageSaved details summary');
  await actionLink('storageReview',/Show storage and recovery/);
  await inspect('recovery actions');
  for(phase of ['verify','restart','private']) {
    await click('#readGroup');
    await page.waitForSelector(({verify:'#readBack',restart:'#restoreCutover',private:'#privateHandoffStatus'})[phase]);
    if(phase==='verify'){
      await actionLink('readBack',/Show Verify data/);
      await click('#readBack + [data-help=verify]');
      assert.match(await page.innerText('#helpDialog'),/all eight volumes/);
      await page.keyboard.press('Escape');
    }
    if(phase==='restart')await actionLink('restoreCutover',/Show Restart workloads/);
    await inspect(phase);
  }
  for(const name of ['media','windows','local','raw']){
    await click('nav [data-view=inventory]');
    await click('[data-uid='+name+']');
    if(name==='windows'){
      const card=page.locator('#liveDetails .smbRun');
      assert.match(await card.innerText(),/Stop app and copy/);
      assert.match(await card.innerText(),/payments/);
      page.once('dialog',d=>d.dismiss());
      await card.locator('[data-step=stage]').click();
      // Reading help must never send the approval that the adjacent action
      // would trigger, even when the action has delegated click handling.
      assert.equal(await card.locator('[data-smb-time]').getAttribute('data-help-for'),'smbGroup');
      assert.equal(await card.locator('[data-step=seed]').getAttribute('data-help-for'),'portableSmb');
      assert.equal(await card.locator('.note').first().getAttribute('data-help-for'),'smbAccess');
    }
    if (['raw','local'].includes(name)) await click('details:has(#storageBindingForm)>summary');
    else assert.equal(await page.locator('#storageBindingForm').count(),0);
    await inspect(name);
  }
  await click('#clearPicks');
  await click('[data-pick=windows]');
  await click('[data-pick=archive]');
  await click('#viewSelected');
  await page.waitForSelector('[data-together] + [data-help=smbGroup]');
  await inspect('coordinated SMB plan');
  await click('[data-together] + [data-help=smbGroup]');
  assert.match(await page.innerText('#helpDialog'),/clear the time/);
  await page.keyboard.press('Escape');
  await click('nav [data-view=inventory]');
  await click('#clearPicks');
  await click('[data-pick=ledger]');
  await click('#viewSelected');
  await inspect('block');
  await select('#destKind','persistentVolumeClaim');
  await inspect('existing');
  await select('#destKind','persistentVolume');
  await inspect('manual');
  await shot('manual');
  await click('nav [data-view=inventory]');
  await click('#clearPicks');
  await click('[data-pick=orders]');
  await click('#viewSelected');
  await click('#quiesce');
  await click('#suspendGitOps');
  await inspect('single');
  await shot('single');
  for(const width of [1024,768,390,320]){
    await page.setViewportSize({width,height:820});
    await inspect('single '+width);
    await click('nav [data-view=inventory]');
    await inspect('inventory '+width);
    if(width===390) await shot('mobileinventory');
    await click('#viewSelected');
  }
  await page.setViewportSize({width:1440,height:960});
  claims[0].migrationOptIn=false;
  await go('managed');
  await click('[data-pick=orders]');
  await click('#viewSelected');
  await select('#targetClass','fast');
  await click('#previewPlan');
  await page.waitForSelector('[data-prepare=approve]');
  await inspect('approval');
  claims[0].migrationOptIn=true;
  // A completed switch replaces the PVC UID while this session still has the old one selected.
  for(const changedAgain of [false,true]){
    phase='restart';
    reviewedUid='orders-rebuilt';
    await go('managed');
    await click('[data-pick=orders]');
    await click('nav [data-view=history]');
    await click('[data-open-run]');
    await click('[data-check-run]');
    await page.waitForSelector('#planReturn');
    const start=posts.length;
    Object.assign(claims[0],{uid:changedAgain?'orders-foreign':reviewedUid,sc:'fast'});
    page.once('dialog',d=>d.accept());
    await click('#planReturn');
    if(changedAgain){
      await page.getByText(/A source is missing, repeated or changed/).first().waitFor();
      assert.equal(await page.locator('#saveDraft').count(),0);
    }else{
      await page.getByText(/Return plan only/).first().waitFor();
      assert.equal(await page.inputValue('#targetClass'),'standard');
      assert.ok(await page.getByRole('radio',{name:/One-pass copy/}).isChecked());
      await inspect('return after switch');
      await click('nav [data-view=inventory]');
      assert.equal(await page.locator('#liveRows input:checked').count(),1);
      assert.ok(await page.isChecked('[data-pick=orders-rebuilt]'));
    }
    assert.deepEqual(posts.slice(start).filter(p=>p!=='/api/handoff'),['/api/group-review']);
    Object.assign(claims[0],{uid:'orders',sc:'standard'});
  }
  for(const mode of ['login','legacy','demo']) {
    await go(mode);
    await inspect(mode);
    if(mode==='login') {
      await page.fill('#signinToken','fixture');
      await click('#signinForm button[type=submit]');
      await page.waitForSelector('[data-pick=orders]');
      const signOut=page.getByRole('button',{name:/^Sign out · sample-user1/});
      for(const width of [1440,1060,800,390,320]){
        await page.setViewportSize({width,height:880});
        for(const state of ['rest','focus','hover']){
          if(state==='rest'){
            await page.mouse.move(0,0);
            await signOut.evaluate(el=>el.blur());
          }
          if(state==='focus')await signOut.focus();
          if(state==='hover')await signOut.hover();
          const {contrast,visible}=await signOut.evaluate(el=>{
            const style=getComputedStyle(el), box=el.getBoundingClientRect();
            const luminance=rgb=>rgb.match(/[0-9]+/g).slice(0,3).reduce((v,c,i)=>{
              const n=Number(c)/255;
              return v+[0.2126,0.7152,0.0722][i]*(n<=0.04045?n/12.92:((n+0.055)/1.055)**2.4);
            },0);
            const a=luminance(style.color),b=luminance(style.backgroundColor);
            return {contrast:(Math.max(a,b)+0.05)/(Math.min(a,b)+0.05),
              visible:box.left>=0&&box.right<=innerWidth&&box.width>0&&box.height>0&&document.documentElement.scrollWidth<=innerWidth};
          });
          assert.ok(visible&&contrast>=4.5,'Sign out must be legible at '+width+' px in '+state+', ratio '+contrast);
        }
      }
      await signOut.click();
      await page.waitForSelector('#signinToken');
      await page.setViewportSize({width:1440,height:960});
      continue;
    }
    if(mode==='legacy') await click('[data-pick=orders]');
    await click('nav [data-view=plan]');
    await inspect(mode+' plan');
    await click('nav [data-view=history]');
    await inspect(mode+' history');
    if(mode==='legacy'){
      await page.waitForSelector('.progresshead');
      await inspect('worker report');
    }
  }
  const exportClaim=claim('export'), diskClaim=claim('disk');
  exportClaim.volumeSource.fsType='nfs';
  claims.push(exportClaim,diskClaim);
  const shared=name=>({...claim(name),access:'RWX',accessModes:['ReadWriteMany'],
    volumeSource:{type:'csi',driver,fsType:'nfs'},dynamicCSI:true});
  claims.push(shared('shared'),shared('empty'));
  const online='input[name=copyMode][value=online]';
  for(const [source,wrong,right] of [['disk','empty','export'],['shared','disk','empty']]){
    await go('managed');
    await click('[data-pick='+source+']');
    await click('nav [data-view=plan]');
    await select('#destKind','persistentVolumeClaim');
    await page.fill('#destName',wrong);
    assert.equal(await page.isEnabled(online),false);
    assert.match(await page.innerText('#copyMethod'),/matching access/);
    assert.equal(await page.locator('#destName:focus').count(),1);
    await page.fill('#destName',right);
    assert.equal(await page.isEnabled(online),true);
    await click(online);
    assert.equal(await page.isChecked(online),true);
    await inspect('Capabilities '+source);
    await page.fill('#destName',wrong);
    assert.equal(await page.isChecked(online),false);
    assert.equal(await page.isEnabled(online),false);
  }
  const kernelShare=name=>({...shared(name),volumeSource:{type:'csi',driver,fsType:'clusterfs',sharedPosix:true}});
  claims.push(kernelShare('shared-a'),kernelShare('shared-b'));
  await go('managed');
  await click('[data-pick=shared-a]');
  await click('nav [data-view=plan]');
  await select('#destKind','persistentVolumeClaim');
  await page.fill('#destName','shared-b');
  assert.equal(await page.isEnabled(online),false);
  await click('#sharedPosix');
  await click(online);
  assert.equal(await page.isChecked('#sharedPosix'),true);
  await click('[data-nfs-check=writers]');
  await click('input[name=copyMode][value=offline]');
  assert.equal(await page.isChecked('#sharedPosix'),true);
  assert.equal(await page.isChecked('[data-nfs-check=writers]'),false);
  await page.fill('#destName','disk');
  assert.equal(await page.isEnabled(online),false);
  await page.fill('#destName','shared-b');
  assert.equal(await page.isChecked('#sharedPosix'),false);
  await inspect('Shared profile validation');
  claims.push({...kernelShare('shared-rwo'),access:'RWO',accessModes:['ReadWriteOnce']});
  for (const [from,to] of [['shared-a','shared'],['shared','shared-a'],['shared-rwo','disk'],['disk','shared-rwo']]){
    await go('managed');
    await click('[data-pick='+from+']');
    await click('nav [data-view=plan]');
    await select('#destKind','persistentVolumeClaim');
    await page.fill('#destName',to);
    await page.locator('#destName').blur();
    await click('#sharedPosix');
    assert.equal(await page.isChecked('#sharedPosix'),true);
    assert.equal(await page.isEnabled(online),true);
    assert.match(await page.locator('label:has(#sharedPosix)').innerText(),/Use the shared POSIX filesystem checks/);
    assert.equal(await page.locator('[data-nfs-check=permissions]').count(),1);
    assert.equal(await page.isChecked('[data-nfs-check=permissions]'),false);
    assert.equal(await page.locator('#linkAware').count(),0);
  }
  for (const [from,to] of [['disk','export'],['export','disk']]){
    await go('managed');
    await click('[data-pick='+from+']');
    await click('nav [data-view=plan]');
    await select('#destKind','persistentVolumeClaim');
    await page.fill('#destName',to);
    await page.locator('#destName').blur();
    assert.equal(await page.isEnabled('input[name=copyMode][value=online]'),true);
    await click('input[name=copyMode][value=offline]');
    await click('#previewPlan');
    await page.waitForSelector('[data-nfs-check=writers]');
    await inspect('NFS '+from);
    assert.equal(await page.isEnabled('#startOffline'),false);
    await click('[data-nfs-check=permissions]');
    await click('[data-nfs-check=writers]');
    assert.equal(await page.isEnabled('#startOffline'),true);
    await click('[data-nfs-check=permissions]');
    assert.equal(await page.isEnabled('#startOffline'),false);
  }
  assert.deepEqual(exceptions,[]);
  const allTopics=Array.from(read('k8ator/help.js').split('  const related =')[0].matchAll(/^    (\w+): \[$/gm),m=>m[1]);
  assert.deepEqual(allTopics.filter(k=>!seen.has(k)),[],'unexercised topics');
  assert.deepEqual([...new Set(posts)].sort(),['/api/group-review','/api/handoff','/api/login','/api/logout','/api/migration-plan']);
  console.log(views+' screens, '+clicks+' help checks, '+seen.size+' topics',Array.from(seen).sort().join(' '));
} finally {await browser.close()}
