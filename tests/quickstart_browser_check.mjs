// Intercept all requests, including approval and start. No cluster, credentials,
// storage or network access. Run like tests/help_browser_check.mjs.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';

const {chromium}=createRequire(import.meta.url)('playwright-core');
const read=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const browser=await chromium.launch({executablePath:process.env.CHROME_PATH});
const page=await browser.newPage({viewport:{width:1440,height:900}});
page.setDefaultTimeout(4000);
const errors=[],posts=[],statusHeaders=[];
page.on('pageerror',e=>errors.push(String(e)));
const app='orders',driver='example.csi';
let mode='quickstart',uid='ns-1',enabled=true,approved=false,extra=false,empty=false,offline=false;
const ro=(ns,name,reason)=>({name,ns,uid:ns+'-'+name,mode:'Filesystem',phase:'Bound',sc:'standard',
  access:'RWO',capacity:'1Gi',readOnly:true,readOnlyReason:reason,risk:reason});
const claim=(ns,name,withApp=false)=>({
  name,ns,uid:ns+'-'+name,namespaceUid:ns==='shop'?uid:'ns-2',mode:'Filesystem',phase:'Bound',
  pv:'pv-'+name,pvUid:'id-'+name,capacity:'1Gi',request:'1Gi',access:'RWO',accessModes:['ReadWriteOnce'],
  sc:'standard',dynamicCSI:true,volumeSource:{type:'csi',driver,fsType:'ext4'},driver,
  migrationOptIn:approved,labels:[],annotations:[],reclaim:'Delete',
  consumers:withApp?[{pod:'orders-0',owner:'Deployment/orders',phase:'Running',node:'node-1'}]:[],
  pods:withApp?[['orders-0','Deployment/orders','node-1','ReplicaSet/orders','/data']]:[]
});
const inventory=()=>{
  const active=enabled&&mode==='quickstart';
  const namespaceUids=active?{shop:uid,vacant:'empty-id',...(extra?{later:'ns-2'}:{})}:{};
  const blocked=mode==='inventory'?'Inventory only':'Namespace identity or access changed. Reload the dashboard.';
  const rows=[ro('kube-system','internal','Protected namespace'),
    ...(active?[claim('shop',app,true),claim('shop','next'),{...claim('shop','pending'),phase:'Pending',risk:'Pending'}]
      :[ro('shop',app,blocked),ro('shop','next',blocked)]),
    ...(extra?[active?claim('later','data'):ro('later','data',blocked)]:[])];
  return {mode:'cluster',discoveryMode:mode,namespaceUids,writableNamespaces:Object.keys(namespaceUids),
    namespaces:['kube-system','shop','vacant',...(extra?['later']:[])],claims:empty?[]:rows};
};
await page.route('**/*',async route=>{
  const req=route.request(), url=new URL(req.url()), path=url.pathname;
  if(path==='/')return route.fulfill({contentType:'text/html',body:read('docs/k8ator-ui.html')
    .replace('data-runtime="preview"','data-runtime="server" data-controller="true"')});
  if(['/live.js','/progress-ui.js','/k8ator/help.js'].includes(path))
    return route.fulfill({contentType:'text/javascript',body:read(path.startsWith('/k8ator/')?path.slice(1):'k8ator'+path)});
  const data=inventory();
  if(req.method()==='POST'){
    const body=req.postDataJSON(), headers=req.headers();
    posts.push({path,body});
    assert.equal(headers['x-k8ator-request'],'console');
    if(body.namespace){
      assert.ok(Object.hasOwn(data.namespaceUids,body.namespace),'read-only namespace request');
      assert.equal(headers['x-k8ator-namespace-uid'],data.namespaceUids[body.namespace],path);
    }
    if(path==='/api/prepare'){
      assert.equal(body.action,'approve');
      assert.deepEqual(body.rows.map(row=>row.name).sort(),['next','orders']);
      approved=true;
      return route.fulfill({json:{updated:body.rows}});
    }
    if(path==='/api/group-warm'){
      assert.ok(approved);
      assert.equal(body.stopFirst,true);
      assert.deepEqual(body.volumeAccess,{mode:'preserve-file-owners',namespaceUid:uid,runId:body.runId});
      assert.equal(body.inventoryApproval,undefined);
      assert.deepEqual(body.members.map(x=>[x.sourceClaim,x.destinationClaim]),[['orders','next']]);
      return route.fulfill({json:{created:true,warm:false}});
    }
  }
  if(path==='/api/inventory'&&offline)return route.fulfill({status:503,json:{error:'offline'}});
  if(path==='/api/group-status')statusHeaders.push(req.headers()['x-k8ator-namespace-uid']);
  const result={
    '/api/controller':{ready:true,namespaces:data.writableNamespaces,discoveryMode:mode,namespaceUids:data.namespaceUids,
      writableNamespaces:data.writableNamespaces},
    '/api/inventory':data,
    '/api/storageclasses':{classes:['standard','fast'].map(name=>({name,provisioner:driver,fsType:'ext4',volumeBindingMode:'Immediate'}))},
    '/api/migration-plan':{writes:false,progress:null,claims:[{namespace:'shop',name:app,uid:'shop-orders',
      volumeMode:'Filesystem',metadataPlan:{finalClaim:{labels:[]},targetVolume:{}},consumers:[]}]},
    '/api/activity':{items:[{namespace:'shop',namespaceUid:uid,runId:'orders-move',claims:[app],stage:'Running'},
      {namespace:'shop',namespaceUid:'old-generation',runId:'stale',claims:[app],stage:'Scheduled'}]},
    '/api/group-status':{kind:'GroupStatus',namespace:'shop',runId:url.searchParams.get('runId'),transferStep:'offline',
      status:'Running',claims:[{name:app,namespace:'shop',phase:'Copying'}]},
    '/api/untracked':{items:[]}
  }[path];
  return result?route.fulfill({json:result}):route.abort();
});
const item=s=>page.locator(s).first();
const click=s=>item(s).click();
const view=name=>click('nav [data-view='+name+']');
const refresh=async()=>{
  const done=page.waitForResponse(r=>r.url().endsWith('/api/storageclasses'));
  await click('#reloadInventory');
  await done;
  await page.waitForFunction(()=>document.querySelector('#inventory .inventoryStats [data-help]'));
};
const go=async()=>{
  await page.goto('http://k8ator.test/');
  await page.waitForSelector('[data-pick=kube-system-internal]');
};
try{
  await go();
  assert.deepEqual(await page.locator('.inventoryStats b').allTextContents(),['4','2','1','1']);
  assert.equal(await page.locator('#liveScope option').count(),4);
  assert.ok(await item('[data-pick=kube-system-internal]').isDisabled());
  assert.ok(await item('[data-pick=shop-pending]').isDisabled());
  await click('[data-uid=kube-system-internal]');
  assert.match(await page.innerText('#liveDetails'),/Protected namespace/);
  assert.doesNotMatch(await page.innerText('#liveDetails'),/Unmounted|Consumers \(0\)|undefined/);
  assert.equal(await page.locator('#liveDetails form, #liveDetails button:not(.helpDot)').count(),0);
  for(const width of [1440,390,320]){
    await page.setViewportSize({width,height:850});
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'width '+width);
    assert.deepEqual(await page.evaluate(()=>[...document.querySelectorAll('#inventory input,#inventory select,#inventory summary,#inventory h2,#inventory h3,#inventory dt')]
      .filter(e=>!e.dataset.helpFor&&!e.querySelector('[data-help]')).map(e=>e.textContent)),[]);
  }
  await page.setViewportSize({width:1440,height:900});
  await page.selectOption('#liveScope','vacant');
  assert.match(await page.innerText('#liveRows'),/No PVCs in this namespace/);
  await page.selectOption('#liveScope','All namespaces');
  await click('#selectableOnly');
  assert.equal(await page.locator('[data-pick]').count(),2);
  await click('#pickVisible');
  assert.equal(await page.locator('[data-pick]:checked').count(),2);
  await click('#clearPicks');
  await click('#selectableOnly');
  await click('[data-workload="Deployment/orders"]');
  assert.equal(await page.locator('[data-pick]:checked').count(),1);
  await page.fill('#liveSearch','internal');
  assert.match(await page.innerText('#liveRows'),/1 selected outside this filter/);
  await page.fill('#liveSearch','');
  // An identical PVC name and even a stale matching claim UID cannot preserve
  // the selection after access loss or a replacement namespace.
  uid='ns-replaced';
  await refresh();
  await page.waitForSelector('#inventory [role=alert]');
  assert.equal(await page.locator('[data-pick]:checked').count(),0);
  await click('[data-pick=shop-orders]');
  enabled=false;
  await refresh();
  await page.waitForSelector('[data-pick=shop-orders]:disabled');
  assert.equal(await page.locator('#viewSelected').count(),0);
  await view('plan');
  assert.equal(await page.locator('#plan input,#plan #previewPlan,#plan #openDraft').count(),0);
  await view('history');
  assert.equal(await page.locator('#findRun,#reviewLeftovers,#history [data-open-run]').count(),0);
  await view('inventory');
  enabled=true;extra=true;
  await refresh();
  await page.waitForSelector('[data-pick=later-data]:enabled');
  assert.ok(await item('#pickVisible').isDisabled());
  await page.selectOption('#liveScope','later');
  await click('#pickVisible');
  assert.ok(await item('[data-pick=later-data]').isChecked());
  await click('#clearPicks');
  await page.selectOption('#liveScope','shop');
  await click('[data-pick=shop-orders]');
  offline=true;
  await refresh();
  await page.waitForSelector('#inventory [role=alert]');
  assert.equal(await page.locator('[data-pick]:checked').count(),0);
  offline=false;
  mode='inventory';
  await go();
  assert.equal(await page.locator('[data-pick]:enabled,#viewSelected,#pickVisible,#selectableOnly,[data-workload]').count(),0);
  await view('plan');
  assert.match(await page.innerText('#plan'),/No migration access/);
  await view('history');
  assert.match(await page.innerText('#history'),/No migration access/);
  assert.equal(posts.length,0);
  mode='quickstart';extra=false;
  await go();
  await click('[data-pick=shop-orders]');
  await click('#viewSelected');
  await page.selectOption('#destKind','persistentVolumeClaim');
  await page.fill('#destName','next');
  await click('input[name=copyMode][value=offline]');
  await click('#quiesce');
  await click('#previewPlan');
  await page.waitForSelector('[data-prepare=approve]');
  assert.deepEqual(posts.map(p=>p.path),['/api/migration-plan']);
  assert.equal(await page.locator('#startOffline').count(),0);
  page.once('dialog',dialog=>dialog.accept());
  await click('[data-prepare=approve]');
  await page.waitForSelector('#startOffline');
  assert.ok(!posts.some(p=>p.path==='/api/group-warm'));
  assert.equal(await page.isChecked('#grant-owners'),false);
  await click('#grant-owners');
  await click('#startOffline');
  await click('#readGroup');
  await page.waitForSelector('#storageReview');
  assert.equal(posts.filter(p=>p.path==='/api/group-warm').length,1);
  assert.equal(statusHeaders.at(-1),uid);
  await view('history');
  await page.waitForSelector('[data-open-run="orders-move"]');
  assert.equal(await page.locator('[data-cancel-run=stale]').count(),0);
  await click('#reviewLeftovers');
  await page.waitForSelector('#leftovers .okline');
  assert.deepEqual(posts.filter(p=>p.path==='/api/untracked').map(p=>p.body.namespace),['shop']);
  await view('inventory');
  empty=true;
  await refresh();
  await page.waitForSelector('#liveRows .empty');
  assert.match(await page.innerText('#liveRows'),/No PVCs found/);
  assert.deepEqual(errors,[]);
  console.log('PASS Quickstart, inventory-only, protected claims, access changes, UID pins, history and approved migration submission');
} finally {
  await browser.close();
}
