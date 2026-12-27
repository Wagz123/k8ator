// Offline check. Use the same NODE_PATH and CHROME_PATH as help_browser_check.mjs.
// Only the bundled preview and local JavaScript run. No server or cluster required.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
const {chromium} = createRequire(import.meta.url)('playwright-core');
const read = file => readFileSync(new URL('../'+file,import.meta.url),'utf8');
const html = read('docs/k8ator-ui.html')
  .replace('<script src="/progress-ui.js"></script>',()=>'<script>'+read('k8ator/progress-ui.js')+'</script>')
  .replace('<script src="../k8ator/help.js"></script>',()=>'<script>'+read('k8ator/help.js')+'</script>');
assert.match(html,/data-runtime="preview"/);
assert.doesNotMatch(html,/<script src=/);
const browser = await chromium.launch({executablePath:process.env.CHROME_PATH});
try {
  for (const width of [1440,768,390,320]) {
    const page = await browser.newPage({viewport:{width,height:880},offline:true});
    page.setDefaultTimeout(4500);
    const errors = [];
    await page.route('**/*',route => { errors.push('unexpected request'); return route.abort(); });
    page.on('pageerror',error => errors.push(String(error)));
    await page.setContent(html);
    const home = page.locator('.top .helpDot');
    await home.click();
    const help = page.locator('#helpDialog[open]');
    const search = help.getByRole('searchbox');
    const table = help.getByRole('table');
    for (const term of ['GitOps','Argo CD','Flux','HPA','CronJob','DaemonSet','ReplicaSet',
                        'StatefulSet','Standalone Pod','HelmRelease','Kustomization','custom operator',
                        'Deployment','workloadPolicies','compatibility matrix']) {
      await search.fill(term);
      assert.equal(await help.locator('.helpMatches [data-topic=workloadMatrix]').count(),1,term);
    }
    await help.locator('.helpMatches [data-topic=workloadMatrix]').press('Enter');
    assert.equal(await help.locator('h2').innerText(),'Workload and GitOps compatibility matrix');
    assert.deepEqual(await table.locator('thead th').allTextContents(),
      ['Workload / controller','Stop or pause','Restart or resume','Default Quickstart','Required Helm settings','What was tested']);
    assert.equal(await table.getByRole('rowheader').count(),13);
    assert.equal(await table.getByRole('cell').count(),65);
    assert.match(await help.innerText(),/manual shutdown/);
    assert.match(await help.innerText(),/whenDeleted/);
    assert.match(await help.innerText(),/Git-backed path retired/);
    assert.doesNotMatch(await help.innerText(),/\bwriters?\b/i);
    assert.equal(await help.locator('tbody td > span').first().isVisible(),width<=760);
    assert.ok(await help.evaluate(root=>[root,...root.querySelectorAll('.helpBody,td,th[scope=row]')]
      .every(el=>el.scrollWidth<=el.clientWidth+1)), 'Horizontal overflow at '+width);
    await help.getByRole('combobox').selectOption({label:'Flux HelmRelease'});
    await help.getByRole('button',{name:'Go to row'}).press('Enter');
    assert.match(await help.locator('tr:focus').innerText(),/spec.suspend/);
    await help.locator('.helpReference [data-topic=start]').click();
    for (const topic of ['apps','gitops','restart','helm']) {
      await help.locator('.helpQuick [data-topic=workloadMatrix]').click();
      await help.locator('.helpReference [data-topic='+topic+']').click();
    }
    await page.keyboard.press('Escape');
    await help.waitFor({state:'hidden'});
    await home.click();
    await help.locator('.helpQuick [data-topic=workloadMatrix]').click();
    assert.equal(await table.getByRole('rowheader').count(),13);
    assert.deepEqual(errors,[]);
    console.log('Offline Help matrix passed at '+width+'px');
    await page.close();
  }
} finally {
  await browser.close();
}
