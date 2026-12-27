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
    for (const term of ['PVC PV metadata','PV metadata conflict','destination-only','driver alias',
                        'helm.sh/hook','storage-class-conflict','handoff-creation-id','metadataPlan',
                        'PV labels','Kubernetes annotations','group-lock','provisioner.']) {
      await search.fill(term);
      assert.equal(await help.locator('.helpMatches [data-topic=metadataPreservation]').count(),1,term);
    }
    await help.locator('.helpMatches [data-topic=metadataPreservation]').press('Enter');
    assert.equal(await help.locator('h2').innerText(),'PVC and PV metadata preservation');
    assert.equal(await table.count(),2);
    assert.equal(await help.getByRole('table',{name:/PVC metadata/}).count(),1);
    assert.equal(await help.getByRole('table',{name:/PV metadata/}).count(),1);
    for (const t of await table.all()) {
      assert.equal(await t.getByRole('rowheader').count(),5);
      assert.equal(await t.getByRole('cell').count(),10);
      assert.equal(await t.locator('tbody td > span').first().isVisible(),width<=760);
    }
    const ref = help.locator('.helpReference');
    const yaml = await ref.locator('code.language-yaml').allTextContents();
    assert.equal(yaml.length,6);
    assert.ok(yaml[0].includes('old.example/pool') && !yaml[1].includes('old.example/pool'));
    assert.ok(yaml[4].includes('example.org/backup: daily') && yaml[4].includes('new.example/pool: green'));
    assert.ok(yaml[5].includes('team: sales') && yaml[5].includes('region: east'));
    assert.match(await ref.locator('code.language-bash').textContent(),/metadataPlan/);
    const text = await ref.innerText();
    for (const key of ['pv.kubernetes.io/', 'volume.kubernetes.io/', 'volume.beta.kubernetes.io/',
                       'kubectl.kubernetes.io/', 'kubernetes.io/', 'k8s.io/', 'k8ator.example/reservation-id',
                       'k8ator.example/group-lock', 'old.example/', 'csi.old.example/', 'group-cutover-run',
                       'block-cutover-rebuild', 'finalClaim','targetVolume','after capture','UID']) {
      assert.ok(text.toLowerCase().includes(key.toLowerCase()),key);
    }
    assert.doesNotMatch(text,/\bwriters?\b/i);
    assert.ok(await help.evaluate(root=>[root,...root.querySelectorAll('.helpBody,table,td,th[scope=row],pre')]
      .every(el=>el.scrollWidth<=el.clientWidth+1)), 'Horizontal overflow at '+width);
    for (const [label,tag] of [['Key rules','H3'],['PVC metadata','TABLE'],['PV metadata','TABLE'],
                               ['YAML examples','H3'],['Resolve a conflict','H3']]) {
      await ref.getByRole('button',{name:label,exact:true}).press('Enter');
      assert.equal(await page.evaluate(()=>document.activeElement.tagName),tag);
    }
    await ref.locator('[data-topic=start]').click();
    for (const topic of ['metadata','review','verify','inspection']) {
      await search.fill(topic==='metadata'?'labels annotations':topic);
      await help.locator('.helpMatches [data-topic='+topic+']').click();
      await help.locator('.helpQuick [data-topic=metadataPreservation]').click();
      assert.equal(await table.count(),2);
    }
    await page.keyboard.press('Escape');
    await help.waitFor({state:'hidden'});
    await home.click();
    assert.deepEqual(errors,[]);
    console.log('Offline PVC and PV metadata passed at '+width+'px');
    await page.close();
  }
} finally {
  await browser.close();
}
