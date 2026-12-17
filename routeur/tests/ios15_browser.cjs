// Real local browser acceptance. Use the supplied Playwright runtime and an installed Chrome.
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const [url, out] = process.argv.slice(2);
assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
fs.mkdirSync(out, {recursive:true});
const fixture = name => path.join(__dirname, 'fixtures/ios15_context', name);
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const proof = {url, rounds:[], downloads:{}, errors:[]};
(async () => {
  const browser = await chromium.launch({channel:'chrome',headless:true});
  try {
    proof.browser = browser.version();
    const page = await browser.newPage({acceptDownloads:true});
    page.setDefaultTimeout(30000);
    await page.route('**/*', route => route.request().url().startsWith(url+'/') ?
      route.continue() : route.abort());
    page.on('pageerror', e => proof.errors.push(e.name));
    await page.goto(url);
    const at = selector => page.locator(selector);
    const find = (x,id) => x.audit.findings.find(f=>f.check_id==='CIS-'+id);
    async function analyze(button) {
      const wait = page.waitForResponse(r=>r.url()===url+'/api/analyze',{timeout:120000});
      await at('#'+button).click();
      const response = await wait;
      assert.equal(response.status(),200);
      const x = await response.json();
      await page.waitForFunction(()=>!document.querySelector('#export-report').disabled);
      assert.equal(await at('#kpi-total').innerText(),'90');
      assert.equal(await at('#kpi-manual').innerText(),'3');
      const counts = x.audit.counts;
      for (const [key,status] of Object.entries({pass:'PASS',fail:'FAIL',review:'NEEDS_REVIEW',na:'NOT_APPLICABLE'}))
        assert.equal(Number(await at('#kpi-'+key).innerText()), counts[status]);
      const denom = counts.PASS+counts.FAIL;
      assert.equal(await at('#compliance-rate').innerText(),Math.round(counts.PASS/denom*100)+'% ('+counts.PASS+'/'+denom+')');
      const body=response.request().postDataJSON();
      assert.equal(x.operational_evidence.security_context.snapshot_id,hash(body.configuration));
      assert(!x.operational_evidence.needs.some(n=>n.reason_code==='INTERNAL_ERROR'));
      proof.rounds.push({counts, snapshot:hash(body.configuration), normalized:hash(JSON.stringify(x.normalized)),
        verdicts:['1.5.1','1.5.7','3.1.4'].map(id=>find(x,id).status)});
      console.log('round',proof.rounds.length, proof.rounds.at(-1).verdicts);
      return x;
    }
    async function upload(cmd,output) {
      await at('[aria-label="Complétude '+cmd+'"]').selectOption('complete');
      await at('[aria-label="Importer '+cmd+'"]').setInputFiles({
        name:'test.txt', mimeType:'text/plain',buffer:Buffer.from(output)});
      await page.waitForFunction(()=>!document.querySelector('#reaudit').disabled);
      assert(await at('#export-report').isDisabled());
    }
    await at('#file').setInputFiles(fixture('demo.cfg'));
    const initial = await analyze('normalize');
    assert.equal(find(initial,'3.1.4').status,'NEEDS_REVIEW');
    assert.match(await at('#supplement-list').innerText(),/show snmp community/);
    await at('#snmp-required').selectOption('false');
    await at('#snmp-notifications-required').selectOption('false');
    const selects = at('#ios-interfaces select');
    assert.equal(await selects.count(),4);
    for (const [i,v] of ['external','yes','internal','no'].entries()) await selects.nth(i).selectOption(v);
    await at('#ios-confirm').check();
    const classified = await analyze('reaudit');
    assert.equal(find(classified,'3.1.4').status,'PASS');
    await upload('show snmp','% Invalid input detected\nUI_PRIVATE_CANARY');
    const invalid = await analyze('reaudit');
    assert.equal(invalid.operational_evidence.captures[0].result.status,'INVALID');
    assert.equal(find(invalid,'1.5.1').status,'NEEDS_REVIEW');
    await upload('show snmp',fs.readFileSync(fixture('show-snmp.txt')));
    assert.equal(find(await analyze('reaudit'),'1.5.1').status,'FAIL');
    await upload('show snmp community','%SNMP agent not enabled');
    const final = await analyze('reaudit');
    assert.equal(find(final,'1.5.1').review_reason,'SOURCE_CONFLICT');
    assert.match(await at('#supplement-list').innerText(),/Sources contradictoires/);
    assert.equal(new Set(proof.rounds.map(r=>r.normalized)).size,1);
    for (const id of ['normalized','report','evidence','html','zip']) {
      const wait=page.waitForEvent('download');
      await at('#export-'+id).click();
      const download=await wait;
      const file=path.join(out,id);
      await download.saveAs(file);
      const content=fs.readFileSync(file);
      assert(!content.includes('UI_PRIVATE_CANARY'));
      proof.downloads[id]=hash(content);
      if(id==='normalized') assert.deepEqual(JSON.parse(content),final.normalized);
      if(id==='report') assert.deepEqual(JSON.parse(content),final.audit);
      if(id==='evidence') assert.deepEqual(JSON.parse(content),final.operational_evidence);
      if(id==='html') {
        const report=await browser.newPage({javaScriptEnabled:false});
        await report.setContent(content.toString());
        const rows=await report.locator('details.control').evaluateAll(nodes=>nodes.map(n=>[n.dataset.checkId,n.dataset.status,n.dataset.applicability,n.textContent]));
        assert.equal(rows.length,90);
        for (const f of final.audit.findings) {
          const row=rows.find(r=>r[0]===f.check_id);
          assert.deepEqual(row.slice(1,3),[f.status,f.applicability]);
          assert(row[3].includes(f.reason),f.check_id);
        }
        await report.close();
      }
    }
    await at('#source').fill('version 15.5\nhostname CHANGED\nend\n');
    assert(await at('#export-report').isDisabled());
    assert.equal(await at('#snmp-required').inputValue(),'');
    assert.equal(await selects.count(),0);
    const changed=await analyze('normalize');
    assert.equal(changed.operational_evidence.captures.length,0);
    assert.equal(changed.operational_evidence.security_context.snmp_required,null);
    assert.notEqual(proof.rounds.at(-1).snapshot,proof.rounds[0].snapshot);
    assert.deepEqual(proof.errors,[]);
    proof.success=true;
  } finally {
    fs.writeFileSync(path.join(out,'browser.json'),JSON.stringify(proof,null,2));
    await browser.close();
  }
})().catch(err=>{console.error(err.message.slice(0,300),err.stack.split('\n').filter(s=>s.includes('ios15_browser')).at(-1));process.exitCode=1});
