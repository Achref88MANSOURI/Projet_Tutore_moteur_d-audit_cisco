// Requires Playwright and a local Chromium or Edge executable.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {readFile} = require('node:fs/promises');
const {once} = require('node:events');
const {createInterface} = require('node:readline');
const {chromium} = require('playwright');

async function main() {
  const worker = spawn(process.env.NOKIA_TEST_PYTHON || 'python', ['-u', '-c',
    'from webapp import LocalServer, Handler; s = LocalServer(("127.0.0.1", 0), Handler); print(s.server_port); s.serve_forever()'
  ], {stdio:['ignore','pipe','inherit']});
  let browser;
  try {
    const [port] = await Promise.race([
      once(createInterface({input:worker.stdout}), 'line'),
      once(worker, 'exit').then(([code]) => { throw new Error('Web server exited: ' + code); })
    ]);
    const base = 'http://127.0.0.1:' + port;
    browser = await chromium.launch({executablePath:process.env.NOKIA_TEST_BROWSER || undefined});
    const page = await browser.newPage({acceptDownloads:true});
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => route.request().url().startsWith(base + '/') ? route.continue() : route.abort());
    await page.goto(base);
    await page.selectOption('#family', 'nokia_sros');
    await page.setInputFiles('#file', 'tests/nokia_fixtures/audit_input.json');
    await page.click('#normalize');
    await page.locator('#nokia-panel').waitFor({state:'visible'});
    assert.equal(await page.locator('#nokia-results [data-verdict="PASS"]:visible').count(), 41);
    assert.equal(await page.locator('#nokia-missing li').count(), 86);
    assert.equal(await page.locator('#supplement-panel').isVisible(), false);
    assert.equal(await page.locator('#code').isVisible(), true);
    assert.match(await page.locator('#code').textContent(), /nokia-conf:configure/);
    await page.selectOption('#nokia-verdict', 'FAIL');
    assert.equal(await page.locator('#nokia-results [data-verdict]:visible').count(), 6);
    await page.selectOption('#nokia-severity', 'local');
    assert.equal(await page.locator('#nokia-results [data-verdict]:visible').count(), 3);
    assert.equal(await page.getByText(/NOK-HARD-SSH-EMPTY/).first().isVisible(), true);
    await page.selectOption('#nokia-verdict', 'PASS');
    await page.selectOption('#nokia-severity', 'high');
    const high = await page.locator('#nokia-results [data-verdict]:visible').count();
    assert.ok(high > 0 && high < 40);
    const finding = page.locator('#nokia-results [data-verdict]:visible').first();
    await finding.locator('summary').click();
    assert.equal(await finding.getByText('Preuves et motifs', {exact:true}).isVisible(), true);
    assert.equal(await finding.getByText('Remédiation de référence', {exact:true}).isVisible(), true);
    for (const name of ['normalized.json', 'audit.json', 'report.html']) {
      const [download] = await Promise.all([
        page.waitForEvent('download'), page.getByRole('button', {name, exact:true}).click()
      ]);
      assert.equal(download.suggestedFilename(), name);
      const content = await readFile(await download.path(), 'utf8');
      assert.doesNotMatch(content, /test-only-/);
      if (name === 'audit.json') {
        assert.equal(JSON.parse(content).summary.PASS, 41);
        assert.deepEqual(JSON.parse(content).summary_by_source.LOCAL_HARDENING, {FAIL:3, NEEDS_REVIEW:1});
      }
      if (name === 'normalized.json') assert.ok(JSON.parse(content).native['nokia-conf:configure']);
      if (name === 'report.html') assert.match(content, /Nokia SR OS 25.7/);
    }
    const [zip] = await Promise.all([
      page.waitForEvent('download'), page.getByRole('button', {name:'Audit complet (ZIP)', exact:true}).click()
    ]);
    assert.equal(zip.suggestedFilename(), 'Audit_Nokia_SR_OS.zip');
    const archive = await readFile(await zip.path());
    assert.equal(archive.readUInt32LE(0), 0x04034b50);
    assert.ok(archive.includes('normalized.json') && archive.includes('audit.json') && archive.includes('report.html'));
    assert.ok(!archive.includes('test-only-'));
    assert.deepEqual(errors, []);
    console.log('Nokia browser: import, analysis, filters, evidence, and 4 downloads passed');
  } finally {
    await browser?.close();
    worker.kill();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
