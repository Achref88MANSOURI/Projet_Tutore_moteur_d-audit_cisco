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
    page.on('console', message => {
      if (message.type() === 'error' && message.text().includes('Content Security Policy')) {
        errors.push('CSP violation');
      }
    });
    page.on('pageerror', error => errors.push(error.message));
    await page.route('**/*', route => route.request().url().startsWith(base + '/') ? route.continue() : route.abort());
    await Promise.all([
      page.waitForResponse(response => response.url().includes('/api/catalog?benchmark=CIS_IOS15_V4_1_1')
        && response.ok()).then(response => response.finished()),
      page.goto(base)
    ]);
    await page.selectOption('#family', 'nokia_sros');
    await page.setInputFiles('#file', '../resources/tests/routeur/nokia_fixtures/audit_input.json');
    await page.click('#normalize');
    await page.locator('#nokia-panel').waitFor({state:'visible'});
    const frame = page.frameLocator('#nokia-report');
    await frame.locator('#filters').waitFor({state:'visible'});
    assert.equal(await frame.locator('.control').count(), 58);
    assert.equal(await frame.locator('.control[data-status="PASS"]').count(), 41);
    assert.equal(await frame.locator('#limites details').filter({hasText:'Exigences sans prédicat'}).locator('tbody tr').count(), 78);
    assert.equal(await page.locator('#supplement-panel').isVisible(), false);
    assert.equal(await page.locator('#code').isVisible(), true);
    assert.match(await page.locator('#code').textContent(), /nokia-conf:configure/);
    await frame.locator('#status-filter').selectOption('FAIL');
    assert.equal(await frame.locator('.control:visible').count(), 7);
    assert.equal(await frame.getByText(/NOK-HARD-SSH-EMPTY/).last().isVisible(), true);
    await frame.locator('#status-filter').selectOption('PASS');
    await frame.locator('#severity-filter').selectOption('high');
    const high = await frame.locator('.control:visible').count();
    assert.ok(high > 0 && high < 40);
    const finding = frame.locator('.control:visible').first();
    await finding.locator('summary').first().click();
    assert.equal(await finding.getByText('Preuves et motifs', {exact:true}).first().isVisible(), true);
    assert.equal(await finding.getByText('Remédiation de référence', {exact:true}).first().isVisible(), true);
    for (const name of ['normalized.json', 'audit.json', 'report.html', 'report.json']) {
      const [download] = await Promise.all([
        page.waitForEvent('download'), page.getByRole('button', {name, exact:true}).click()
      ]);
      assert.equal(download.suggestedFilename(), name);
      const content = await readFile(await download.path(), 'utf8');
      assert.doesNotMatch(content, /test-only-/);
      if (name === 'audit.json') {
        assert.equal(JSON.parse(content).summary.PASS, 42);
        assert.deepEqual(JSON.parse(content).summary_by_source.LOCAL_HARDENING,
          {FAIL:4, NEEDS_REVIEW:1, PASS:1, NOT_APPLICABLE:3});
      }
      if (name === 'normalized.json') assert.ok(JSON.parse(content).native['nokia-conf:configure']);
      if (name === 'report.json') assert.equal(JSON.parse(content).scope.total, 58);
      if (name === 'report.html') assert.match(content, /Nokia SR OS 25.7/);
    }
    const [zip] = await Promise.all([
      page.waitForEvent('download'), page.getByRole('button', {name:'Audit complet (ZIP)', exact:true}).click()
    ]);
    assert.equal(zip.suggestedFilename(), 'Audit_Nokia_SR_OS.zip');
    const archive = await readFile(await zip.path());
    assert.equal(archive.readUInt32LE(0), 0x04034b50);
    assert.ok(archive.includes('normalized.json') && archive.includes('audit.json') && archive.includes('report.html') && archive.includes('report.json'));
    assert.ok(!archive.includes('test-only-'));
    await frame.locator('#ecarts a').first().click();
    assert.equal(await frame.locator('.control[open][data-status="FAIL"]').count(), 1);
    await page.selectOption('#family', 'huawei_vrp8');
    await page.setInputFiles('#file', {name:'example.cfg', mimeType:'text/plain',
      buffer:Buffer.from('sysname offline\nundo telnet server enable\nreturn\n')});
    await page.click('#normalize');
    const huawei = page.frameLocator('#huawei-report');
    await huawei.locator('#filters').waitFor({state:'visible'});
    assert.equal(await huawei.locator('.control').count(), 69);
    await huawei.locator('#status-filter').selectOption('PASS');
    assert.equal(await huawei.locator('.control:visible').count(), 7);
    assert.deepEqual(errors, []);
    console.log('Nokia and Huawei dashboards, filters, anchors, evidence and 5 Nokia downloads passed');
  } finally {
    await browser?.close();
    worker.kill();
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
