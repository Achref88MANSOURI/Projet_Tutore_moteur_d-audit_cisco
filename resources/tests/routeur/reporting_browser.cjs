// Run from routeur with Playwright and a local Chromium-compatible browser.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {chromium} = require('playwright');

async function main() {
  const browser = await chromium.launch({executablePath:process.env.NOKIA_TEST_BROWSER || undefined});
  try {
    const page = await browser.newPage({viewport:{width:1200,height:900}});
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('request', req => { if (!req.url().startsWith('file:')) errors.push(req.url()); });
    await page.context().setOffline(true);
    const open = file => page.goto(pathToFileURL(path.resolve(file)).href);
    if (process.env.REPORT_SCREENSHOTS) {
      await open('../resources/cisco/iosxe17/results/Demonstration_Cisco_IOS_XE17/02_Agence_Ecarts_Securite/report.html');
      await page.screenshot({path:'tmp/reference.png'});
    }
    for (const vendor of ['juniper','huawei','nokia']) {
      const root = '../resources/documentation/routeur/reporting/examples/' + vendor;
      const report = JSON.parse(fs.readFileSync(root + '/report.json','utf8'));
      await open(root + '/report.html');
      const count = () => page.locator('.control:visible').count();
      assert.equal(await count(), report.findings.length);
      assert.equal(await page.locator('#filters').isVisible(), true);
      if (process.env.REPORT_SCREENSHOTS) await page.screenshot({path:'tmp/' + vendor + '.png'});
      if (process.env.REPORT_SCREENSHOTS) {
        const target = vendor === 'huawei' ? page.locator('.control').filter({hasText:'VTY 0–14'}).first()
          : page.locator('.control').first();
        await target.evaluate(item => {item.open = true; item.scrollIntoView();});
        await page.screenshot({path:'tmp/detail-' + vendor + '.png'});
        await target.evaluate(item => item.open = false);
      }
      const first = report.findings[0];
      await page.fill('#search', first.check_id);
      assert.ok(await count() > 0);
      await page.fill('#search', 'absent-999999');
      assert.equal(await count(), 0);
      await page.click('#ecarts a');
      assert.equal(await page.locator('.control[open]').count(), 1);
      assert.equal(await count(), report.findings.length);
      await page.click('#collapse');
      await page.selectOption('#family-filter', first.family);
      await page.selectOption('#status-filter', first.status);
      if (first.severity) await page.selectOption('#severity-filter', first.severity);
      const expected = report.findings.filter(f => f.family === first.family && f.status === first.status &&
        (!first.severity || f.severity === first.severity)).length;
      assert.equal(await count(), expected);
      await page.click('#expand');
      assert.equal(await page.locator('.control[open]').count(), expected);
      await page.click('#collapse');
      assert.equal(await page.locator('.control[open]').count(), 0);
      await page.setViewportSize({width:375,height:760});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.setViewportSize({width:1200,height:900});
      await page.evaluate(() => window.dispatchEvent(new Event('beforeprint')));
      assert.equal(await page.locator('.control[open]').count(), report.findings.length);
      await page.evaluate(() => window.dispatchEvent(new Event('afterprint')));
      assert.equal(await count(), expected);
      const pdf = await page.pdf({format:'A4'});
      assert.ok(pdf.length > 10000);
      assert.equal(await count(), expected);
      assert.deepEqual(await page.evaluate(() => [...document.links].filter(a =>
        !document.getElementById(a.hash.slice(1))).map(a => a.hash)), []);
      console.log(vendor, report.findings.length, pdf.length);
    }
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
main().catch(error => {console.error(error); process.exitCode = 1;});
