// Real Juniper page script with minimal DOM and the real local HTTP server.
// Invoked by test_juniper_integration.py through UI_TEST_URL.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
  constructor(tag = 'div') {
    this.tagName = tag.toLowerCase(); this.children = []; this.value = ''; this.textContent = '';
    this.innerHTML = ''; this.style = {}; this.hidden = false; this.disabled = false;
    this.required = false; this.files = []; this.dataset = {}; this.attributes = {};
    this.handlers = {}; this.classList = {add(){}, remove(){}, toggle(){}, contains(){return false;}};
  }
  append(...nodes) { for (const node of nodes) { if (node && typeof node === 'object') node.parentElement = this; this.children.push(node); } }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  setAttribute(name, value) { this.attributes[name] = value; this[name] = value; }
  addEventListener(name, handler) { this.handlers[name] = handler; }
  removeEventListener() {}
  querySelectorAll(selector) {
    const selectors = selector.split(',').map(s => s.trim());
    const match = node => selectors.some(s => s === node.tagName || s === '.' + node.className ||
      s === '.control' && node.classList.contains('control'));
    return this.children.flatMap(child => child instanceof Element ? [...(match(child) ? [child] : []), ...child.querySelectorAll(selector)] : []);
  }
  querySelector() { return null; }
  closest() { return null; }
  focus() {}
  click() { return this.onclick?.() || this.handlers.click?.({preventDefault(){}}); }
  remove() { if (this.parentElement) this.parentElement.children = this.parentElement.children.filter(node => node !== this); }
}

const elements = new Map();
const get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
get('family').value = 'junos';
const document = {
  getElementById: get,
  createElement: tag => new Element(tag),
  body: new Element('body'),
  querySelector: selector => get(selector),
  querySelectorAll: () => [],
  addEventListener() {},
};
const requests = [];
const context = vm.createContext({
  document, window: {addEventListener() {}}, navigator: {}, console,
  TextEncoder, TextDecoder, AbortController, Blob, URL, setTimeout, clearTimeout,
  Option: function(text, value) { const option = new Element('option'); option.textContent = text; option.value = value; return option; },
  fetch: async (pathname, options = {}) => {
    if (pathname === '/api/analyze') requests.push(JSON.parse(options.body));
    return fetch(process.env.UI_TEST_URL + pathname, options);
  },
});
const html = fs.readFileSync(path.join(__dirname, '../../..', 'routeur', 'web', 'index.html'), 'utf8');
vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context, {filename: 'web/index.html'});
vm.runInContext(`renderFindings = () => {}; renderKPIs = () => {}; renderCode = () => {};
  treeNode = () => document.createElement('div'); renderDiagnostics = () => {}; renderSupplement = () => {};`, context);
const evaluate = code => vm.runInContext(code, context);
const file = text => ({name: 'synthetic-version.txt', size: Buffer.byteLength(text),
  arrayBuffer: async () => new TextEncoder().encode(text).buffer});

(async () => {
  await evaluate('metadataRequest.pending');
  const configuration = fs.readFileSync(path.join(__dirname, 'juniper_fixtures', 'scenarios', 'enriched.conf'), 'utf8');
  context.configurationFile = file(configuration);
  await evaluate('loadFile(configurationFile)');
  get('junos-source').value = 'committed';
  get('junos-completeness').value = 'complete';
  get('junos-profile').value = '2';
  get('junos-context').value = JSON.stringify({oob_management_interfaces: ['fxp0.0']});
  get('junos-capture-host').value = 'OBS-LAB';
  evaluate('updateNormalizeButton()');
  await evaluate('runNormalize()');

  assert.equal(requests[0].benchmark, 'CIS_JUNIPER_OS_V2_1_0');
  assert.equal(requests[0].os_family, 'junos');
  assert.equal(requests[0].configuration_source, 'committed');
  assert.equal(requests[0].input_completeness, 'complete');
  assert.equal(requests[0].profile_level, 2);
  assert.equal(requests[0].business_context.oob_management_interfaces[0], 'fxp0.0');
  assert.equal(requests[0].audit_mode, 'configuration_only');
  assert.equal(evaluate('report?.findings?.length'), 178, evaluate("$('message').textContent + ' | ' + $('norm-status').textContent"));
  assert.equal(evaluate("report.findings.find(f => f.check_id === 'CIS-6.6.1.2').status"), 'NEEDS_REVIEW');
  assert.equal(evaluate('provenance.state'), 'AVAILABLE');

  const versionCapture = JSON.parse(fs.readFileSync(path.join(__dirname, 'juniper_fixtures', 'scenarios', 'enriched_version.json'), 'utf8'))[0];
  context.captureFile = file(versionCapture.output);
  context.captureCommand = versionCapture.command;
  await evaluate("importShowFile(captureCommand, {command:captureCommand, arguments:[]}, captureFile, 'complete')");
  await evaluate('runNormalize(true)');
  assert.equal(requests.at(-1).audit_mode, 'enriched');
  assert.equal(requests.at(-1).configuration_source, 'committed');
  assert.equal(requests.at(-1).show_outputs.length, 1);
  assert.equal(requests.at(-1).show_outputs[0].device_hostname, 'OBS-LAB');
  assert.equal(evaluate("report.findings.find(f => f.check_id === 'CIS-6.6.1.2').status"), 'PASS', JSON.stringify({finding:evaluate("report.findings.find(f => f.check_id === 'CIS-6.6.1.2')"), capture:evaluate('operationalEvidence?.captures?.[0]'), request:requests.at(-1)}));
  assert.equal(evaluate('operationalEvidence.captures[0].identity'), 'MATCHED');
  assert.equal(evaluate('provenance.state'), 'AVAILABLE');

  const bgpOrigin = evaluate("findingOrigin(report.findings.find(f => f.check_id === 'CIS-4.1.1'))");
  assert(bgpOrigin);

  evaluate(`downloadBlob = (blob, name) => { Object.assign(globalThis, {exportedBlob:blob, exportedName:name}); };`);
  get('export-report').onclick();
  assert.equal(evaluate('exportedName'), 'audit.json');
  const auditJSON = await evaluate('exportedBlob.text()');
  assert.equal(JSON.parse(auditJSON).findings.length, 178);
  assert(!auditJSON.includes('synthetic-only'));
  get('export-normalized').onclick();
  assert.equal(evaluate('exportedName'), 'normalized.json');
  const normalizedJSON = await evaluate('exportedBlob.text()');
  assert(!normalizedJSON.includes('synthetic-only'));
  get('export-projection').onclick();
  assert.equal(evaluate('exportedName'), 'report.json');
  const projection = JSON.parse(await evaluate('exportedBlob.text()'));
  assert.equal(projection.findings.length, 178);
  assert.equal(projection.metadata.mode, 'enriched');
  get('export-html').onclick();
  assert.equal(evaluate('exportedName'), 'report.html');
  assert((await evaluate('exportedBlob.text()')).includes('CIS-6.6.1.2'));
  get('export-zip').onclick();
  assert(String(evaluate('exportedBlob.type')).includes('application/zip'));
  const zip = Buffer.from(await evaluate('exportedBlob.arrayBuffer()'));
  assert.equal(zip.subarray(0, 2).toString('ascii'), 'PK');
  assert(zip.includes(Buffer.from('audit.json')));
  assert(zip.includes(Buffer.from('report.json')));
  assert(zip.includes(Buffer.from('normalized.json')));
  assert(!zip.includes(Buffer.from('synthetic-only')));
  assert(requests.length === 2);
  console.log('Juniper UI flow OK: real HTTP, source/profile/context, show-version qualification, proof, JSON/HTML/ZIP exports.');
})().catch(error => { console.error(error); process.exitCode = 1; });
