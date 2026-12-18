// Focused UI harness: real page script and HTTP worker; minimal DOM, no browser dependency.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.value = ''; this.textContent = ''; this.style = {}; this.hidden = false; this.classList = {add(){}, remove(){}}; this.handlers = {}; }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(name, handler) { this.handlers[name] = handler; }
  querySelectorAll(selector) { return this.children.flatMap(c => c instanceof Element ? [...(selector.split(', ').includes(c.tagName) ? [c] : []), ...c.querySelectorAll(selector)] : []); }
  click() { return this.onclick?.() || this.handlers.click?.({}); }
  remove() {}
}
const elements = new Map();
const get = id => { if (!elements.has(id)) elements.set(id, new Element()); return elements.get(id); };
get('family').value = 'ios';
const document = {
  getElementById:get, createElement:tag => new Element(tag), body:new Element(),
  querySelector:selector => get(selector), querySelectorAll:() => [], addEventListener(){},
};
let failNext = false;
const requests = [];
const context = vm.createContext({
  document, window:{addEventListener(){}}, navigator:{}, console, TextEncoder, TextDecoder,
  AbortController, Blob, URL, setTimeout, clearTimeout,
  Option:function(text, value) { const el = new Element('option'); el.textContent = text; el.value = value; return el; },
  fetch:async (path, options) => {
    if (path === '/api/analyze') {
      requests.push(JSON.parse(options.body));
      if (failNext) { failNext = false; return {ok:false, status:500}; }
    }
    return fetch(process.env.UI_TEST_URL + path, options);
  },
});
const html = fs.readFileSync('web/index.html', 'utf8');
vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context, {filename:'web/index.html'});
// Historical display helpers are outside this focused DOM harness.
vm.runInContext(`renderFindings = () => {}; renderKPIs = () => {}; renderCode = () => {};
  treeNode = () => document.createElement('div');`, context);
const evaluate = code => vm.runInContext(code, context);
const file = text => ({name:'synthetic.txt', size:Buffer.byteLength(text), arrayBuffer:async () => new TextEncoder().encode(text).buffer});
context.configFile = file('version 15.4\nhostname R1\naaa new-model\naaa authentication login M local\nend\n');
const status = () => evaluate(`report.findings.find(f => f.check_id === 'CIS-1.2.8').status`);
async function importCapture(command, text, completeness = 'complete') {
  context.captureFile = file(text);
  context.command = command;
  context.completeness = completeness;
  await evaluate(`importShowFile(command, command.startsWith('show line') ? {command:'show line', arguments:command === 'show line' ? [] : ['1']} : {command, arguments:[]}, captureFile, completeness)`);
}

(async () => {
  await evaluate('loadFile(configFile)');
  await evaluate('runNormalize()');
  assert.equal(evaluate('report.findings.length'), 90);
  assert.equal(requests[0].audit_mode, 'enriched');
  assert.equal(requests[0].show_outputs.length, 0);
  assert.equal(requests[0].input_completeness, 'complete');
  assert.equal(get('supplement-panel').hidden, false);
  const inputs = () => get('supplement-list').querySelectorAll('input');
  assert(inputs().some(el => el['aria-label'] === 'Importer show line'));
  assert(inputs().some(el => el['aria-label'] === 'Importer show snmp user'));
  assert(inputs().some(el => el['aria-label'] === 'Importer show crypto key mypubkey rsa'));
  assert(inputs().some(el => el['aria-label'] === 'Importer show ip ssh'));
  const picker = get('show-picker-command');
  assert.deepEqual(picker.children.slice(1).map(option => option.value), Array.from(evaluate('catalogMeta.operational_input.supported_commands')));
  picker.value = 'show line';
  picker.handlers.change();
  assert.equal(get('show-picker-argument-label').hidden, false);
  assert.equal(get('show-picker-argument').required, false);
  assert.equal(get('supplement-list').querySelectorAll('select')[0].value, 'unknown');
  const inventory = 'R1#show line\nTty Typ Tx/Rx A Modem Roty AccO AccI Uses\n0 CTY - - - - - 0\n1 TTY - - - - - 0\n2 VTY - - - - - 0\nR1#';
  get('show-picker-file').files = [file(inventory)];
  get('show-picker-completeness').value = 'unknown';
  await get('show-picker').handlers.submit({preventDefault(){}});
  assert.equal(get('export-zip').disabled, true);
  await evaluate('runNormalize()');
  assert.equal(requests.at(-1).show_outputs[0].declared_completeness, 'unknown');
  assert.notEqual(status(), 'PASS');
  await importCapture('show line', inventory);
  await evaluate('runNormalize()');
  assert(inputs().some(el => el['aria-label'] === 'Importer show line 1'));
  const detail = timeout => `R1#show line 1\nLine 1, Location: "", Type: ""\nTimeouts: Idle Session   Idle EXEC   Modem Answer\n          never  ${timeout}  none\nR1#`;
  await importCapture('show line 1', detail('00:10:00'));
  await evaluate('runNormalize()');
  assert.equal(requests.at(-1).show_outputs.length, 2);
  assert.equal(status(), 'PASS');
  assert.equal(inputs().filter(el => el['aria-label'].startsWith('Importer show line')).length, 2); // Fulfilled captures remain replaceable.
  const before = evaluate('JSON.stringify(report)');
  failNext = true;
  await evaluate('runNormalize()');
  assert.equal(evaluate('JSON.stringify(report)'), before);
  assert.equal(get('export-report').disabled, false);
  assert.equal(evaluate('showCaptures.size'), 2);
  assert(get('norm-status').textContent.includes('dernier résultat conservé'));
  // Failed replacement must retain the previous capture, without exposing file contents.
  context.captureFile = {size:999999, arrayBuffer:async () => { throw Error('must not read'); }};
  await evaluate(`importShowFile('show line', {command:'show line', arguments:[]}, captureFile, 'complete')`);
  assert.equal(evaluate(`showCaptures.get('show line').output`), inventory);
  await importCapture('show line 1', detail('00:10:01'));
  await evaluate('runNormalize()');
  assert.equal(status(), 'FAIL');
  assert.equal(evaluate('report.findings.length'), 90);
  // Exercise the existing export handlers using updated results.
  evaluate(`downloadBlob = (blob, name) => { Object.assign(globalThis, {exportedBlob:blob, exportedName:name}); };`);
  get('export-report').onclick();
  assert.equal(evaluate('exportedName'), 'audit.json');
  const exportedJSON = await evaluate('exportedBlob.text()');
  assert.equal(JSON.parse(exportedJSON).findings.find(f => f.check_id === 'CIS-1.2.8').status, 'FAIL');
  assert(evaluate('generateHTMLReport()').includes('FAIL'));
  assert(!exportedJSON.includes('R1#show line'));
  get('snmp-required').value = 'false';
  get('snmp-notifications-required').value = 'false';
  await evaluate('runNormalize()');
  assert.equal(requests.at(-1).security_context.snmp_required, false);
  assert.equal(requests.at(-1).security_context.snmp_notifications_required, false);
  assert(inputs().some(el => el['aria-label'] === 'Importer show snmp'));
  await importCapture('show snmp', '%SNMP agent not enabled');
  await importCapture('show snmp user', 'User name: UI_USER_CANARY\nEngine ID: 80000009030000A38EB6F800\nstorage-type: nonvolatile active\nAuthentication Protocol: SHA\nPrivacy Protocol: AES256\nGroup-name: G');
  await evaluate('runNormalize()');
  assert.equal(requests.at(-1).show_outputs.length, 4);
  assert.equal(evaluate(`report.findings.find(f => f.check_id === 'CIS-1.5.1').status`), 'PASS');
  assert.equal(evaluate(`report.findings.find(f => f.check_id === 'CIS-1.5.10').status`), 'PASS');
  assert(!evaluate('JSON.stringify(operationalEvidence)').includes('UI_USER_CANARY'));
  get('export-report').onclick();
  assert((await evaluate('exportedBlob.text()')).includes('CIS-1.5.1'));
  await evaluate('loadFile(configFile)');
  assert.equal(evaluate('showCaptures.size'), 0);
  assert.equal(get('snmp-required').value, '');
  assert.equal(get('snmp-notifications-required').value, '');
  assert.equal(get('supplement-panel').hidden, true);
  context.demoFile = file(fs.readFileSync('../resources/tests/routeur/fixtures/ios15_context/demo.cfg', 'utf8'));
  await evaluate('loadFile(demoFile)');
  await evaluate('runNormalize()');
  const topology = get('ios-interfaces').querySelectorAll('select');
  assert.equal(topology.length, 4);
  assert(topology.every(el => el.value === ''));
  const change = (index, value) => { topology[index].value = value; topology[index].onchange(); };
  change(0, 'external');
  assert.equal(get('ios-confirm-label').hidden, true);
  assert.equal(evaluate('iosContext().high_risk_interfaces'), null);
  change(1, 'yes'); change(2, 'internal'); change(3, 'no');
  assert.equal(get('ios-confirm-label').hidden, false);
  get('ios-confirm').checked = true;
  get('ios-confirm').handlers.change();
  assert.equal(get('export-report').disabled, true);
  await evaluate('runNormalize()');
  const urpf = () => evaluate("report.findings.find(f => f.check_id === 'CIS-3.1.4').status");
  assert.equal(urpf(), 'PASS');
  assert.equal(get('export-evidence').disabled, false);
  get('export-evidence').onclick();
  const proof = JSON.parse(await evaluate('exportedBlob.text()'));
  assert.deepEqual(proof.security_context.external_interfaces, ['GigabitEthernet0/0']);
  assert.equal(proof.security_context.snapshot_id, requests.at(-1).security_context.snapshot_id);
  change(3, 'yes');
  assert.equal(get('ios-confirm').checked, false);
  assert.equal(get('export-evidence').disabled, true);
  await evaluate('runNormalize()');
  assert.equal(urpf(), 'FAIL');
  const invalid = {...requests.at(-1), configuration: requests.at(-1).configuration.replace('DEMO','OTHER')};
  const rejected = await fetch(process.env.UI_TEST_URL + '/api/analyze', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(invalid)
  });
  assert.equal(rejected.status, 400);
  await evaluate('loadFile(configFile)');
  assert.equal(evaluate('classifications.size'), 0);
  assert.equal(evaluate('iosContext().snapshot_id'), undefined);
  console.log('UI flow OK: initial, dynamic imports, retained captures, TTY/SNMP, business context, PASS/FAIL, HTTP failure, exports, reset (90 controls).');
})().catch(error => { console.error(error); process.exitCode = 1; });
