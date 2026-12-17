// Execute the actual page script, including report helpers, with a synthetic API fixture.
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
const elements = new Map();
const el = () => ({value:'', style:{}, children:[], classList:{add(){},remove(){}},
  append(...nodes){this.children.push(...nodes)}, replaceChildren(...nodes){this.children=nodes},
  addEventListener(){}, setAttribute(){}, querySelectorAll(){return []}});
function get(id) {
  if (!elements.has(id)) elements.set(id,el());
  return elements.get(id);
}
get('family').value='ios';
let request;
const ctx = vm.createContext({document:{getElementById:get, createElement:el, querySelector:get,
    querySelectorAll:()=>[],addEventListener(){}}, window:{addEventListener(){}}, data,
  TextEncoder,TextDecoder,AbortController,console,Option:el,setTimeout,clearTimeout});
const execute = code => vm.runInContext(code,ctx);
execute(fs.readFileSync('web/index.html','utf8').match(/<script>([\s\S]*?)<\/script>/)[1]);
if (process.argv[2]==='html') {
  data.audit.findings[0].reason = '<img src=x onerror=alert(1)>';
  process.stdout.write(execute(`report=data.audit; normalized=data.normalized; provenance=data.provenance;
    diagnostics=[]; manifest={rules:[]}; generateHTMLReport()`));
} else {
  ctx.post = async (url,options) => {request=JSON.parse(options.body);return data};
  execute(`source.value='hostname LAB\\nend\\n'; fetchJson=post; loadManifestAndCatalog=async()=>true;
    renderCode=renderFindings=()=>{}; treeNode=()=>document.createElement('div'); runNormalize()`).then(()=>{
    assert.equal(request.input_completeness,'complete');
    assert.equal(request.audit_mode,'enriched');
    assert.equal(Number(get('kpi-review').textContent),data.audit.counts.NEEDS_REVIEW);
    assert.equal(Number(get('kpi-total').textContent),90);
    assert.equal(data.audit.execution_counts.MANUAL,3);
    assert.equal(get('export-report').disabled,false);
    process.stdout.write('ok');
  });
}
