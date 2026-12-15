// Exercise the actual page script, HTTP handler and local Huawei producer.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const elements = new Map();
function get(id) {
  if (!elements.has(id)) elements.set(id, {
    value:'', hidden:false, style:{}, children:[], handlers:{}, classList:{add(){}, remove(){}},
    addEventListener(event, fn){this.handlers[event]=fn;}, setAttribute(key,v){this[key]=v;},
    replaceChildren(...nodes){this.children=nodes;}, append(...nodes){this.children.push(...nodes);},
    querySelectorAll(){return [];},
  });
  return elements.get(id);
}
get('family').value = 'ios';
const context = vm.createContext({
  document:{getElementById:get, createElement:()=>get(Symbol()), querySelector:get,
            querySelectorAll:()=>[], addEventListener(){}},
  window:{addEventListener(){}}, navigator:{}, console, TextEncoder, TextDecoder, Option:function(){},
  AbortController, Blob, URL, setTimeout, clearTimeout,
  fetch:(path,options)=>fetch(process.env.UI_TEST_URL+path,options),
});
const html = fs.readFileSync('web/index.html','utf8');
vm.runInContext(html.match(/<script>([\s\S]*?)<\/script>/)[1],context);
(async () => {
  get('family').value='huawei_vrp8';
  get('family').handlers.change();
  get('source').value='sysname offline\nundo telnet server enable\n';
  get('source').handlers.input();
  await vm.runInContext('runNormalize()',context);
  assert.equal(get('huawei-panel').hidden,false);
  assert.match(get('huawei-report').srcdoc,/data-check-id="MP-02" data-status="PASS"/);
  assert.equal(get('huawei-files').children.length,3);
  get('source').handlers.input();
  assert.equal(get('huawei-panel').hidden,true);
})().catch(e=>{console.error(e);process.exitCode=1;});
