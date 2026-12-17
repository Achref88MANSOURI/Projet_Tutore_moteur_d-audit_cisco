// Real browser only. Requests and downloads stay in the local acceptance directory.
const {chromium}=require('playwright');
const fs=require('node:fs'), path=require('node:path'), assert=require('node:assert/strict');
const [url,out,corpus]=process.argv.slice(2);
const fixtures=['PRO01_EDGE/nominal','PRO02_BRANCH/legacy','PRO03_CONTEXT/partenaire','PRO03_CONTEXT/interne',
  'PRO04_DC/preuve_perimee','PRO04_DC/preuve_reconciliee','PRO05_OT/avant','PRO05_OT/apres'];
const oracle=JSON.parse(fs.readFileSync(path.join(__dirname,'ios15_policy_oracle.json')));
const proof={rounds:[],images:[],errors:[],journeys:[],exports:[]};
fs.mkdirSync(out,{recursive:true});
const file=(...p)=>path.join(out,...p);
const write=(name,val)=>fs.writeFileSync(file(name+'.json'),JSON.stringify(val));
const fixture=(i,n)=>path.join(corpus,fixtures[i],n);
const values=i=> {
  const n=fixtures[i][4],ip='10.'+n+n+'.10.';
  return ['10.0.0.0/8',ip+'0/24',ip+'20',ip+'20',i===0||[4,5].includes(i)?'authentication linkup':''];
};
const why=(x,id)=>x.contextual_policy.results.find(r=>r.control_id===id).reason;
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 proof.browser=browser.version();
 try {
  const page=await browser.newPage({viewport:{width:1920,height:1080},acceptDownloads:true});
  const at=s=>page.locator(s);
  page.setDefaultTimeout(25000);
  await page.route('**/*',r=>r.request().url().startsWith(url+'/')?r.continue():r.abort());
  page.on('pageerror',e=>{proof.errors.push(e.message);console.log(e.message)});
  await page.goto(url);
  let last,round;
  async function shot(id,selector,associated=round){
    await at(selector).first().evaluate((el,block)=>el.scrollIntoView({block,behavior:'instant'}),id==='01-initial'?'start':'center');
    await page.screenshot({path:file(id+'.png'),animations:'disabled',mask:[at('#source'),at('[aria-labelledby="norm-title"]')],maskColor:'#e5ebe9'});
    proof.images.push({id,round:associated});
  }
  async function parity(x,view){
    const cp=x.contextual_policy;
    const container=view.locator('.policy-json');
    assert.deepEqual(JSON.parse(await container.textContent()),{contextual_policy:cp,security_context:x.operational_evidence.security_context});
    for(const r of cp.results){
      const card=view.locator('[data-policy="'+r.evaluation_id+'"]');
      const content=await card.innerText();
      const finding=x.audit.findings.find(f=>f.check_id==='CIS-'+r.control_id);
      for(const v of [r.status,r.applicability,r.reason,finding.status,...r.configuration_proofs,...r.operational_sources,
          ...r.limitations,...r.context_fields,...cp.needs.filter(n=>n.evaluation_id===r.evaluation_id).map(n=>n.resolution)])
        assert(content.includes(v),r.control_id+' '+v);
    }
  }
  async function run(label,button='reaudit'){
    const pending=page.waitForResponse(r=>r.url()===url+'/api/analyze',{timeout:130000});
    await at('#'+button).click();
    const res=await pending;
    const q=res.request().postDataJSON();
    round=label;
    write(round+'-request',q);
    const x=await res.json();
    write(round+'-response',x);
    assert.equal(res.status(),200,round+' '+res.status());
    await page.waitForFunction(()=>!document.querySelector('#export-report').disabled,null,{timeout:30000});
    assert.equal(await at('#kpi-total').innerText(),'90');
    if(q.security_policy){
      assert.deepEqual(x.contextual_policy.security_policy,q.security_policy);
      assert.deepEqual(x.audit_export.contextual_policy,x.contextual_policy);
      await parity(x,page);
    } else assert(!x.contextual_policy);
    console.log(round,x.contextual_policy?.results.map(r=>r.reason).join(',')||'initial');
    proof.rounds.push(round);
    write('proof',proof);
    last=x;
    return x;
  }
  async function load(i,label){
    await at('#file').setInputFiles(i===-1?file('..','sample.txt'):fixture(i,'configuration.txt'));
    await page.waitForFunction(()=>!document.querySelector('#normalize').disabled);
    assert(!await at('#policy-enable').isChecked());
    assert(await at('#export-report').isDisabled());
    return run(label,'normalize');
  }
  async function policy(vals){
    if(!await at('#policy-enable').isChecked()) await at('#policy-enable').check();
    for(const [i,v] of vals.entries()){
      await at('#s'+i).selectOption(v?'complete':'');
      if(v)await at('#p'+i).fill(v);
    }
    assert(await at('#export-report').isDisabled());
  }
  async function classify(i){
    const c=i<0?{external_interfaces:['GigabitEthernet0/0'],high_risk_interfaces:[],
      snmp_required:true,snmp_notifications_required:true}:JSON.parse(fs.readFileSync(fixture(i,'contexte.json'),'utf8').replace(/^\uFEFF/,''));
    await at('#snmp-required').selectOption(String(c.snmp_required));
    await at('#snmp-notifications-required').selectOption(String(c.snmp_notifications_required));
    for(const name of last.normalized.interfaces.map(r=>r.name)){
      await at('[aria-label="Rôle · '+name+'"]').selectOption(c.external_interfaces.includes(name)?'external':'internal');
      await at('[aria-label="Risque élevé · '+name+'"]').selectOption(c.high_risk_interfaces.includes(name)?'yes':'no');
    }
    await at('#ios-confirm').check();
  }
  async function upload(i,cmd){
    const txt=fixture(i,'show/'+cmd.replaceAll(' ','_')+'.txt');
    const input=at('[aria-label="Importer '+cmd+'"]');
    if(await input.count()){
      await at('[aria-label="Complétude '+cmd+'"]').selectOption('complete');
      await input.setInputFiles(txt);
    } else {
      assert.equal(cmd,'show version');
      if(!await at('#show-picker-command').isVisible())await at('.capture-picker summary').click();
      await at('#show-picker-command').selectOption(cmd);
      await at('#show-picker-completeness').selectOption('complete');
      await at('#show-picker-file').setInputFiles(txt);
      await at('#show-picker-add').click();
    }
    await page.waitForFunction(()=>!document.querySelector('#reaudit').disabled);
    assert(await at('#export-report').isDisabled());
  }
  async function follow(i,label){
    const seen=new Set(['show version']);
    for(let step=1;step<=4;step++){
      let count=0;
      for(const n of last.operational_evidence.needs){
        if(!n.target)continue;
        const cmd=[n.target.command,...n.target.arguments].join(' ');
        if(seen.has(cmd)||!fs.existsSync(fixture(i,'show/'+cmd.replaceAll(' ','_')+'.txt')))continue;
        seen.add(cmd);
        await upload(i,cmd);count++;
      }
      if(!count)return;
      await run(label+'-show'+step);
    }
  }
  function check(i){
    const k=fixtures[i].split('/').find(v=>oracle.corpus[v]);
    for(const s of oracle.corpus[k].split(',')){
      const [id,r]=s.split(' ');
      assert.equal(why(last,id),r,k+' '+id);
    }
  }
  async function downloads(){
    const x=last, directory=file(round);
    fs.mkdirSync(directory,{recursive:true});
    for(const id of ['normalized','report','evidence','html','zip']){
      const pending=page.waitForEvent('download');
      await at('#export-'+id).click();
      const dl=await pending,name=path.join(directory,id);
      await dl.saveAs(name);
      const data=fs.readFileSync(name);
      if(id==='normalized')assert.deepEqual(JSON.parse(data),x.normalized);
      if(['report','evidence'].includes(id))assert.deepEqual(JSON.parse(data),
        {...(id==='report'?x.audit:x.operational_evidence),contextual_policy:x.contextual_policy,security_context:x.operational_evidence.security_context});
      if(id==='html'){
        const html=await browser.newPage({javaScriptEnabled:false});
        await html.setContent(data.toString());
        await parity(x,html);
        const rows=await html.locator('details.control').evaluateAll(list=>list.map(n=>[n.dataset.checkId,n.dataset.status,n.dataset.applicability,n.textContent]));
        assert.equal(rows.length,90);
        for(const r of x.audit.findings){
          const row=rows.find(f=>f[0]===r.check_id);
          assert.deepEqual(row.slice(1,3),[r.status,r.applicability]);
          assert(row[3].includes(r.reason));
        }
        await html.close();
      }
    }
    proof.exports.push(round);
  }
  await load(0,'UI01-initial');
  // Characterize the unextended download independently of the opt-in projection.
  const legacyDownload=page.waitForEvent('download');
  await at('#export-report').click();
  await (await legacyDownload).saveAs(file('legacy-report.json'));
  assert.deepEqual(JSON.parse(fs.readFileSync(file('legacy-report.json'))),last.audit);
  proof.legacyDownload=true;
  await shot('01-initial','#audit-title');
  await at('#policy-enable').check();
  await shot('03-policy','#policy-box','UI01-input');
  await classify(0);
  await shot('02-topology','#ios-topology','UI01-input');
  for(let i=0;i<5;i++){
    await at('#s'+i).selectOption('complete');
    await at('#p'+i).fill(values(0)[i]);
    await shot('0'+(4+i)+'-input','#p'+i,'UI01-input');
  }
  await upload(0,'show version');
  await shot('09-capture','.capture-picker','UI01-input');
  await run('UI01-input');await follow(0,'UI01');check(0);
  const nominal=last;
  const card=id=>'[data-policy="IOS15-'+id+'"]';
  await shot('10-association',card('3.2.2'));await shot('14-snmp',card('1.5.5'));
  await shot('17-review',card('1.2.5'));await downloads();
  proof.journeys.push('UI01');
  await policy(['10.0.0.0/8','10.11.10.0/25','10.11.10.21','10.11.10.21','linkup']);
  await run('UI02');
  assert.deepEqual(last.audit.findings,nominal.audit.findings);
  assert.equal(why(last,'1.5.7'),'UNAPPROVED');
  await shot('15-destination',card('1.5.7'));await shot('18-official',card('1.5.5'));
  await downloads();proof.journeys.push('UI02');
  for(const [i,label] of [[2,'UI03-partner'],[3,'UI03-internal'],[1,'UI04'],[4,'UI05-stale'],[5,'UI05-fixed'],[6,'UI06-before'],[7,'UI06-after']]){
    if(i!==3 && i!==5)await load(i,label+'-initial');
    await policy(i===1?['10.0.0.0/8','10.22.10.1','10.22.10.1','10.22.10.1','']:values(i));
    await classify(i);
    if(i!==3)await upload(i,'show version');
    await run(label);
    if(i!==4)await follow(i,label);
    check(i);
    if([3,1,5,7].includes(i))proof.journeys.push(label.slice(0,4));
  }
  await at('#s1').selectOption('');
  await run('UI07');
  assert(!('authorized_vty_sources' in last.contextual_policy.security_policy));
  proof.journeys.push('UI07');
  await load(-1,'UI08');
  assert.equal(last.operational_evidence.captures.length,0);
  proof.journeys.push('UI08');
  await at('#policy-enable').check();
  const catalog=page.waitForResponse(r=>r.url().includes('/api/catalog?benchmark=CIS_IOS_XE_17'));
  await at('#family').selectOption('iosxe');
  assert.equal((await catalog).status(),200);
  await page.waitForLoadState('networkidle');
  assert(!await at('#policy-enable').isChecked());
  assert(!await at('#policy-box').isVisible());
  assert(await at('#export-report').isDisabled());
  proof.journeys.push('UI09');
  await at('#family').selectOption('ios');await load(-1,'UI10');
  proof.journeys.push('UI10');
  const good=['203.0.113.0/24','10.1.0.0/24','10.1.0.0/24','192.0.2.1','authentication linkup'];
  await policy(good);await classify(-1);
  await at('#p1').fill('300.0.0.1');await at('#reaudit').click();
  assert(await at('#err1').innerText());assert(await at('#export-report').isDisabled());
  await at('#p1').fill(good[1]);await run('UI11');
  assert(last.contextual_policy.results.every(r=>r.status==='PASS'));
  await shot('11-prefix',card('3.2.1'));await shot('12-vty',card('1.2.5'));
  proof.journeys.push('UI11');
  await at('#p1').fill('10.1.0.0/25');await at('#p4').fill('coldstart');
  await page.route('**/api/analyze',r=>r.fulfill({status:503,contentType:'application/json',body:'{"error":"test"}'}),{times:1});
  const error=page.waitForResponse(r=>r.status()===503);await at('#reaudit').click();await error;
  await page.waitForFunction(()=>!document.querySelector('#reaudit').disabled);
  assert(await at('#export-report').isDisabled());
  await run('UI12-recovered');
  assert.equal(why(last,'1.2.4'),'EXCESS');assert.equal(why(last,'1.5.8'),'NOT_ENABLED');
  await shot('13-vty-excess',card('1.2.4'));await shot('16-notification',card('1.5.8'));
  await shot('19-final','#policy-panel h2');await shot('20-exports','#export-title');
  await downloads();
  // Hold a genuine completed response while switching equipment, then release it.
  let signal, release;
  const sent=new Promise(resolve=>{signal=resolve});
  const gate=new Promise(resolve=>{release=resolve});
  await page.route('**/api/analyze',async route=>{
    const result=await route.fetch({timeout:120000});
    assert.equal(result.status(),200);
    signal();
    await gate;
    try{await route.fulfill({response:result});}catch(e){if(!/abort|closed|cancel/i.test(e.message))throw e;}
  },{times:1});
  await at('#reaudit').click();
  await sent;
  await at('#file').setInputFiles(fixture(0,'configuration.txt'));
  await page.waitForFunction(()=>!document.querySelector('#normalize').disabled);
  release();
  await page.waitForLoadState('networkidle');
  assert(await at('#policy-panel').isHidden());
  assert(await at('#export-report').isDisabled());
  assert(!await at('#policy-enable').isChecked());
  proof.lateResponseDiscarded=true;
  proof.journeys.push('UI12');
  assert.equal(proof.images.length,20);
  assert.deepEqual(proof.errors,[]);
  proof.success=true;
 } finally {write('proof',proof);await browser.close();}
})().catch(e=>{console.error(e.stack.slice(0,950));process.exitCode=1;});
