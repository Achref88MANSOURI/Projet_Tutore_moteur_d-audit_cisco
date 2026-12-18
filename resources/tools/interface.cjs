const fs=require('fs'),path=require('path'),assert=require('assert/strict'),{chromium}=require('playwright');
const [url,dir,service]=process.argv.slice(2);
(async()=>{
 const browser=await chromium.launch({channel:'chrome',headless:true});
 try{
 const requests=JSON.parse(fs.readFileSync(path.join(dir,service+'_requests.json')));
 for(const [id,req] of Object.entries(requests)){
  if(id.startsWith('PRO')&&!id.startsWith('PRO01')) continue;
  const p=await browser.newPage(); p.setDefaultTimeout(120000);
  const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.goto(url);
  const proxy=service==='proxy';
  if(proxy){
   await p.getByRole('button',{name:'Faible',exact:true}).click();
   await p.waitForFunction(()=>document.querySelector('#filename').textContent==='weak.conf');
   await p.selectOption('#backend','ttp');
  }else{
   await p.selectOption('#family',req.os_family);
   await p.setInputFiles('#file',{name:id+(id==='nokia_sros'?'.json':'.conf'),mimeType:'text/plain',buffer:Buffer.from(req.configuration)});
  }
  const response=p.waitForResponse(r=>r.url().endsWith('/api/analyze'));
  await p.click(proxy?'#analyze':'#normalize');
  const r=await response;assert.equal(r.status(),200,id);
  fs.writeFileSync(path.join(dir,id+'-browser.json'),await r.body());
  const dedicated=['nokia_sros','huawei_vrp8'].includes(id);
  const exports=dedicated?['normalized.json','audit.json','report.html','report.json','Audit complet (ZIP)']:proxy?['audit','norm','csv','html']:['normalized','report','html','zip'];
  for(const key of exports){
   const download=p.waitForEvent('download');
   if(dedicated) await p.getByRole('button',{name:key,exact:true}).click();else await p.click('#export-'+key);const f=await download;
   await f.saveAs(path.join(dir,id+'-export-'+(key.includes('ZIP')?'zip':key)));
  }
  assert.deepEqual(errors,[]);console.log(id,'browser OK');await p.close();
 }
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
