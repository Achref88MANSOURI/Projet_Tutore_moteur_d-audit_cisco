from pathlib import Path
from playwright.sync_api import sync_playwright
import subprocess,sys,json,tempfile,csv,os
root=Path(__file__).resolve().parents[3]/'proxy'; p=subprocess.Popen([sys.executable,'webapp.py','--port','0'],stdout=subprocess.PIPE,text=True,cwd=root)
try:
    url=p.stdout.readline().strip().split()[-1]; print(url)
    with sync_playwright() as w:
        b=w.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None,headless=True); page=b.new_page(viewport={'width':1440,'height':1050},accept_downloads=True); errors=[]; page.on('pageerror',lambda e:errors.append(str(e))); page.on('console',lambda m:errors.append(m.text) if m.type=='error' and '422' not in m.text else None)
        page.goto(url);page.wait_for_function("document.querySelector('#health').textContent.includes('Moteur local')"); page.select_option('#backend','python-reference');page.get_by_role('button',name='Faible',exact=True).click();page.wait_for_function("document.querySelector('#filename').textContent==='weak.conf'");page.click('#analyze');page.wait_for_selector('#results',state='visible');assert page.locator('#findings tr').count()==40;assert '40' in page.locator('#kpis').inner_text();(root/'outputs').mkdir(exist_ok=True);page.screenshot(path=str(root/'outputs/ui-preview.png'),full_page=True)
        page.select_option('#status','FAIL');assert page.locator('#findings tr').count()==17;page.locator('#findings button').first.click();assert page.locator('.proof-row').count()==1;assert page.locator('.proof-row').inner_text();page.locator('#findings button').first.click();assert page.locator('.proof-row').count()==0
        page.click('#reset');page.fill('#search','2.4.3');assert page.locator('#findings tr').count()==1;page.click('#tree-tab');assert page.locator('#tree details').count()>1;page.click('#code-tab');assert 'schema_version' in page.locator('#code').inner_text()
        with tempfile.TemporaryDirectory() as tmp:
            for id,name in [('export-audit','audit.json'),('export-norm','normalized.json'),('export-csv','audit.csv'),('export-html','audit.html')]:
                with page.expect_download() as di:page.click('#'+id)
                d=di.value; assert d.suggested_filename==name; dest=Path(tmp)/name;d.save_as(dest)
                if id=='export-audit':assert json.loads(dest.read_text())['summary']['FAIL']==17
                if id=='export-norm':assert json.loads(dest.read_text())['backend']=='python-reference'
                if id=='export-csv':assert len(list(csv.DictReader(dest.open(encoding='utf-8-sig'))))==40
                if id=='export-html':assert '<script' not in dest.read_text() and 'Audit NGINX' in dest.read_text()
        page.select_option('#level','1');assert page.locator('#results').is_hidden();page.click('#analyze');page.wait_for_selector('#results',state='visible');assert page.locator('#findings tr').count()==36
        page.select_option('#level','2');page.get_by_role('button',name='Incomplète',exact=True).click();page.wait_for_function("document.querySelector('#filename').textContent==='incomplete.conf'");page.click('#analyze');page.wait_for_selector('#results',state='visible');page.select_option('#status','NEEDS_REVIEW');assert page.locator('#findings tr').count()==40
        page.select_option('#format','bundle');page.locator('#folder').set_input_files(str(root.parent/'resources/nginx/corpus/synthetic/multifile'));page.wait_for_function("document.querySelector('#bundle-info').textContent.includes('2 fichiers')");page.select_option('#completeness','complete');page.click('#analyze');page.wait_for_selector('#results',state='visible');assert 'resolved_in_supplied_files' in page.locator('#code').inner_text()
        page.select_option('#format','dump');page.fill('#source','# configuration file /etc/nginx/nginx.conf:\n'+(root.parent/'resources/nginx/corpus/audit/weak.conf').read_text());page.click('#analyze');page.wait_for_selector('#results',state='visible');assert 'nginx-T' in page.locator('#code').inner_text()
        page.select_option('#format','file');page.locator('#file').set_input_files(str(root.parent/'resources/nginx/corpus/audit/weak.conf'));page.wait_for_function("document.querySelector('#filename').textContent==='weak.conf'");page.click('#analyze');page.wait_for_selector('#results',state='visible');assert page.locator('#findings tr').count()==40
        page.fill('#source','http {');page.click('#analyze');page.wait_for_function("document.querySelector('#message').classList.contains('error')");assert page.locator('#results').is_hidden();assert not errors,errors
        page.set_viewport_size({'width':390,'height':844});page.reload();page.wait_for_function("document.querySelector('#health').textContent.includes('Moteur local')");assert page.evaluate('document.documentElement.scrollWidth <= innerWidth');b.close()
        print('PASS: Chromium — demo, 40/36 controls, filters, evidence, tree, 4 exports, incomplete, bundle, dump, file, invalid syntax, mobile viewport; no unexpected console errors.')
finally:
    p.terminate();p.wait(timeout=10)
