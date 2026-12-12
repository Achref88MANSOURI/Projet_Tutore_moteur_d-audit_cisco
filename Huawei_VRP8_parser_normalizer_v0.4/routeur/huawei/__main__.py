import argparse,json,sys
from pathlib import Path
from . import parse_huawei,normalize_huawei

def main():
    p=argparse.ArgumentParser(description='Huawei VRP8 prototype: partial declaration analysis, no audit')
    p.add_argument('config',type=Path);p.add_argument('--platform',required=True,choices=['NetEngine 8000 M14','NetEngine 8000 M8','NetEngine 8000 M4','NE40E']);p.add_argument('--release',required=True);p.add_argument('--include-default',action='store_true');p.add_argument('--declared-complete',action='store_true');p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    try:
        with a.config.open('rb') as f: raw=f.read(16_000_001)
        if len(raw)>16_000_000: raise ValueError('INPUT_LIMIT')
        parsed=parse_huawei(raw.decode('utf-8-sig'),platform=a.platform,release=a.release,export_kind='include-default' if a.include_default else 'unknown',declared_complete=a.declared_complete)
        doc=normalize_huawei(parsed)
        a.output.mkdir(parents=True,exist_ok=True)
        files={'huawei_native.json':doc.model_dump(mode='json',exclude={'common'}),'huawei_normalized.json':{'status':doc.projection_status,'common':doc.common},'huawei_coverage.json':doc.coverage}
        # No overwrite, to avoid replacing prior artifacts accidentally.
        if any((a.output/name).exists() for name in files): raise ValueError('OUTPUT_EXISTS')
        for name,data in files.items():
            with (a.output/name).open('x',encoding='utf-8') as f: json.dump(data,f,ensure_ascii=False,indent=2)
        print(json.dumps({'projection_status':doc.projection_status,'coverage':doc.coverage}))
        return 0 if doc.common is not None else 2
    except Exception:
        print('Huawei analysis failed; check input, output and dependencies (details suppressed).',file=sys.stderr);return 1
if __name__=='__main__': raise SystemExit(main())
