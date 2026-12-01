"""CLI: consume an existing normalized JSON and write a separate report."""
import argparse
import json
from pathlib import Path
import sys
from . import audit_normalized


def main():
    p=argparse.ArgumentParser(description='Offline CIS NGINX 3.1.0 Proxy screening')
    p.add_argument('input',type=Path,help='ProxyContractV1 JSON')
    p.add_argument('--level',type=int,choices=[1,2],default=2)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--context',type=Path,help='Optional ProxyAuditContextV1 JSON')
    a=p.parse_args()
    try:
        if a.input.resolve()==a.output.resolve(): raise ValueError('Output must differ from input')
        if a.input.stat().st_size>30_000_000: raise ValueError('Normalized input too large')
        if a.context and (a.context.resolve()==a.output.resolve() or a.context.stat().st_size>2_000_000):
            raise ValueError('Invalid context path or size')
        report=audit_normalized(a.input.read_bytes(),level=a.level,
                                context=a.context.read_bytes() if a.context else None)
        a.output.parent.mkdir(parents=True,exist_ok=True)
        a.output.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        print(json.dumps(report['summary']))
        return 0
    except (OSError,ValueError,UnicodeError):
        print('Invalid normalized input or output path',file=sys.stderr)
        return 2

if __name__=='__main__': raise SystemExit(main())
