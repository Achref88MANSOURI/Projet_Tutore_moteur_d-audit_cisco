"""Small discriminating experiment; no full competing parser implementation."""
import json
from time import perf_counter
import tracemalloc
from ttp import ttp
from ttp_templates import get_template
from .normalize import normalize


CASES=(
    ('set','set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\n',{'192.0.2.1/24'}),
    ('hierarchical','interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } }',{'192.0.2.1/24'}),
    ('xml','<configuration><interfaces><interface><name>ge-0/0/0</name><unit><name>0</name><family><inet><address><name>192.0.2.1/24</name></address></inet></family></unit></interface></interfaces></configuration>',{'192.0.2.1/24'}),
    ('deactivate','set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\ndeactivate interfaces ge-0/0/0\n',set()),
    ('unapplied-group','groups { G { interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } } } }',set()),
    ('applied-group','groups { G { interfaces { ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } } } } } apply-groups G;',{'192.0.2.1/24'}),
    ('quoted-comment','/* set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24 */ interfaces { ge-0/0/0 { description "address 203.0.113.2/24; { }"; unit 0 { family inet { address 192.0.2.1/24; } } } }',{'192.0.2.1/24'}),
)


def run():
    template=get_template(path='platform/juniper_junos_show_configuration_interfaces_pipe_display_set.txt')
    rows=[]
    for name,text,expected in CASES:
        for method in ('junos-ast','installed-ttp-interface-template'):
            tracemalloc.start();start=perf_counter();error=None
            try:
                if method=='junos-ast':
                    document=normalize(text)
                    addresses={f.path[f.path.index('address')+1] for f in document.facts if f.active and f.path[0]=='interfaces' and 'address' in f.path}
                    spans=bool(document.facts) and all(f.source.source_lines for f in document.facts)
                else:
                    engine=ttp(data=text,template=template);engine.parse(one=True)
                    addresses={a['ip'] for item in engine.result()[0] if isinstance(item,dict) for key in ('ipv4_addresses','ipv6_addresses') for a in item.get(key,[])}
                    spans=False
            except Exception as exc:addresses=set();spans=False;error=type(exc).__name__
            elapsed=perf_counter()-start;_,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
            qualified=method=='junos-ast' or name in ('set','deactivate')
            rows.append({'case':name,'method':method,'input_format_qualified':qualified,'correct_active_addresses':qualified and addresses==expected and error is None,'false_positive_addresses':sorted(addresses-expected),'missed_addresses':sorted(expected-addresses),'source_spans':spans,'error':error,'seconds':round(elapsed,6),'peak_bytes':peak})
    return {'scope':'Synthetic discriminating interface/address corpus; not a complete CIS or performance benchmark','rows':rows}


if __name__=='__main__':
    import argparse
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args();report=run()
    if args.output:
        args.output.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
        print(args.output)
    else:print(json.dumps(report,indent=2))
