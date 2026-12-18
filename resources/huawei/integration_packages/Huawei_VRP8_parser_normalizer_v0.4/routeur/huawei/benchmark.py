"""Reproducible synthetic performance probe; not a platform qualification."""
import json, platform, time, tracemalloc
from . import parse_huawei, normalize_huawei
from .catalog import RULES

def main():
    rows=[]
    for n in (1000,10000,49999):
        lines=['sysname LAB']
        for i in range((n-2)//3):
            lines.extend((f'interface LoopBack{i}',f' ip address 10.{(i//256)%256}.{i%256}.1 32','#'))
        # Unknown padding remains explicit rather than fabricating additional facts.
        lines.extend(['#']*(n-len(lines)-1));lines.append('return'); text='\n'.join(lines)
        tracemalloc.start();t=time.perf_counter()
        parsed=parse_huawei(text,platform='NetEngine 8000 M8',release='V800R023C00SPC500',export_kind='include-default');u=time.perf_counter()
        doc=normalize_huawei(parsed,validate_common=False);v=time.perf_counter();doc.model_dump_json();w=time.perf_counter();_,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
        rows.append(dict(lines=len(lines),parse_s=round(u-t,4),normalize_including_projection_s=round(v-u,4),serialize_s=round(w-v,4),total_s=round(w-t,4),peak_mib=round(peak/2**20,2)))
    print(json.dumps(dict(python=platform.python_version(),rules=len(RULES),candidate_only=sum(r.candidate_only for r in RULES),synthetic=rows,contract_validation=False,corpus='Synthetic unique LoopBack interfaces, IPv4 addresses, separators; not comparable to earlier versions unless corpus generation is identical.'),indent=2))
if __name__=='__main__': main()
