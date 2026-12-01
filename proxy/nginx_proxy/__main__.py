import argparse
import json
from pathlib import Path
from . import normalize, split_dump, ConfigError


def main():
    p=argparse.ArgumentParser(description='Offline NGINX configuration normalizer')
    p.add_argument('input',type=Path,help='Root file, directory bundle, or nginx -T stdout')
    p.add_argument('--format',choices=['file','bundle','dump'],default='file')
    p.add_argument('--root',default='/etc/nginx/nginx.conf',help='Virtual absolute path of root file')
    p.add_argument('--backend',choices=['ttp','python-reference'],default='ttp')
    p.add_argument('--version',help='Declared version, not verified')
    p.add_argument('--completeness',choices=['complete','partial','unknown'],default='unknown')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    try:
        if a.format=='bundle':
            # Bundle contains only config text; no symlinks or traversal.
            if not a.input.is_dir(): raise ConfigError('Expected directory')
            prefix=str(Path(a.root).parent).replace('\\','/')
            paths=[x for x in a.input.rglob('*') if x.is_file() and not x.is_symlink()]
            if len(paths)>512 or sum(x.stat().st_size for x in paths)>2_000_000: raise ConfigError('Input limit exceeded')
            files={prefix+'/'+x.relative_to(a.input).as_posix():x.read_text(encoding='utf-8-sig') for x in paths}
            root=a.root
        else:
            if a.input.stat().st_size>2_000_000: raise ConfigError('Input limit exceeded')
            text=a.input.read_text(encoding='utf-8-sig')
            root,files=split_dump(text) if a.format=='dump' else (a.root,{a.root:text})
        r=normalize(files,root,backend=a.backend,target_version=a.version,completeness=a.completeness,source_kind='nginx-T' if a.format=='dump' else 'files')
        a.output.parent.mkdir(parents=True,exist_ok=True)
        a.output.write_text(r.model_dump_json(indent=2)+'\n',encoding='utf-8')
        print(f'{len(r.scopes)} scopes, {len(r.facts)} facts, {len(r.diagnostics)} diagnostics, {len(r.unknown)} unknown directives; backend={r.backend}')
        return 0
    except (ConfigError,OSError,UnicodeError,ValueError) as e:
        # Don't echo raw configuration or Pydantic value excerpts.
        print(str(e) if isinstance(e,ConfigError) else 'Input or normalization error',file=__import__('sys').stderr)
        return 2

if __name__=='__main__': raise SystemExit(main())
