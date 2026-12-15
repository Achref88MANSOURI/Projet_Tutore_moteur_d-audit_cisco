import argparse,json,sys
from pathlib import Path
from .core import normalize_file,ConfigError

def main():
    p=argparse.ArgumentParser(description='Normalize a native Nokia SR OS JSON configuration offline')
    p.add_argument('configuration');p.add_argument('-o','--output');a=p.parse_args()
    try:
        if a.output and Path(a.output).resolve()==Path(a.configuration).resolve():raise ConfigError('Output must not overwrite source')
        result=normalize_file(a.configuration);data=json.dumps(result,ensure_ascii=True,indent=2,allow_nan=False)+'\n'
        if a.output:
            with Path(a.output).open('x',encoding='utf-8') as f:f.write(data)
        else:sys.stdout.write(data)
    except (ConfigError,OSError,ValueError,RecursionError) as e:
        print('Normalization failed: '+(str(e) if isinstance(e,ConfigError) else type(e).__name__),file=sys.stderr);return 2
    return 0
if __name__=='__main__':raise SystemExit(main())
