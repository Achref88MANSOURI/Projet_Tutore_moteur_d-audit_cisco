"""Web adapter: validated in-memory inputs; existing engines unchanged."""
import importlib.util
import json
import posixpath
import sys
from nginx_proxy import normalize, split_dump, ConfigError
from nginx_proxy.audit import audit_normalized

MAX_CONFIG = 2_000_000
MAX_REQUEST = 13_000_000  # JSON escaping overhead
MAX_RESULT = 32_000_000

def analyze(payload, *, audit=True):
    if not isinstance(payload, dict): raise ValueError('Objet JSON attendu.')
    if set(payload) - {'configuration','format','root','files','backend','version','completeness','level'}: raise ValueError('Champ inconnu.')
    fmt=payload.get('format','file'); backend=payload.get('backend','ttp')
    completeness=payload.get('completeness','unknown'); version=payload.get('version') or None
    level=payload.get('level',2); root=payload.get('root','/etc/nginx/nginx.conf')
    if fmt not in ('file','dump','bundle') or backend not in ('ttp','python-reference') or completeness not in ('complete','partial','unknown') or type(level) is not int or level not in (1,2): raise ValueError('Options invalides.')
    if version is not None and (not isinstance(version,str) or len(version)>64): raise ValueError('Version invalide.')
    if not isinstance(root,str) or not root.startswith('/') or posixpath.normpath(root)!=root or len(root)>1024: raise ValueError('Chemin virtuel racine invalide.')
    if fmt=='bundle':
        files=payload.get('files')
        if not isinstance(files,dict) or not files or len(files)>512: raise ValueError('Lot invalide (512 fichiers maximum).')
        if any(not isinstance(p,str) or len(p)>1024 or not isinstance(t,str) for p,t in files.items()): raise ValueError('Fichiers invalides.')
    else:
        text=payload.get('configuration')
        if not isinstance(text,str) or not text.strip(): raise ValueError('Configuration vide.')
        if len(text.encode('utf-8'))>MAX_CONFIG: raise ValueError('Configuration trop volumineuse.')
        text=text.removeprefix('\ufeff').replace('\r\n','\n')
        root,files=split_dump(text) if fmt=='dump' else (root,{root:text})
    if len(files)>512 or sum(len(t.encode('utf-8')) for t in files.values())>MAX_CONFIG: raise ValueError('Limite de 2 Mo ou 512 fichiers dépassée.')
    if backend=='ttp' and importlib.util.find_spec('ttp') is None: raise ValueError('TTP indisponible : installer requirements.txt ou sélectionner explicitement Python de référence.')
    c=normalize(files,root,backend=backend,target_version=version,completeness=completeness,source_kind='nginx-T' if fmt=='dump' else 'files')
    out={'normalized':c.model_dump(mode='json')}
    if audit: out['audit']=audit_normalized(c,level=level)
    return out

if __name__=='__main__':
    try:
        payload=json.loads(sys.stdin.buffer.read(MAX_REQUEST+1))
        result=analyze(payload,audit='--normalize-only' not in sys.argv)
        data=json.dumps(result,ensure_ascii=True,separators=(',',':')).encode()
        if len(data)>MAX_RESULT: raise ValueError('Résultat trop volumineux.')
        sys.stdout.buffer.write(data)
    except (ConfigError,ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        # Never return raw configuration or arbitrary exception excerpts.
        sys.stdout.write('{"error":"Analyse refusée : vérifier syntaxe, format, options, limites et disponibilité de TTP."}')
        sys.exit(2)
