import re
from .models import Parsed, Statement
from .catalog import typed
from .ttp_engine import extract_candidates

PLATFORMS={'NetEngine 8000 M14','NetEngine 8000 M8','NetEngine 8000 M4'}
RELEASE='V800R023C00SPC500'
MAX_CHARS=16_000_000
MAX_LINES=200_000
MAX_LINE=8192
MAX_DEPTH=64

def parse_huawei(text: str, *, platform=None, release=None, export_kind='unknown', declared_complete=False):
    if not isinstance(text,str) or len(text)>MAX_CHARS: raise ValueError('INPUT_LIMIT')
    # Metadata is untrusted too: no arbitrary caller strings in public output.
    platform=platform if isinstance(platform,str) and platform in PLATFORMS|{'NE40E'} else None
    release=release if isinstance(release,str) and re.fullmatch(r'V800R\d{3}C\d{2}(?:SPC\d{3})?',release) else None
    qualified=platform in PLATFORMS and release==RELEASE
    if export_kind not in ('include-default','unknown'): raise ValueError('EXPORT_KIND')
    statements=[]; issues=[]; stack=[]; ended=False; capture=False; group=None; header_version=None; opaque_multiline=False
    lines=text.replace('\r\n','\n').split('\n')
    if len(lines)>MAX_LINES: raise ValueError('LINE_LIMIT')
    # Validate bounds before passing data to TTP. Context tags are candidates only.
    rows=[]
    for i,raw in enumerate(lines,1):
        if len(raw)>MAX_LINE: raise ValueError('LINE_LENGTH_LIMIT')
        if any(ord(c)<32 for c in raw): continue
        command=raw.strip()
        if command.startswith(('~','*')): command=command[1:].lstrip(' ')
        if command: rows.append((i,command))
    candidates=extract_candidates(rows)
    del rows
    for i,raw in enumerate(lines,1):
        if len(raw)>MAX_LINE: raise ValueError('LINE_LENGTH_LIMIT')
        if not raw.strip() and not any(ord(c)<32 for c in raw): continue
        s=raw.strip(); indent=len(raw)-len(raw.lstrip(' ')); marker=''
        if any(ord(c)<32 for c in raw):
            issues.append(f'CONTROL_OR_TAB:{i}'); stack.clear(); statements.append(Statement(line=i,status='invalid')); continue
        if re.fullmatch(r'<[^<>]{1,128}>display current-configuration include-default',s) and not statements:
            capture=True; statements.append(Statement(line=i,status='metadata')); continue
        if s.startswith('!Software Version ') and not stack and not ended:
            ver=s.removeprefix('!Software Version ').strip()
            if re.fullmatch(r'V800R\d{3}C\d{2}(?:SPC\d{3})?',ver):
                if (header_version and ver!=header_version) or (release and ver!=release):
                    issues.append(f'RELEASE_MISMATCH:{i}'); qualified=False
                header_version=ver
            statements.append(Statement(line=i,status='metadata')); continue
        if ended:
            if re.fullmatch(r'<[^<>]{1,128}>',s): statements.append(Statement(line=i,status='metadata'))
            else: issues.append(f'AFTER_RETURN:{i}'); statements.append(Statement(line=i,status='invalid'))
            continue
        if group is not None:
            if s=='end-group' and not opaque_multiline:
                statements.append(Statement(line=i,parents=(group,),status='structure')); group=None; stack.clear(); continue
            if s=='return' and indent==0:
                issues.append(f'GROUP_BOUNDARY_UNVERIFIED:{group}'); group=None; stack.clear()
            else:
                statements.append(Statement(line=i,parents=(group,),indent=indent,status='unknown')); continue
        if s=='return' and indent==0:
            ended=True; stack.clear(); statements.append(Statement(line=i,status='structure')); continue
        if s=='#':
            while stack and stack[-1].indent>=indent: stack.pop()
            statements.append(Statement(line=i,indent=indent,status='structure')); continue
        if s.startswith(('---- More','Error:','% Error','[','<')) or s in ('commit','system-view','quit','save') or s.startswith('display '):
            issues.append(f'NON_EXPORT_LINE:{i}'); stack.clear(); statements.append(Statement(line=i,status='invalid')); continue
        if s and s[0] in '~*':
            marker=s[0]
            if len(s)>1 and s[1]==' ' and indent==0:
                issues.append(f'MARKER_INDENT_AMBIGUOUS:{i}'); stack.clear()
                statements.append(Statement(line=i,status='invalid',marker=marker)); continue
            s=s[1:].lstrip(' ')
        while stack and stack[-1].indent>=indent: stack.pop()
        if len(stack)>=MAX_DEPTH: raise ValueError('DEPTH_LIMIT')
        parents=tuple(x.line for x in stack)
        context=(stack[-1].command or 'opaque') if stack and stack[-1].status=='recognized' else ('opaque' if stack else 'root')
        if indent and not stack: context='opaque'; issues.append(f'ORPHAN_INDENT:{i}')
        st=None
        matches=candidates.pop((i,context),())
        if len(matches)>1:
            st=Statement(line=i,parents=parents,indent=indent,marker=marker,status='invalid')
            issues.append(f'AMBIGUOUS_TTP_MATCH:{i}')
        elif matches:
            rule,captures=matches[0]
            try:
                args=typed(rule,captures)
                st=Statement(line=i,parents=parents,indent=indent,marker=marker,status='recognized',command=rule.id,args=args,undo=s.startswith('undo '),source=rule.source)
            except (ValueError,KeyError,TypeError):
                st=Statement(line=i,parents=parents,indent=indent,marker=marker,status='invalid',command=rule.id); issues.append(f'INVALID_ARGUMENT:{i}')
        if st is None: st=Statement(line=i,parents=parents,indent=indent,marker=marker,status='unknown',undo=s.startswith('undo '))
        statements.append(st); stack.append(st)
        if not parents and s.startswith(('command group ','header ','rsa peer-public-key ','dsa peer-public-key ','ecc peer-public-key ')):
            group=st.line
            opaque_multiline=not s.startswith('command group ')
            issues.append(f'OPAQUE_MULTILINE:{i}' if opaque_multiline else f'INHERITANCE_UNRESOLVED:{i}')
        if s.startswith(('apply-command-group','undo apply-command-group')):
            issues.append(f'INHERITANCE_UNRESOLVED:{i}')
    if group is not None: issues.append(f'GROUP_BOUNDARY_UNVERIFIED:{group}')
    if not ended: issues.append('MISSING_RETURN')
    if not statements: issues.append('EMPTY_INPUT')
    if not qualified: issues.append('PLATFORM_NOT_DOCUMENTED')
    if export_kind=='unknown' and capture: export_kind='include-default'
    if export_kind!='include-default': issues.append('EXPORT_KIND_UNKNOWN')
    return Parsed(statements=tuple(statements),issues=tuple(issues),platform=platform,release=release,export_kind=export_kind,declared_complete=declared_complete,terminator_seen=ended,platform_qualified=qualified,observed_release=header_version,capture_echo_seen=capture)
