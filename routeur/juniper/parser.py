"""Bounded, source-positioned Junos syntax adapters; no CLI execution."""
from dataclasses import dataclass
from xml.parsers import expat
from .models import Fact, Source, Issue, ParsedConfiguration

MAX_BYTES = 2 * 1024 * 1024
MAX_TOKENS = 250_000
MAX_DEPTH = 96


class JunosParseError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    value: str
    line: int
    end_line: int
    quoted: bool = False


def tokenize(text):
    result, index, line = [], 0, 1
    while index < len(text):
        char = text[index]
        if char.isspace():
            line += char == '\n'; index += 1; continue
        if char == '#':
            end = text.find('\n', index)
            index = len(text) if end < 0 else end; continue
        if text.startswith('/*', index):
            end = text.find('*/', index + 2)
            if end < 0:
                raise JunosParseError(f'Unclosed comment at line {line}')
            line += text[index:end + 2].count('\n'); index = end + 2; continue
        start_line = line
        if char in '{};[]':
            value = char; index += 1; quoted = False
        elif char == '"':
            index += 1; chars = []; quoted = True
            while index < len(text) and text[index] != '"':
                char = text[index]
                if char == '\\':
                    index += 1
                    if index >= len(text):
                        raise JunosParseError(f'Unclosed string at line {start_line}')
                    char = text[index]
                chars.append(char); line += char == '\n'; index += 1
            if index >= len(text):
                raise JunosParseError(f'Unclosed string at line {start_line}')
            value = ''.join(chars); index += 1
        else:
            start = index; quoted = False
            while index < len(text) and not text[index].isspace() and text[index] not in '{};[]"#':
                if text.startswith('/*', index): break
                index += 1
            if index == start:
                raise JunosParseError(f'Unexpected token at line {line}')
            value = text[start:index]
        result.append(Token(value, start_line, line, quoted))
        if len(result) > MAX_TOKENS:
            raise JunosParseError('Token limit exceeded')
    return result


def _fact(path, lines, active=True, source_file='input', literal_positions=()):
    return Fact(path=tuple(path), literal_positions=tuple(literal_positions), active=active, source=Source(source_file=source_file, source_lines=tuple(sorted(set(lines)))))


def _hierarchical(tokens, source_file):
    index = 0; facts = []
    def block(prefix=(), parent_active=True, depth=0, prefix_literals=()):
        nonlocal index
        if depth > MAX_DEPTH: raise JunosParseError('Nesting limit exceeded')
        while index < len(tokens):
            if tokens[index].value == '}' and not tokens[index].quoted:
                if not depth: raise JunosParseError(f'Unmatched closing brace at line {tokens[index].line}')
                index += 1
                if index < len(tokens) and tokens[index].value == ';': index += 1
                return
            parts, lines, active, literals = [], [], parent_active, list(prefix_literals)
            if tokens[index].value == 'inactive:' and not tokens[index].quoted:
                active = False; index += 1
            while index < len(tokens) and (tokens[index].quoted or tokens[index].value not in ('{', ';', '[', '}')):
                if tokens[index].quoted:literals.append(len(prefix)+len(parts))
                parts.append(tokens[index].value); lines.extend(range(tokens[index].line,tokens[index].end_line+1)); index += 1
            if not parts or index >= len(tokens): raise JunosParseError('Incomplete statement')
            token = tokens[index]; index += 1
            if token.value == '{':
                before = len(facts); block(prefix + tuple(parts), active, depth+1,tuple(literals))
                if before == len(facts): facts.append(_fact(prefix + tuple(parts), lines, active, source_file,literals))
            elif token.value == '[':
                count = 0
                while index < len(tokens) and (tokens[index].quoted or tokens[index].value != ']'):
                    item = tokens[index]
                    if not item.quoted and item.value in '{};[': raise JunosParseError('Invalid list')
                    item_literals=literals+([len(prefix)+len(parts)] if item.quoted else [])
                    facts.append(_fact(prefix+tuple(parts)+(item.value,),lines+[item.line],active,source_file,item_literals));count+=1;index+=1
                if index >= len(tokens): raise JunosParseError('Unclosed list')
                index += 1
                if index >= len(tokens) or tokens[index].value != ';': raise JunosParseError('Missing list terminator')
                index += 1
                if not count: facts.append(_fact(prefix+tuple(parts),lines,active,source_file,literals))
            elif token.value == ';': facts.append(_fact(prefix+tuple(parts),lines,active,source_file,literals))
            else: raise JunosParseError(f'Missing semicolon at line {token.line}')
        if depth: raise JunosParseError('Unclosed configuration block')
    block()
    return facts


def _set(tokens, source_file):
    facts, disabled, index = [], [], 0
    while index < len(tokens):
        command = tokens[index]; index += 1
        if command.value not in ('set','deactivate') or command.quoted:
            raise JunosParseError(f'Unsupported command/export at line {command.line}')
        parts, lines, list_values, in_list, literals = [], [command.line], [], False, []
        while index < len(tokens) and (in_list or tokens[index].line <= (tokens[index-1].end_line if index else command.line)):
            token=tokens[index]
            if not token.quoted and token.value in '{}': raise JunosParseError('Invalid set path')
            if not token.quoted and token.value=='[':
                if in_list or list_values:raise JunosParseError('Nested/multiple set lists unsupported')
                in_list=True
            elif not token.quoted and token.value==']':
                if not in_list:raise JunosParseError('Unmatched list terminator')
                in_list=False
            elif token.value != ';' or token.quoted:
                if in_list:list_values.append(token)
                else:
                    if token.quoted:literals.append(len(parts))
                    parts.append(token.value)
            lines.extend(range(token.line,token.end_line+1))
            index+=1
        if in_list:raise JunosParseError('Unclosed set list')
        if not parts: raise JunosParseError('Empty set path')
        if command.value=='deactivate': disabled.append(tuple(parts))
        elif list_values:
            facts.extend(_fact(parts+[value.value],lines,True,source_file,literals+([len(parts)] if value.quoted else [])) for value in list_values)
        else: facts.append(_fact(parts,lines,True,source_file,literals))
    return [f.model_copy(update={'active':not any(f.path[:len(p)]==p for p in disabled)}) for f in facts]


def _xml(text, source_file):
    if '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper(): raise JunosParseError('XML declarations/entities forbidden')
    parser=expat.ParserCreate(namespace_separator='}');stack=[];roots=[]
    def start(name,attrs):
        if len(stack)>MAX_DEPTH: raise JunosParseError('XML nesting limit exceeded')
        node={'tag':name.split('}')[-1],'attrs':{k.split('}')[-1]:v for k,v in attrs.items()},'children':[],'text':'','line':parser.CurrentLineNumber}
        if stack:stack[-1]['children'].append(node)
        else:roots.append(node)
        stack.append(node)
    def end(name):stack[-1]['end']=parser.CurrentLineNumber;stack.pop()
    def data(value):
        if stack:stack[-1]['text']+=value
    parser.StartElementHandler=start;parser.EndElementHandler=end;parser.CharacterDataHandler=data
    parser.ExternalEntityRefHandler=lambda *args:0
    try:parser.Parse(text,True)
    except expat.ExpatError:raise JunosParseError('Invalid XML configuration') from None
    configs=[]
    def locate(node):
        if node['tag']=='configuration':configs.append(node)
        else:
            for child in node['children']:locate(child)
    for root in roots:locate(root)
    if len(configs)!=1:raise JunosParseError('Expected one XML configuration, not operational RPC output')
    def rejected(node, in_config=False):
        in_config=in_config or node in configs
        return (node['tag']=='rpc-error' or node['tag']=='error' and not in_config and
                any(c['tag'] in ('message','error-message') for c in node['children']) or
                any(rejected(c,in_config) for c in node['children']))
    if any(rejected(root) for root in roots):raise JunosParseError('Rejected XML configuration response')
    facts=[]
    def visit(node,prefix=(),active=True,literals=()):
        tag=node['tag'];active=active and 'inactive' not in node['attrs']
        children=node['children']; names=[c for c in children if c['tag']=='name']
        if len(names)>1:raise JunosParseError('Ambiguous XML object identity')
        segment=() if tag=='configuration' else (tag,)
        if names:
            value=names[0]['text'].strip()
            if ((tag=='interface' and prefix and prefix[-1]=='interfaces') or
                (tag=='group' and prefix==('groups',)) or
                (tag=='instance' and prefix and prefix[-1]=='routing-instances') or
                (tag=='logical-system' and prefix and prefix[-1]=='logical-systems')):segment=(value,)
            else:segment+=(value,)
            children=[c for c in children if c['tag']!='name']
            literals=tuple(literals)+(len(prefix)+len(segment)-1,)
        path=prefix+segment
        if children:
            for child in children:visit(child,path,active,literals)
        elif path:
            value=node['text'].strip()
            if value:
                literals=tuple(literals)+(len(path),);path+=(value,)
            facts.append(_fact(path,range(node['line'],node['end']+1),active,source_file,literals))
    visit(configs[0])
    if not facts:raise JunosParseError('Empty XML configuration cannot establish completeness')
    return facts


def parse(text, *, source_file='input', format=None):
    if not isinstance(text,str) or not text.strip() or len(text.encode('utf-8'))>MAX_BYTES:
        raise JunosParseError('Empty or excessive configuration')
    if '\x00' in text:raise JunosParseError('Invalid control character')
    text=text.removeprefix('\ufeff').replace('\r\n','\n')
    if any(marker in text.upper() for marker in ('ACCESS-DENIED','ACCESS DENIED','---(MORE','[TRUNCATED]')):
        raise JunosParseError('Incomplete or rejected capture')
    if format is None:
        if text.lstrip().startswith('<'):format='xml'
        else:
            tokens=tokenize(text)
            if not tokens:raise JunosParseError('No configuration statements')
            if tokens[0].value in ('delete','activate','insert','replace','rename','copy','edit','top','up','load','commit','rollback','wildcard','show','run','request'):
                raise JunosParseError('Modification scripts and operational commands are not configuration snapshots')
            format='set' if tokens[0].value in ('set','deactivate') else 'hierarchical'
    if format=='xml':facts=_xml(text,source_file)
    elif format in ('set','hierarchical'):
        tokens=tokenize(text);facts=(_set if format=='set' else _hierarchical)(tokens,source_file)
    else:raise JunosParseError('Unsupported Junos format')
    roots={'version','system','interfaces','protocols','routing-options','routing-instances','logical-systems','groups','apply-groups','apply-groups-except','firewall','policy-options','snmp','chassis','security','class-of-service','forwarding-options','access','access-profile','dynamic-profiles','event-options','services','bridge-domains','vlans','switch-options','ethernet-switching-options','poe'}
    if facts and not any(f.path[0] in roots and 0 not in f.literal_positions for f in facts):
        raise JunosParseError('No recognized Junos configuration hierarchy')
    issues=tuple(Issue(code='UNKNOWN_ROOT',scope=(f.path[0],),source_lines=f.source.source_lines,detail='Unsupported root hierarchy') for f in facts if f.path[0] not in roots)
    return ParsedConfiguration(format=format,facts=tuple(facts),issues=issues)
