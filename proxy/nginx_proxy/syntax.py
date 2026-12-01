"""Bounded lexical inventory. No filesystem or network access."""
from dataclasses import dataclass
import fnmatch
import posixpath
import re

class ConfigError(ValueError):
    pass

@dataclass
class Node:
    name: str
    args: list[str]
    file: str
    line: int
    children: list['Node'] | None = None
    data_entry: bool = False
    unresolved_include: bool = False


def parse_file(text: str, path: str) -> list[Node]:
    stack = [[]]
    words, buf = [], []
    line = start = 1
    active = False
    quote = None
    i = 0
    def begin():
        nonlocal active, start
        if not active and not words:
            start = line
        active = True
    def flush():
        nonlocal active
        if active:
            words.append(''.join(buf)); buf.clear(); active = False
    def fail():
        raise ConfigError(f'Invalid or unsupported syntax at {path}:{line}')
    if '\x00' in text:
        fail()
    while i < len(text):
        c = text[i]
        if c == '\\':
            begin(); i += 1
            if i == len(text): fail()
            c = text[i]
            buf.append({'n':'\n','r':'\r','t':'\t','\\':'\\','"':'"',"'":"'"}.get(c, '\\'+c))
            line += c == '\n'
        elif quote:
            if c == quote: quote = None
            else: buf.append(c)
            line += c == '\n'
        elif c in "\"'":
            # NGINX does not support arbitrary concatenated quoted/unquoted tokens.
            if active: fail()
            begin(); quote = c
        elif c == '#' and not active:
            while i < len(text) and text[i] != '\n': i += 1
            continue
        elif c == '$' and text[i:i+2] == '${':
            begin(); end = text.find('}', i+2)
            if end < 0 or not re.fullmatch(r'[A-Za-z0-9_]+', text[i+2:end]): fail()
            buf.append(text[i:end+1]); i = end
        elif c.isspace():
            flush(); line += c == '\n'
        elif c in ';{}':
            flush()
            if c == '}':
                if words or len(stack) == 1: fail()
                stack.pop()
            else:
                if not words: fail()
                # Interpretation of data blocks belongs to extraction/normalization.
                node = Node(words[0], words[1:], path, start, [] if c == '{' else None)
                stack[-1].append(node); words = []
                if node.children is not None:
                    if len(stack) >= 64: fail()
                    stack.append(node.children)
        else:
            begin(); buf.append(c)
        i += 1
    if quote or active or words or len(stack) != 1: fail()
    return stack[0]


def split_dump(text: str) -> tuple[str, dict[str,str]]:
    """Read stdout of nginx -T, not stderr; markers are not authenticated."""
    markers = list(re.finditer(r'^# configuration file (/.+):[ \t]*\r?$', text, re.M))
    if not markers or text[:markers[0].start()].strip():
        raise ConfigError('Expected nginx -T stdout with file markers')
    files = {}
    for i,m in enumerate(markers):
        path = posixpath.normpath(m[1])
        if path in files: raise ConfigError('Duplicate dump file marker')
        end = markers[i+1].start() if i+1 < len(markers) else len(text)
        files[path] = text[m.end():end].removeprefix('\n')
    return posixpath.normpath(markers[0][1]), files


def expand(files: dict[str,str], root: str):
    """Includes use root config directory; no host filesystem reads.
    Empty glob matches are treated as unresolved, never proven absent.
    """
    if len(files)>512 or sum(len(t.encode('utf-8')) for t in files.values())>2_000_000:
        raise ConfigError('Input limit exceeded')
    if not root.startswith('/') or root not in files or any(not p.startswith('/') or posixpath.normpath(p)!=p for p in files):
        raise ConfigError('Missing root or noncanonical virtual path')
    prefix = posixpath.dirname(root)
    issues, includes = [], []
    count = 0
    def walk(nodes, chain):
        nonlocal count
        out=[]
        for node in nodes:
            count+=1
            if count>30000: raise ConfigError('Expanded node limit exceeded')
            if node.name=='include' and node.children is None:
                if len(node.args)!=1 or '$' in node.args[0]:
                    raise ConfigError(f'Unsupported include at {node.file}:{node.line}')
                pattern=posixpath.normpath(posixpath.join(prefix,node.args[0]))
                def matches(p):
                    a,b=p.split('/'),pattern.split('/')
                    return len(a)==len(b) and all(fnmatch.fnmatchcase(x,y) and (not x.startswith('.') or y.startswith('.')) for x,y in zip(a,b))
                paths=sorted(p for p in files if matches(p))
                includes.append({'file':node.file,'line':node.line,'pattern':pattern,'matches':paths})
                if not paths:
                    # Retain an internal marker until its expanded scope is known.
                    # It never becomes a directive fact or triggers host reads.
                    node.unresolved_include=True
                    out.append(node)
                for p in paths:
                    if p in chain or len(chain)>=32: raise ConfigError(f'Include cycle/depth at {node.file}:{node.line}')
                    out.extend(walk(parse_file(files[p],p),chain+(p,)))
            else:
                if node.children is not None: node.children=walk(node.children,chain)
                out.append(node)
        return out
    nodes=walk(parse_file(files[root],root),(root,))
    return nodes,issues,includes
