#!/usr/bin/env python3
"""Prepare/apply a narrowly scoped overlay to the reviewed GitHub baseline.
Default is a non-writing preview. No commit, push, reset or dependency install.
"""
from pathlib import Path
import argparse
import difflib
import hashlib
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BASE = 'bc95d1c275dce92f164671bb54365787d189dc96'
HASHES = {
    'normalizer/domains/services.py': '6b87e31c59554be41bec8a170a1aa805040f4c0b',
    'parser/inventory.py': '992526d4293b274c4ef23af867f7842a7f0bbb21',
    'parser/routing_secrets.py': '39a69a4ff694414eec83a1097168dc7bf80bb258',
    'parser/run_ttp.py': 'fd087bbec242488c23c4d8a273bd07c25a89a2e8',
    'parser/validation.py': '345905ce5a674be79c389c797e5cf00abb29f9e8',
    'schemas/router_contract_v1.py': '6ba00cfb49006f36ff47289635b99c51b855fda0',
    'schemas/router_contract_v1.schema.json': '3de160973d066047845bc671eb6dda6027d19896',
    'templates/rule_metadata.json': '12ef6ff805157e9e3fd8d24e804ccff05d6e7c0b',
}
SCHEMA = 'schemas/router_contract_v1.schema.json'


def blob_hash(data):
    return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('Expected exactly one source anchor: ' + repr(old[:100]))
    return text.replace(old, new, 1)


def additions(fields):
    return ''.join(f'    {name}: {type_} = Field(default=None, exclude_if=lambda v: v is None{constraints})\n' for name,type_,constraints in fields)


def transform(original):
    out = dict(original)
    p = 'schemas/router_contract_v1.py'
    text = out[p]
    http_fields = [
        ('authentication_method_list', 'Name | None', ''),
        ('authentication_setting', "Literal['configured', 'reset'] | None", ''),
        ('max_connections', 'StrictInt | None', ', ge=1, le=16'),
        ('max_connections_setting', "Literal['configured', 'reset'] | None", ''),
        ('timeout_idle_seconds', 'StrictInt | None', ', ge=1, le=600'),
        ('timeout_life_seconds', 'StrictInt | None', ', ge=1, le=86400'),
        ('timeout_request_limit', 'StrictInt | None', ', ge=1, le=86400'),
        ('timeout_policy_setting', "Literal['configured', 'reset'] | None", ''),
        ('webauth_banner_kind', "Literal['text', 'file', 'removed'] | None", ''),
        ('webauth_banner_text_present', 'StrictBool | None', ''),
    ]
    text = replace_once(text, 'class HTTP(Contract):\n', 'class HTTP(Contract):\n'+additions(http_fields))
    text = replace_once(text, 'class ConfigLogging(Contract):\n', 'class ConfigLogging(Contract):\n'+additions([
        ('enabled','StrictBool | None',''), ('enabled_setting',"Literal['configured', 'reset'] | None",'')]))
    logs = [('login_failure_logging','StrictBool | None','')]
    for outcome in ('success','failure'):
        logs += [(f'login_{outcome}_logging_every','StrictInt | None',', ge=1, le=65535'),
                 (f'login_{outcome}_logging_setting',"Literal['configured', 'reset'] | None",'')]
    text = replace_once(text, 'class Logging(Contract):\n', 'class Logging(Contract):\n'+additions(logs))
    ssh = []
    for role in ('server','client'):
        for category in ('encryption','mac','kex','hostkey'):
            if role == 'client' and category == 'hostkey':continue
            field = role+'_'+category+'_algorithms'
            ssh += [(field,'list[StrictStr] | None',''),(field+'_setting',"Literal['configured', 'reset'] | None",'')]
    text = replace_once(text,'class SSH(Contract):\n','class SSH(Contract):\n'+additions(ssh))
    text = replace_once(text,"    algorithm: Literal['md5'] = 'md5'\n", "    algorithm: Literal['md5', 'cmac-aes-128', 'hmac-sha1', 'hmac-sha2-256', 'sha1', 'sha2'] = 'md5'\n")
    out[p] = text

    p = 'normalizer/domains/services.py'
    text = out[p]
    text = replace_once(text, 'from . import aaa_administration, global_scalars\n', 'from . import aaa_administration, global_scalars, xe17\n')
    anchor = "    rule, v, line = (r['rule'], r['values'], r['source_line'])\n    if rule.startswith('services_snmp_community'):"
    text = replace_once(text, anchor, "    rule, v, line = (r['rule'], r['values'], r['source_line'])\n    if rule.startswith('xe17_') or rule == 'services_login_logging' or (rule == 'services_http_auth' and v.get('method') in ('local', 'aaa', 'enable')):\n        return xe17.handle(state, r)\n    if rule.startswith('services_snmp_community'):")
    text = replace_once(text, "'services_ntp_auth_key', 'services_ntp_auth_key_format', 'services_ntp_auth_key_remove',", "'services_ntp_auth_key', 'services_ntp_auth_key_format', 'services_ntp_auth_key_xe', 'services_ntp_auth_key_xe_format', 'services_ntp_auth_key_remove',")
    text = replace_once(text, "elif rule in ('services_ntp_auth_key', 'services_ntp_auth_key_format'):", "elif rule in ('services_ntp_auth_key', 'services_ntp_auth_key_format', 'services_ntp_auth_key_xe', 'services_ntp_auth_key_xe_format'):")
    text = replace_once(text, "        existing.algorithm = 'md5'\n", "        existing.algorithm = v.get('algorithm', 'md5')\n")
    out[p] = text

    p = 'parser/routing_secrets.py'
    text = replace_once(out[p], 'import re\n', 'import re\nfrom .xe17_rules import NTP_ALGORITHMS\n')
    text = replace_once(text, "    if operands[0].lower() != 'md5':\n        return match[1] + ' ' + UNSUPPORTED\n    words = operands[1:]\n    base = match[1] + ' md5'", "    algorithm = operands[0].lower()\n    if algorithm not in ('md5', *NTP_ALGORITHMS):\n        return match[1] + ' ' + UNSUPPORTED\n    words = operands[1:]\n    base = match[1] + ' ' + algorithm")
    # Preserve canonical algorithm spelling on idempotent re-entry as well.
    text = replace_once(text, "        return value\n    if len(words) == 1:\n", "        return base + ' ' + ' '.join(words)\n    if len(words) == 1:\n")
    out[p] = text

    p = 'parser/validation.py'
    text = replace_once(out[p], "    rule=record['rule'];v=record['values'];fields={};errors=[]\n", "    rule=record['rule'];v=record['values'];fields={};errors=[]\n    if rule.startswith('xe17_') or rule in ('services_ntp_auth_key_xe', 'services_ntp_auth_key_xe_format'):\n        from .xe17_rules import validate\n        try:\n            validate(rule, v)\n        except (ValueError, TypeError, KeyError):\n            return dict(valid=False, fields={key: 'invalid' for key in v}, invalid_fields=list(v))\n        if rule.startswith('xe17_'):\n            return dict(valid=True, fields={key: 'validated' for key in v}, invalid_fields=[])\n        # NTP continues through the original identifier/format checks.\n")
    out[p] = text

    p = 'parser/inventory.py'
    text = replace_once(out[p], 'from .admin_secrets import redact_admin_secrets\n', 'from .admin_secrets import redact_admin_secrets\nfrom .xe17_rules import WEB_PREFIX, consume_webauth\n')
    text = replace_once(text, "        if value.startswith('banner '):\n", "        if parent is None and (value == WEB_PREFIX or value.startswith(WEB_PREFIX + ' ')):\n            marker, present, next_index = consume_webauth(value, lines, i)\n            node.text = WEB_PREFIX + ' ' + marker\n            node.text_present = present\n            node.end_line = next_index\n            if next_index > i:\n                blob = Node(i + 1, '<opaque webauth banner body>', indent + 1, node.line, root, family, 'opaque_banner', next_index)\n                nodes[i + 1] = blob\n                node.children.append(i + 1)\n            i = next_index\n            continue\n        if value.startswith('banner '):\n")
    out[p] = text

    p = 'parser/run_ttp.py'
    text = replace_once(out[p], 'from .inventory import inventory, ancestors\n','from .inventory import inventory, ancestors\nfrom .xe17_rules import context_allowed as xe17_context_allowed, mask_webauth_for_official\n')
    anchor = "                        if not scope_allowed(definition,nodes[line],nodes) or not complete_line(definition['pattern'],nodes[line].text):continue\n"
    text = replace_once(text, anchor, anchor + "                        if not xe17_context_allowed(rule, nodes[line], nodes):continue\n")
    text = replace_once(text, '    if official:\n        for name, filename in OFFICIAL.items():\n', '    if official:\n        text = mask_webauth_for_official(text, nodes)\n        for name, filename in OFFICIAL.items():\n')
    out[p] = text

    p = 'templates/rule_metadata.json'
    data = json.loads(out[p]); extra = json.loads((HERE/'rule_metadata_additions.json').read_text(encoding='utf-8'))
    if set(data) & set(extra):raise ValueError('Rule metadata collision')
    data.update(extra)
    out[p] = json.dumps(data, indent=2, ensure_ascii=False)+'\n'
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', required=True, type=Path)
    parser.add_argument('--apply', action='store_true', help='Explicitly write reviewed files and regenerate schema')
    parser.add_argument('--diff', type=Path, help='Save preview of source changes (schema regenerated on apply)')
    args = parser.parse_args(); root = args.repo.resolve()
    if not (root/'AGENTS.md').is_file():raise SystemExit('Not the expected repository')
    original = {}; backups = {}
    for name, expected in HASHES.items():
        file = root/name
        raw = file.read_bytes(); canonical = raw.replace(b'\r\n', b'\n')
        if blob_hash(raw) != expected and blob_hash(canonical) != expected:
            raise SystemExit(f'Baseline mismatch: {name}. No files changed. Review local differences first.')
        backups[name] = raw
        original[name] = canonical.decode('utf-8')
    updated = transform(original)
    for path in (HERE/'overlay').rglob('*'):
        if path.is_file() and '__pycache__' not in path.parts:
            name = path.relative_to(HERE/'overlay').as_posix()
            if (root/name).exists():raise SystemExit(f'New file already exists: {name}. No changes.')
            updated[name] = path.read_text(encoding='utf-8')
    changes = {name: text for name,text in updated.items() if text != original.get(name)}
    for name, text in changes.items():
        if name.endswith('.py'):compile(text, name, 'exec')
    print(f'Reviewed base: {BASE}\nPrepared {len(changes)} source/test file changes + generated JSON schema:')
    for name in sorted(changes):print('  '+name)
    if args.diff:
        diff = ''.join(''.join(difflib.unified_diff(original.get(name,'').splitlines(True), text.splitlines(True), fromfile='a/'+name,tofile='b/'+name)) for name,text in changes.items())
        args.diff.write_text(diff, encoding='utf-8')
    if not args.apply:
        print('Preview only. No repository files changed.');return
    touched = []
    try:
        for name,text in changes.items():
            file = root/name;file.parent.mkdir(parents=True, exist_ok=True)
            touched.append(name);file.write_text(text,encoding='utf-8',newline='\n')
        # Use the user's selected project interpreter and exact schema generator.
        command = [sys.executable, '-c', 'import json; from schemas.router_contract_v1 import router_contract_v1_schema; print(json.dumps(router_contract_v1_schema(), indent=2, ensure_ascii=False))']
        generated = subprocess.run(command,cwd=root,check=True,capture_output=True,text=True,encoding='utf-8').stdout
        json.loads(generated)
        touched.append(SCHEMA);(root/SCHEMA).write_text(generated,encoding='utf-8',newline='\n')
        # Exercise real registry loading before reporting a successful application.
        subprocess.run([sys.executable,'-c','from parser.run_ttp import load_templates; load_templates()'],cwd=root,check=True)
    except BaseException:
        for name in reversed(touched):
            if name in backups:(root/name).write_bytes(backups[name])
            else:(root/name).unlink(missing_ok=True)
        print('Apply failed: touched source files restored; no commit/push.',file=sys.stderr)
        raise
    print('Files applied and schema/registry loaded. Run tests; compatibility not yet validated.')

if __name__ == '__main__':main()
