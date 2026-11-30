#!/usr/bin/env python3
"""Dry-run first. Exact anchors, no destructive git operation, rollback on error.
Run with the repository .venv Python. No configuration fixtures or audit campaigns.
"""
import argparse, json, os, subprocess, sys, tempfile
from pathlib import Path
BASE='9b6be0a820f6847fa78cb1343b198467e4e66247'
HERE=Path(__file__).resolve().parent

def plan(root):
    files={}
    def read(p):
        if p not in files: files[p]=(root/p).read_text(encoding='utf-8')
        return files[p]
    def change(p,a,b):
        s=read(p)
        if s.count(a)!=1:raise ValueError(f'Anchor mismatch: {p} (expected exactly one match)')
        files[p]=s.replace(a,b,1)
    # Source metadata is request metadata, not an invented normalized fact.
    p='web_analysis.py'
    change(p,"    input_completeness: Literal['complete', 'partial', 'unknown'] = 'unknown'", "    input_completeness: Literal['complete', 'partial', 'unknown'] = 'unknown'\n    configuration_source: Literal['unknown', 'running_config_all'] = 'unknown'")
    change(p,"    check_benchmark_request(request.benchmark, request.os_family, request.audit_mode)\n    return request.model_copy", "    check_benchmark_request(request.benchmark, request.os_family, request.audit_mode)\n    if request.configuration_source == 'running_config_all':\n        from parser.run_all_source import prepare, SourceError\n        try:\n            prepare(configuration, os_family=request.os_family, requested=request.input_completeness)\n        except SourceError:\n            raise AnalysisInputError('Invalid running-config all capture') from None\n    return request.model_copy")
    change(p,"    request = validate_request(payload)\n    facts = {}", "    request = validate_request(payload)\n    source = None\n    if request.configuration_source == 'running_config_all':\n        from parser.run_all_source import prepare\n        source = prepare(request.configuration, os_family=request.os_family, requested=request.input_completeness)\n        request = request.model_copy(update={'configuration': source.text, 'input_completeness': source.completeness})\n    facts = {}")
    change(p,"    kwargs = {} if provenance_max_bytes is None else", "    if source is not None:\n        report = report.model_copy(update={'profile': {**report.profile, **source.profile()}})\n    kwargs = {} if provenance_max_bytes is None else")
    p='webapp.py'
    change(p,"            benchmark=None) -> dict:\n    \"\"\"One isolated producer", "            benchmark=None, configuration_source='unknown') -> dict:\n    \"\"\"One isolated producer")
    change(p,"                              benchmark=benchmark), ensure_ascii=False)","                              benchmark=benchmark, configuration_source=configuration_source), ensure_ascii=False)")
    p='cis_operation.py'
    change(p,"            benchmark=None):\n    if (type(profile_level)","            benchmark=None, configuration_source='unknown'):\n    if (type(profile_level)")
    change(p,"        supplement.check_size()\n        # Match", "        supplement.check_size()\n        source = None\n        if configuration_source == 'running_config_all':\n            from parser.run_all_source import prepare\n            source = prepare(text, os_family=os_family, requested=input_completeness)\n            text, input_completeness = source.text, source.completeness\n        elif configuration_source != 'unknown':\n            raise ValueError('Unknown configuration source')\n        # Match")
    change(p,"            enriched = enrich_findings(result, report, document_id=result.document_id)","            if source is not None:\n                report = report.model_copy(update={'profile': {**report.profile, **source.profile()}})\n            enriched = enrich_findings(result, report, document_id=result.document_id)")
    p='web/index.html'
    change(p,'Choisissez votre système, puis importez ou collez la configuration complète (running-config).','Choisissez votre système, puis importez ou collez la configuration complète. Pour IOS XE 17, utilisez show running-config all sans filtre.')
    change(p,"audit_mode:enriched ? 'enriched' : 'configuration_only', show_outputs, security_context};","audit_mode:enriched ? 'enriched' : 'configuration_only', show_outputs, security_context, configuration_source:family === 'iosxe' ? 'running_config_all' : 'unknown'};")
    # Keep source limitations visible in the detailed report, not as a choice.
    change(p,"    $('analysis-profile').textContent = 'CIS Level 1 + Level 2 · ' + (enriched ? 'Audit enrichi' : 'Configuration seule');", "    $('analysis-profile').textContent = 'CIS Level 1 + Level 2 · ' + (enriched ? 'Audit enrichi' : 'Configuration seule') + (report.profile.configuration_source ? ' · running-config all (' + report.profile.source_origin + ', ' + report.profile.source_completeness + ')' : '');")
    change(p,"· Complétude supposée ${escapeHtml(scope.input_completeness || 'inconnue')}</p>","· Complétude supposée ${escapeHtml(scope.input_completeness || 'inconnue')} ${report.profile.configuration_source ? ' · Source : ' + escapeHtml(report.profile.configuration_source) + ' · Origine : ' + escapeHtml(report.profile.source_origin) : ''}</p>")
    # Catalogue scope policy: never change normative classification or execution count.
    p='audit/cis_xe17.py'
    change(p,"    verify_registry(catalogue)\n    version=", "    verify_registry(catalogue)\n    from .local_scope import validate_scope, qualify\n    validate_scope(catalogue.controls)\n    version=")
    change(p,"        findings.append(finding)\n    counts=", "        findings.append(qualify(finding))\n    counts=")
    # Documented HTTP authorization commands are not login selectors.
    p='templates/cisco_ios/services/xe17.ttp'
    s=read(p)
    if 'xe17_http_aaa_exec_authz*' in s:raise ValueError('Authorization rules already present')
    for rule,cmd in [('xe17_http_aaa_exec_authz','ip http authentication aaa exec-authorization {{ list_name }}'),('xe17_http_aaa_exec_authz_no','no ip http authentication aaa exec-authorization {{ list_name }}'),('xe17_http_aaa_command_authz','ip http authentication aaa command-authorization {{ level | DIGIT | to_int }} {{ list_name }}'),('xe17_http_aaa_command_authz_no','no ip http authentication aaa command-authorization {{ level | DIGIT | to_int }} {{ list_name }}')]:
        s+=f'\n<group name="{rule}*" method="table">\n{{{{ source_line | DIGIT | to_int }}}} {cmd}\n</group>\n'
    files[p]=s
    p='templates/rule_metadata.json'; meta=json.loads(read(p))
    for name in ('xe17_http_aaa_exec_authz','xe17_http_aaa_exec_authz_no','xe17_http_aaa_command_authz','xe17_http_aaa_command_authz_no'):
        if name in meta:raise ValueError('Existing HTTP authorization metadata')
        meta[name]={'scope':'global'}
    files[p]=json.dumps(meta,indent=2,ensure_ascii=False)+'\n'
    p='parser/xe17_rules.py'
    change(p,"def validate(rule, values):\n    bounds =", "def validate(rule, values):\n    if rule.startswith('xe17_http_aaa_command_authz') and (type(values.get('level')) is not int or not 0 <= values['level'] <= 15):\n        raise ValueError('Invalid HTTP command authorization privilege')\n    bounds =")
    p='schemas/router_contract_v1.py'
    change(p,"class HTTP(Contract):\n", "class HTTPAuthorizationBinding(Contract):\n    privilege_level: StrictInt = Field(ge=0, le=15)\n    method_list: Name\n\n\nclass HTTP(Contract):\n    authorization_exec_method_list: Name | None = Field(default=None, exclude_if=_absent)\n    authorization_command_method_lists: list[HTTPAuthorizationBinding] | None = Field(default=None, exclude_if=_absent)\n")
    p='normalizer/domains/xe17.py'
    change(p,"from schemas.router_contract_v1 import WebAuthParameterMap", "from schemas.router_contract_v1 import WebAuthParameterMap, HTTPAuthorizationBinding")
    change(p,"    if rule.startswith(('xe17_http_aaa', 'xe17_http_auth')) or rule == 'services_http_auth':", """    if rule.startswith('xe17_http_aaa_exec_authz'):
        field = 'authorization_exec_method_list'
        if rule.endswith('_no'):
            if getattr(http, field) == values['list_name']:
                _clear(state, http, field, http_path)
        else:
            state.assign(http, field, values['list_name'], http_path, line)
        state.consumed[line].update(values)
        return
    if rule.startswith('xe17_http_aaa_command_authz'):
        field = 'authorization_command_method_lists'
        path = http_path + '/' + field
        entries = owned_entries(state, http, field, path)
        if rule.endswith('_no'):
            entries = [(item, owners) for item, owners in entries if not (
                item.privilege_level == values['level'] and item.method_list == values['list_name'])]
        else:
            entries = [(item, owners) for item, owners in entries if item.privilege_level != values['level']]
            entries.append((HTTPAuthorizationBinding(privilege_level=values['level'], method_list=values['list_name']),
                            {'privilege_level':line,'method_list':line}))
        publish_entries(state, http, field, path, entries)
        state.consumed[line].update(values)
        return
    if rule.startswith(('xe17_http_aaa', 'xe17_http_auth')) or rule == 'services_http_auth':""")
    p='normalizer/common/coverage.py'
    change(p,"                families = ['xe17_http_' + words[2].replace('-', '_')]", "                if words[:4] == ['ip','http','authentication','aaa'] and len(words)>4 and words[4] in ('exec-authorization','command-authorization'):\n                    families = ['xe17_http_authorization']\n                else:\n                    families = ['xe17_http_' + words[2].replace('-', '_')]")
    p='audit/rules/xe17.py'
    change(p,"    if method == 'enable':\n        return verdict(False,", "    if method == 'enable' and (f.value(HTTP+('authorization_exec_method_list',)) is not None or f.value(HTTP+('authorization_command_method_lists',))):\n        return review('HTTP authorization is separately declared; verify effective login selector before concluding.', *paths, applicable=True)\n    if method == 'enable':\n        return verdict(False,")
    # Optional registry: schema extended, legacy registry and adapters unchanged.
    p='schemas/operational_evidence_v1.py'
    change(p,"Completeness = Literal", "from .xe17_show_rows import InterfaceBriefRow, NTPAssociationRow, WebAuthMapRow, ACLRow, InterfaceACLRow\n\nCompleteness = Literal")
    change(p,"'show ip access-lists', 'show cdp', 'show logging']", "'show ip access-lists', 'show cdp', 'show logging', 'show ip http server status',\n                   'show ip http server secure status', 'show ntp associations', 'show ip interface brief',\n                   'show ip admission status banners']")
    change(p,"    'show ip access-lists': ('acl_identity', 'ordered_entries'),", "    'show ip access-lists': ('acl_identity', 'ordered_entries'),\n    'show ip http server status': ('http_enabled','https_enabled','http_auth_method','http_max_connections','http_idle_seconds','http_life_seconds','http_request_limit'),\n    'show ip http server secure status': ('https_enabled',),\n    'show ntp associations': ('ntp_associations',),\n    'show ip interface brief': ('interface_brief',),\n    'show ip admission status banners': ('webauth_maps',),")
    change(p,"'console_severity', 'trap_enabled', 'trap_severity', 'transport_input', 'transport_output']", "'console_severity', 'trap_enabled', 'trap_severity', 'transport_input', 'transport_output',\n                   'http_enabled','https_enabled','http_auth_method','http_max_connections','http_idle_seconds','http_life_seconds','http_request_limit',\n                   'ntp_associations','interface_brief','webauth_maps','interface_identity','proxy_arp','local_proxy_arp','urpf','acl','acl_identity','ordered_entries']")
    change(p,"| Annotated[tuple[SNMPRemoteEngine, ...], Field(max_length=512)] | None)", "| Annotated[tuple[SNMPRemoteEngine, ...], Field(max_length=512)]\n            | Annotated[tuple[InterfaceBriefRow,...], Field(max_length=2048)]\n            | Annotated[tuple[NTPAssociationRow,...], Field(max_length=512)]\n            | Annotated[tuple[WebAuthMapRow,...], Field(max_length=512)]\n            | Annotated[tuple[ACLRow,...], Field(max_length=512)]\n            | Annotated[tuple[InterfaceACLRow,...], Field(max_length=2)] | None)")
    change(p,"'transport_output': TerminalTransports}.get(self.name, str)", "'transport_output': TerminalTransports, 'http_enabled':bool,'https_enabled':bool,'proxy_arp':bool,'local_proxy_arp':bool,\n                        'http_max_connections':int,'http_idle_seconds':int,'http_life_seconds':int,'http_request_limit':int,\n                        'ntp_associations':tuple,'interface_brief':tuple,'webauth_maps':tuple,'acl':tuple,'ordered_entries':tuple}.get(self.name, str)")
    change(p,"'tty_inventory': TerminalLine}.get(self.name)", "'tty_inventory': TerminalLine, 'ntp_associations':NTPAssociationRow,'interface_brief':InterfaceBriefRow,\n                        'webauth_maps':WebAuthMapRow,'acl':InterfaceACLRow,'ordered_entries':ACLRow}.get(self.name)")
    p='show_parsers/registry.py'
    change(p,"from .logging import parse_logging", "from .logging import parse_logging\nfrom .xe17_local import parse_http, parse_ntp, parse_interface_brief, parse_interface, parse_acl, parse_webauth\n\n_XE_ONLY = frozenset({'show ip http server status','show ip http server secure status','show ntp associations','show ip interface brief','show ip admission status banners'})")
    change(p,"**dict.fromkeys(get_args(Command)),", "**dict.fromkeys(c for c in get_args(Command) if c not in _XE_ONLY),")
    change(p,"def identify(command: str) -> tuple[CommandTarget, bool]:", "XE17_REGISTRY = MappingProxyType({**REGISTRY,\n    'show ip http server status':Adapter(parse_http,'xe17-http-v1'),\n    'show ip http server secure status':Adapter(parse_http,'xe17-http-v1'),\n    'show ntp associations':Adapter(parse_ntp,'xe17-ntp-v1'),\n    'show ip interface brief':Adapter(parse_interface_brief,'xe17-ifbrief-v1'),\n    'show ip interface':Adapter(parse_interface,'xe17-interface-v1'),\n    'show ip access-lists':Adapter(parse_acl,'xe17-acl-preview-v1'),\n    'show ip admission status banners':Adapter(parse_webauth,'xe17-webauth-preview-v1'),\n})\n\ndef identify(command: str, *, registry=None) -> tuple[CommandTarget, bool]:\n    registry = REGISTRY if registry is None else registry")
    change(p,"        if name in REGISTRY:","        if name in registry:")
    p='show_parsers/preflight.py'
    change(p,"def inspect(raw, target, filtered, hostname):", "def inspect(raw, target, filtered, hostname, *, registry=None):")
    change(p,"echoed, echo_filter = identify(content)","echoed, echo_filter = identify(content, registry=registry)")
    change(p,"def normalize_captures(raw_captures, hostname):", "def normalize_captures(raw_captures, hostname, *, registry=None):\n    registry = REGISTRY if registry is None else registry")
    change(p,"target, filtered = identify(raw.command)\n        item = inspect(raw, target, filtered, hostname)","target, filtered = identify(raw.command, registry=registry)\n        item = inspect(raw, target, filtered, hostname, registry=registry)")
    change(p,"adapter = REGISTRY[target.command]", "adapter = registry[target.command]")
    p='show_parsers/transaction.py'
    change(p,"report=None, reason_codes=None):", "report=None, reason_codes=None, *, registry=None):")
    change(p,"captures=normalize_captures(request.show_outputs, hostname),", "captures=normalize_captures(request.show_outputs, hostname, registry=registry),")
    for src in (HERE/'overlay').rglob('*'):
        if src.is_file() and '__pycache__' not in src.parts:
            rel=src.relative_to(HERE/'overlay').as_posix()
            if rel in files or (root/rel).exists():raise ValueError(f'Overlay conflict: {rel}')
            files[rel]=src.read_text(encoding='utf-8')
    for p,s in files.items():
        if p.endswith('.py'):compile(s,p,'exec')
    return files

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--repo',type=Path,required=True);parser.add_argument('--apply',action='store_true');args=parser.parse_args()
    root=args.repo.resolve()
    if not (root/'AGENTS.md').is_file() or not (root/'audit/cis_xe17.py').is_file():raise SystemExit('Expected repository root')
    # Refuse to overwrite local modifications to any target. A later HEAD is
    # deliberately left to Codex for manual anchor review.
    head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    if head!=BASE:raise SystemExit(f'HEAD {head} differs from prepared base {BASE}; review manually, do not force.')
    files=plan(root); schema='schemas/router_contract_v1.schema.json'
    targets=set(files)|{schema}
    dirty=subprocess.check_output(['git','status','--porcelain','--',*sorted(targets)],cwd=root,text=True)
    if dirty.strip():raise SystemExit('Target files have local changes; review manually before integration.')
    print('Prepared changes:',*sorted(targets),sep='\n  ')
    if not args.apply:print('Dry-run only. No files modified.');return
    old={p:(root/p).read_bytes() if (root/p).exists() else None for p in targets}
    try:
        for p,s in files.items():
            target=root/p;target.parent.mkdir(parents=True,exist_ok=True);target.write_text(s,encoding='utf-8',newline='\n')
        command="from schemas.router_contract_v1 import router_contract_v1_schema; import json; from pathlib import Path; Path('schemas/router_contract_v1.schema.json').write_text(json.dumps(router_contract_v1_schema(),indent=2,ensure_ascii=False)+'\\n',encoding='utf-8')"
        subprocess.run([sys.executable,'-c',command],cwd=root,check=True)
        check="from audit.catalog.xe17_loader import CISIOSXE17Catalog; from audit.cis_xe17 import verify_registry; from audit.local_scope import validate_scope; from show_parsers.registry import REGISTRY,XE17_REGISTRY; import xe17_local_operation,web_analysis,webapp; c=CISIOSXE17Catalog(); verify_registry(c); validate_scope(c.controls); assert 'show ip http server status' not in REGISTRY and XE17_REGISTRY['show ip http server status'] is not None; print('Imports, catalog and registry OK')"
        subprocess.run([sys.executable,'-c',check],cwd=root,check=True)
        subprocess.run(['git','diff','--check'],cwd=root,check=True)
    except BaseException:
        for p,content in old.items():
            target=root/p
            if content is None:target.unlink(missing_ok=True)
            else:target.write_bytes(content)
        raise
    print('Applied. No configuration or simulated audit tests executed. Manual validation remains required.')
if __name__=='__main__':main()
