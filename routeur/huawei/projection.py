"""Partial declaration projection, never an effective configuration or audit input.
No fallback contract: import and validate the actual project schema when present.
"""
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import json


@lru_cache(maxsize=1)
def _schema_validator():
    from jsonschema import Draft202012Validator
    path = Path(__file__).resolve().parents[1] / 'schemas/router_contract_v1.schema.json'
    return Draft202012Validator(json.loads(path.read_text(encoding='utf-8')),
                                format_checker=Draft202012Validator.FORMAT_CHECKER)

def build_projection(parsed,facts, *, static_input=False):
    # Native facts remain accessible even when partial capture is rejected here.
    if not static_input and (not parsed.platform_qualified or parsed.export_kind!='include-default' or not parsed.terminator_seen or any(s.status in ('invalid','protected') for s in parsed.statements) or any(x.startswith(('ORPHAN_INDENT:','INHERITANCE_UNRESOLVED:','GROUP_BOUNDARY_UNVERIFIED:','RELEASE_MISMATCH:','OPAQUE_MULTILINE:','MARKER_INDENT_AMBIGUOUS:')) for x in parsed.issues)): return None
    good=[f for f in facts if f.state=='declared']; by_scope=defaultdict(list)
    if static_input and not good:
        return None
    for f in good: by_scope[f.scope].append(f)
    out={'contract_version':'1.0.0','device':{'vendor':'huawei','platform':parsed.platform,'software_version':parsed.release},'system':{},'interfaces':None,'interface_aggregations':None,'network_instances':None,'routing':{},'routing_policies':{},'security':{},'nat':{},'vpn':{},'qos':{},'mpls':{},'multicast':{},'pki':{},'extensions':{}}
    root=by_scope[()]
    host=next((f.value for f in root if f.key=='hostname'),None)
    if host is not None: out['system']['identity']={'hostname':host}
    algmap={'ssh_cipher':'server_encryption_algorithms','ssh_hmac':'server_mac_algorithms','ssh_kex':'server_kex_algorithms','ssh_publickey':'server_publickey_algorithms'}
    ssh={algmap[f.key]:f.value['algorithms'] for f in root if f.key in algmap}
    legacy_root_clear = not any(s.status in ('unknown', 'invalid') and not s.parents for s in parsed.statements)

    def root_clear(*namespaces):
        if not static_input:
            return legacy_root_clear
        return not any(
            not s.parents and s.impact_namespace in (*namespaces, None, 'apply-command-group')
            and (s.status in ('unknown', 'invalid', 'protected') or s.marker
                 or s.impact_namespace == 'apply-command-group')
            for s in parsed.statements
        )

    if ssh and root_clear('ssh'):
        out['system']['management']={'ssh':ssh}
    if root_clear('telnet'):
        telnet=next((f.value for f in root if f.key=='telnet_disable'),None)
        if telnet is not None: out['system'].setdefault('management',{})['telnet']={'enabled':telnet}
    if root_clear('ntp', 'ntp-service'):
        ntp={}
        if any(f.key=='ntp_auth' for f in root): ntp['authentication_enabled']=True
        # An NTP server list may be partial: only direct positive declarations, no absence claim.
        servers=[{'address':f.value['address'],**({'key_id':f.value['id']} if 'id' in f.value and 1<=f.value['id']<=65535 else {})} for f in root if f.key in ('ntp_server','ntp_server_plain') and ('id' not in f.value or 1<=f.value['id']<=65535)]
        if servers and not any(f.key in ('ntp_server','ntp_server_plain','ntp_server_reference') and f.state!='declared' for f in facts):
            ntp['servers']=list({s['address']:s for s in servers}.values())
        if ntp: out['system']['ntp']=ntp
    # Only exact, unmarked supported declarations; no negative inference or default route context.
    objects=defaultdict(list)
    for f in root:
        if f.key in ('interface','vpn_instance'): objects[(f.key,f.value['name'])].append(f)
    interfaces=[]; vrfs=[]
    interface_names = {f.lines[0]: f.value['name'] for f in root if f.key == 'interface'}
    opaque_roots={s.parents[0] for s in parsed.statements if s.parents and (s.status in ('unknown','invalid','protected') or s.marker)}
    if static_input:
        opaque_roots.update(s.parents[0] for s in parsed.statements if s.parents and s.impact_namespace == 'apply-command-group')
    opaque_roots.update(f.scope[0] for f in facts if f.scope and f.state in ('unresolved','conflict','offline'))
    all_objects=defaultdict(int)
    for s in parsed.statements:
        if s.status=='recognized' and s.command in ('interface','vpn_instance'):
            all_objects[(s.command,s.args['name'])]+=1
    for (kind,name),group in objects.items():
        if len(group)!=1 or all_objects[(kind,name)]!=1: continue
        f=group[0]; scope=(f.lines[0],)
        if kind=='vpn_instance': vrfs.append({'name':name,'kind':'L3VRF'}); continue
        i={'name':name,'kind':'unknown'}
        if name.lower().startswith('loopback'): i['kind']='loopback'
        if name.lower().startswith('eth-trunk'): i['kind']='lag'
        # Keep address inventory unknown if any unrecognized child exists; otherwise project positive declarations.
        if scope[0] not in opaque_roots:
            addresses=[dict(v.value, **({'secondary':True} if v.key=='ipv4_secondary' else {}))
                       for v in by_scope[scope] if v.key in ('ipv4','ipv4_secondary')]
            addresses=list({(address['address'], address['prefix_length'], address.get('secondary')):address
                            for address in addresses}.values())
            if addresses: i['ipv4']={'addresses':addresses,'assignment_method':'static'}
            addresses6=[{'address':v.value['address'],'prefix_length':v.value['prefix_length']} for v in by_scope[scope] if v.key=='ipv6']
            if addresses6: i['ipv6']={'addresses':addresses6}
            local={v.key:v.value for v in by_scope[scope] if v.key not in ('ipv4','ipv6')}
            if 'interface_description' in local: i['description']=local['interface_description']
            if 'shutdown_undo' in local: i['admin_enabled']=local['shutdown_undo']
            if 'interface_mtu' in local and 'interface_ipv6_mtu' not in local: i['mtu']=local['interface_mtu']
            if local.get('ipv6_enable') is True: i.setdefault('ipv6',{})['enabled']=True
            if local.get('vpn_binding_reference') is not None and 'vpn_binding' in local: i['vrf']=local['vpn_binding']
            if local.get('eth_trunk_reference') is not None:
                target_line = local['eth_trunk_reference']['target_line']
                if target_line in interface_names:
                    i['lag'] = interface_names[target_line]
            mode=local.get('switchport_mode',{}).get('mode')
            if mode and local.get('portswitch') is True: i['switchport_mode']=mode
            if mode=='access' and local.get('portswitch') is True and 'access_vlan_reference' in local and 'access_vlan' in local: i['switchport_access_vlan']=local['access_vlan']['id']
        interfaces.append(i)
    if interfaces: out['interfaces']=interfaces
    if vrfs: out['network_instances']=vrfs
    routes=[f.value for f in root if f.key=='static_route']
    if routes: out['routing']['static_routes']=routes
    return out

def project(parsed,facts,*,validate=True,static_input=False):
    payload=build_projection(parsed,facts,static_input=static_input)
    if payload is None: return None,'input_not_qualified_for_projection'
    if not validate: return None,'validation_disabled_no_public_projection'
    try:
        from schemas.router_contract_v1 import RouterContractV1
    except ModuleNotFoundError as exc:
        if exc.name not in ('schemas','schemas.router_contract_v1'): return None,'contract_dependency_missing'
        return None,'project_contract_unavailable'
    try:
        model=RouterContractV1.model_validate(payload)
        # Keep only supplied values, not schema defaults from other vendors.
        result=model.model_dump(mode='json',exclude_unset=True)
        _schema_validator().validate(result)
        return result,'validated_partial_declarations'
    except Exception:
        # Never emit validation exception input values.
        return None,'project_contract_validation_failed'
