"""Independent, model-informed audit facts beyond the common projections.
Every record refers to the original native tree. No effective defaults or verdicts.
"""
from .core import ROOT, pointer, local, get, lookup, text, integer, enabled, boolean, address, field
from .inventory import DEFAULT_REFERENCES
import ipaddress

def native_at(native,path):
    return lookup({'native':{ROOT:native}},path)['value']

def v(d,k):return get(d,k)
def primitive(x):return x if type(x) in (str,int,bool,float) else None

def annotate_facts(facts,diagnostics):
    defs={r['schema_path']:r for r in DEFAULT_REFERENCES}
    # Model-qualified path types, not generic guesses about arbitrary leaf names.
    typed={
      'system/name':text,'system/security/telnet-server':boolean,'system/security/ftp-server':boolean,
      'system/security/ssh/server-admin-state':enabled,'system/security/ssh/permit-empty-passwords':boolean,
      'system/security/ssh/listening-port':lambda x:integer(x,1,65535),
      'system/security/ssh/preserve-key':boolean,
      'system/time/ntp/admin-state':enabled,'system/time/ntp/server/version':lambda x:integer(x,1,4),
      'system/time/ntp/server/prefer':boolean,'router/autonomous-system':lambda x:integer(x,1),
      'router/router-id':lambda x:address(x,4),'router/interface/admin-state':enabled,
      'router/interface/ipv4/primary/address':lambda x:address(x,4),
      'router/interface/ipv4/primary/prefix-length':lambda x:integer(x,0,32),
      'router/bgp/router-id':lambda x:address(x,4),'router/bgp/admin-state':enabled,
      'router/bgp/group/peer-as':lambda x:integer(x,1),'router/bgp/neighbor/peer-as':lambda x:integer(x,1),
      'router/bgp/group/admin-state':enabled,'router/bgp/neighbor/admin-state':enabled,
      'router/ospf/admin-state':enabled,'router/ospf3/admin-state':enabled,'router/isis/admin-state':enabled,
      'port/admin-state':enabled,'lag/admin-state':enabled,'service/vprn/admin-state':enabled,
      'log/log-id/admin-state':enabled,'log/syslog/address':address,
      'system/security/aaa/remote-servers/radius/server/address':address,
      'system/security/aaa/remote-servers/tacplus/server/address':address,
      'service/vprn/interface/ipv4/primary/address':lambda x:address(x,4),
      'service/vprn/interface/ipv4/primary/prefix-length':lambda x:integer(x,0,32),
    }
    for f in facts:
        p=f['schema_path']; raw=f['value']; f['semantic_validation']='not_qualified'
        if p in typed and f['type']!='redacted':
            normalized=typed[p](raw)
            f['semantic_validation']='mapped' if normalized is not None else 'invalid_or_unsupported'
            f['normalized_value']=normalized
            if normalized is None:diagnostics.append({'code':'TYPED_VALUE_UNQUALIFIED','paths':[f['path']]})
        if p in defs:
            # Equality does not establish origin. Never apply a default to a missing leaf.
            d=defs[p]['yang_default']; f['matches_documented_default']=(type(raw)==type(d) and raw==d)

def build_semantic(native,inventory,diagnostics):
    records={k:[] for k in ('users','aaa_servers','aaa_profiles','snmp_communities','snmp_views','syslog_servers','log_policies','static_routes','routing_protocols','service_interfaces','service_access_points','sdp','routing_policies','prefix_lists','qos_policies','ipsec_policies','ipsec_transforms','security_filters','other_entities')}
    # All keys below are based on inspected YANG list declarations. Unknown keys are retained as native.
    def select(d,keys):return {k:primitive(v(d,k)) for k in keys if v(d,k) is not None and primitive(v(d,k)) is not None}
    for e in inventory['entities']:
        schema=e['schema_path']; src=e['source']; d=native_at(native,src)
        if not isinstance(d,dict):continue
        if e.get('scope')=='group_template':continue
        row={'source':src,'schema_path':schema,'identity':e['identity'],'identity_status':e['identity_status'],'qualification':'observed_in_export','effective_status':'unqualified'}
        # Include only scalars appropriate to each model path. All other fields are addressable in native.
        if schema=='system/security/user-params/local-user/user':
            row.update(select(d,('user-name','home-directory','restricted-to-home','save-when-restricted','cli-engine')))
            pw=v(d,'password');row['password_material_present']=pw.get('nonempty_in_export') if isinstance(pw,dict) and pw.get('$redacted') else None
            records['users'].append(row)
        elif '/aaa/remote-servers/' in schema and schema.endswith('/server'):
            row.update(select(d,('index','address','port','admin-state','authenticator','server-name','tls-client-profile','tls-profile')));row['protocol']=schema.split('/')[-2]
            secret=v(d,'secret');row['secret_material_present']=secret.get('nonempty_in_export') if isinstance(secret,dict) and secret.get('$redacted') else None
            records['aaa_servers'].append(row)
        elif schema=='system/security/aaa/local-profiles/profile':records['aaa_profiles'].append(row)
        elif schema.endswith('/snmp/community'):
            row.update(select(d,('access-permissions','version','source-access-list')));records['snmp_communities'].append(row)
        elif schema=='system/security/snmp/view':records['snmp_views'].append(row)
        elif schema in ('log/syslog','service/vprn/log/syslog'):
            row.update(select(d,('syslog-name','address','port','severity','facility','tls-client-profile')));records['syslog_servers'].append(row)
        elif schema in ('log/log-id','service/vprn/log/log-id'):
            row.update(select(d,('name','id','admin-state','description','filter')));dest=v(d,'destination');row['syslog_reference']=text(v(dest,'syslog'));records['log_policies'].append(row)
        elif schema in ('router/static-routes/route','service/vprn/static-routes/route'):
            row.update(select(d,('ip-prefix','route-type','tag')));records['static_routes'].append(row)
        elif schema in ('router/ospf','router/ospf3','router/isis'):
            row.update(select(d,('ospf-instance','isis-instance','admin-state','router-id')));records['routing_protocols'].append(row)
        elif schema in ('service/vprn/interface','service/ies/interface','service/vpls/interface'):
            row.update(select(d,('interface-name','admin-state','description')));records['service_interfaces'].append(row)
        elif schema.startswith('service/') and schema.endswith('/sap'):
            row.update(select(d,('sap-id','admin-state','description')));records['service_access_points'].append(row)
        elif schema=='service/sdp':row.update(select(d,('sdp-id','admin-state','description')));records['sdp'].append(row)
        elif schema=='policy-options/policy-statement':records['routing_policies'].append(row)
        elif schema=='policy-options/prefix-list':records['prefix_lists'].append(row)
        elif schema in ('qos/sap-ingress','qos/sap-egress','qos/network','qos/network-queue'):records['qos_policies'].append(row)
        elif schema=='ipsec/ike-policy':row.update(select(d,('id','ike-transform','ipsec-lifetime','match-peer-id-to-cert','pfs')));records['ipsec_policies'].append(row)
        elif schema=='ipsec/ipsec-transform':row.update(select(d,('id','esp-auth-algorithm','esp-encryption-algorithm','ipsec-lifetime','pfs-dh-group')));records['ipsec_transforms'].append(row)
        elif schema in ('filter/ip-filter','filter/ipv6-filter','filter/mac-filter'):records['security_filters'].append(row)
        else:records['other_entities'].append(row)
    # A server object and an active log association are distinct observations.
    refs=[]
    for log in records['log_policies']:
        name=log.get('syslog_reference')
        if not name:continue
        scope=log['source'].split('/log-id/')[0]
        targets=[s['source'] for s in records['syslog_servers'] if s.get('syslog-name')==name and s['source'].split('/syslog/')[0]==scope]
        refs.append({'source':log['source'],'target_kind':'syslog_server','target':name,'candidate_sources':targets,'status':'observed_target' if len(targets)==1 else 'ambiguous' if targets else 'target_not_observed'})
    return {'objects':records,'references':refs,'completeness':'unknown','note':'Native facts are the full structural representation; semantic records are selective views.'}
