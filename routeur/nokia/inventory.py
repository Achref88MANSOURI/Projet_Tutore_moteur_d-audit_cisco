"""Schema-informed list identity inventory, with lossless generic fallback.
Only selected identities/default statements inspected in the 25.7 YANG repository
are registered. This is not a YANG validator or full effective-state resolver.
"""
from .core import ROOT, pointer, local, domains, get, schema_name

# Paths use schema member names, omit list indices; exact matching avoids cross-context guesses.
KEYS={
 'router':('router-name',), 'router/interface':('interface-name',),
 'router/bgp/group':('group-name',), 'router/bgp/neighbor':('ip-address',),
 'router/ospf':('ospf-instance',), 'router/ospf3':('ospf-instance',), 'router/isis':('isis-instance',),
 'router/ospf/area':('area-id',), 'router/ospf3/area':('area-id',),
 'router/ospf/area/interface':('interface-name',), 'router/ospf3/area/interface':('interface-name',),
 'router/isis/interface':('interface-name',),
 'port':('port-id',), 'lag':('lag-name',), 'lag/port':('port-id',),
 'system/time/ntp/server':('ip-address','router-instance'), 'system/time/ntp/peer':('ip-address','router-instance'),
 'system/time/sntp/server':('ip-address',),
 'system/security/snmp/community':('community-string',), 'system/security/snmp/view':('view-name','subtree'),
 'policy-options/prefix-list':('name',), 'policy-options/community':('name',), 'policy-options/policy-statement':('name',),
 'policy-options/policy-statement/entry':('entry-id',),
 'filter/ip-filter':('filter-name',), 'filter/ip-filter/entry':('entry-id',),
 'service/vprn':('service-name',), 'service/vpls':('service-name',), 'service/ies':('service-name',), 'service/epipe':('service-name',),
 'service/vprn/interface':('interface-name',), 'service/ies/interface':('interface-name',), 'service/vpls/interface':('interface-name',),
 'service/vprn/network-interface':('interface-name',),
 'service/epipe/sap':('sap-id',), 'service/vpls/sap':('sap-id',), 'service/sdp':('sdp-id',),
 'qos/sap-ingress':('sap-ingress-policy-name',), 'qos/sap-egress':('sap-egress-policy-name',), 'qos/network':('network-policy-name',), 'qos/network-queue':('network-queue-policy',),
 'groups/group':('name',),
 'system/security/user-params/local-user/user':('user-name',),
 'system/security/aaa/remote-servers/radius/server':('index',),
 'system/security/aaa/remote-servers/ldap/server':('index',),
 'system/security/aaa/remote-servers/tacplus/server':('index',),
 'system/security/aaa/local-profiles/profile':('user-profile-name',),
 'system/security/aaa/local-profiles/profile/entry':('entry-id',),
 'log/log-id':('name',), 'log/syslog':('syslog-name',),
 'filter/ipv6-filter':('filter-name',), 'filter/mac-filter':('filter-name',),
 'filter/ipv6-filter/entry':('entry-id',), 'filter/mac-filter/entry':('entry-id',),
 'router/static-routes/route':('ip-prefix','route-type'),
 'router/static-routes/route/next-hop':('ip-address',),
 'router/static-routes/route/interface':('interface-name',),
 'service/vprn/static-routes/route':('ip-prefix','route-type'),
 'service/vprn/static-routes/route/next-hop':('ip-address',),
 'service/vprn/static-routes/route/interface':('interface-name',),
 'service/vprn/bgp/group':('group-name',), 'service/vprn/bgp/neighbor':('ip-address',),
 'service/vprn/interface/sap':('sap-id',), 'service/ies/interface/sap':('sap-id',),
 'service/vprn/aaa/remote-servers/tacplus/server':('index',),
 'service/vprn/aaa/remote-servers/radius/server':('index',),
 'service/vprn/log/log-id':('name',), 'service/vprn/log/syslog':('syslog-name',),
 'service/vprn/snmp/community':('community-string',),
 'ipsec/ike-policy':('id',), 'ipsec/ipsec-transform':('id',),
 'router/ospf/area/interface/neighbor':('address',),
 'router/bgp/group/dynamic-neighbor/interface':('interface-name',),
 
}
KEYS.update({
 **{f'system/security/management-access-filter/{family}/entry':('entry-id',)
    for family in ('ip-filter', 'ipv6-filter', 'mac-filter')},
 'system/security/dist-cpu-protection/policy':('policy-name',),
 **{f'system/security/dist-cpu-protection/policy/{policer}':('policer-name',)
    for policer in ('static-policer', 'local-monitoring-policer')},
 'system/security/dist-cpu-protection/policy/protocol':('protocol-name',),
 'qos/sap-ingress/fc':('fc-name',),
 **{f'{branch}/{kind}':(f'{kind}-id',) for kind in ('queue', 'policer')
    for branch in ('qos/sap-ingress', 'service/vpls/sap/ingress/qos/sap-ingress/overrides')},
 **{f'system/security/keychains/keychain/{direction}/entry':('keychain-entry-index',)
    for direction in ('bidirectional', 'send', 'receive')},
 'router/ospf/area/interface/message-digest-key':('key-id',),
 'policy-options/community/member':('member',),
 'ipsec/static-sa':('name',),
 'service/vpls/mesh-sdp':('sdp-bind-id',), 'service/vpls/spoke-sdp':('sdp-bind-id',),
 'system/security/snmp/usm-community':('community-string',),
 'system/security/snmp/access':('group','context','security-model','security-level'),
 'system/security/snmp/source-access-list':('list-name',),
 'system/security/snmp/source-access-list/source-host':('host-name',),
 'system/security/tls/client-tls-profile':('client-profile-name',),
 'system/security/tls/trust-anchor-profile':('trust-anchor-profile-name',),
 'system/security/tls/trust-anchor-profile/trust-anchor':('ca-profile-name',),
 'system/security/tls/cert-profile':('cert-profile-name',),
 'system/security/tls/client-cipher-list':('client-cipher-list-name',),
 'system/security/tls/client-group-list':('client-group-list-name',),
 'system/security/tls/client-signature-list':('client-signature-list-name',),
 'system/security/ssh/server-mac-list-v2/mac':('index',), 'system/security/ssh/client-mac-list-v2/mac':('index',),
 'system/security/pki/ca-profile':('ca-profile-name',), 'system/transmission-profile':('name',),
 'system/time/ntp/authentication-key':('key-id',), 'system/security/keychains/keychain':('keychain-name',),
 'router/bgp/group/prefix-limit':('family',), 'router/bgp/neighbor/prefix-limit':('family',),
 'service/vprn/bgp/group/prefix-limit':('family',), 'service/vprn/bgp/neighbor/prefix-limit':('family',),
 'router/igmp/interface':('ip-interface-name',), 'router/mld/interface':('ip-interface-name',), 'router/pim/spt-switchover':('ip-prefix',),
 'router/interface/ipv6/address':('ipv6-address',), 'service/vprn/interface/ipv6/address':('ipv6-address',),
 'router/ipv6/router-advertisement/interface':('ip-int-name',),
 'system/security/cpm-filter/ip-filter/entry':('entry-id',), 'system/security/cpm-filter/ipv6-filter/entry':('entry-id',), 'system/security/cpm-filter/mac-filter/entry':('entry-id',),
 'filter/log':('log-id',),
 'router/ldp/interface-parameters/interface':('ip-int-name',),
 'router/ldp/tcp-session-parameters/peer-transport':('ip-address',),
 'router/rsvp/interface':('ip-int-name',),
 'router/msdp/group':('group-name',), 'router/msdp/group/peer':('ip-address',),
 'router/msdp/peer':('ip-address',),
})

# Containers read by qualified decisions and whose absence is semantically
# significant. Preserve unrecognized keys in the normalized native tree.
AUDIT_CONTAINERS = frozenset((
 'system/security/ssh', 'system/security/user-params/local-user',
 'system/security/user-params/local-user/user/access', 'system/security/user-params/local-user/user/console',
 'system/security/aaa', 'system/security/aaa/local-profiles', 'system/security/aaa/remote-servers',
 'system/security/aaa/remote-servers/radius', 'system/security/aaa/remote-servers/tacplus',
 'system/security/aaa/remote-servers/ldap', 'service/vprn/bgp-ipvpn', 'service/vprn/bgp-ipvpn/mpls',
 'system', 'system/login-control', 'system/security', 'system/security/user-params',
 'system/security/pki', 'system/security/cpm-filter', 'system/security/cpm-filter/ip-filter',
 'system/security/cpm-filter/ipv6-filter', 'system/security/cpm-filter/mac-filter',
 'system/time', 'system/time/ntp', 'service', 'log', 'filter',
 'router/bgp', 'router/ldp', 'router/rsvp', 'router/msdp', 'router/mpls', 'router/igmp', 'router/mld',
 'router/pim', 'router/ipv6', 'router/ipv6/router-advertisement', 'service/vprn/bgp',
 'service/vprn/ldp', 'service/vprn/rsvp', 'service/vprn/msdp', 'service/vprn/mpls',
 'router/ldp/interface-parameters', 'router/ldp/tcp-session-parameters',
 'service/vpls/fdb', 'service/vpls/fdb/table', 'service/vpls/igmp-snooping', 'service/vpls/mld-snooping',
))
# Reference-only defaults: never fill missing fields on this basis.
YANG='https://github.com/nokia-steward/7x50_YangModels/blob/master/latest_sros_25.7/nokia-submodule/'
DEFAULT_REFERENCES=[{'schema_path':p,'yang_default':v,'source':YANG+m+'.yang','status':status,'applied':False} for p,v,m,status in [
 ('system/security/ssh/server-admin-state','enable','nokia-conf-system-security-ssh','current'),
 ('system/security/ssh/permit-empty-passwords',True,'nokia-conf-system-security-ssh','current'),
 ('system/security/ssh/preserve-key',False,'nokia-conf-system-security-ssh','current'),
 ('system/security/ssh/listening-port',22,'nokia-conf-system-security-ssh','current'),
 ('system/security/ssh/version','2','nokia-conf-system-security-ssh','obsolete'),
 ('system/security/telnet-server',False,'nokia-conf-system-security','current'),
 ('system/security/ftp-server',False,'nokia-conf-system-security','current'),
 ('system/time/ntp/admin-state','disable','nokia-conf-system-time','current'),
 ('router/bgp/admin-state','enable','nokia-conf-router-bgp','current'),
 ('router/bgp/group/admin-state','enable','nokia-conf-router-bgp','current'),
 ('router/bgp/neighbor/admin-state','enable','nokia-conf-router-bgp','current'),
 ('router/ospf/admin-state','disable','nokia-conf-router-ospf','current'),
 ('router/isis/admin-state','disable','nokia-conf-router-isis','current'),
 ('service/vprn/admin-state','disable','nokia-conf-svc-vprn','current'),
 ('lag/admin-state','disable','nokia-conf-lag','current')]]

def build_inventory(native,diagnostics):
    entities=[]; collections=[]; sections=[]
    def visit(x,p,s):
        schema='/'.join(s)
        if schema in KEYS and not isinstance(p[-1],int) and not isinstance(x,list):
            diagnostics.append({'code':'EXPECTED_LIST_SHAPE','paths':[pointer(p)]})
        if schema in AUDIT_CONTAINERS and not isinstance(x,dict):
            diagnostics.append({'code':'EXPECTED_CONTAINER_SHAPE','paths':[pointer(p)]})
        if isinstance(x,dict):
            if x.get('$redacted') is True and set(x)=={'$redacted','nonempty_in_export'}:return
            for k,v in x.items():visit(v,p+(k,),s+(schema_name(k),))
        elif isinstance(x,list):
            schema='/'.join(s); keys=KEYS.get(schema,()); seen={}
            collections.append({'source':pointer(p),'schema_path':schema,'count':len(x),'identity_keys':list(keys),'domains':domains(p[1:]),'completeness':'unknown'})
            for i,v in enumerate(x):
                if keys and not isinstance(v,dict):diagnostics.append({'code':'EXPECTED_LIST_ENTRY_OBJECT','paths':[pointer(p+(i,))]})
                if isinstance(v,dict):
                    ident={k:get(v,k) for k in keys}; qual=bool(keys) and all(type(a) in (str,int) and a!='' for a in ident.values())
                    if qual:
                        marker=tuple((k,type(a).__name__,a) for k,a in ident.items())
                        if marker in seen:
                            diagnostics.append({'code':'DUPLICATE_LIST_IDENTITY',
                                                'paths':[pointer(p+(seen[marker],)), pointer(p+(i,))]})
                        else:
                            seen[marker] = i
                    entities.append({'source':pointer(p+(i,)),'schema_path':schema,'identity':ident if qual else None,'identity_status':'observed' if qual else 'unknown','scope':'group_template' if s and s[0]=='groups' else 'configuration_export','domains':domains(p[1:])})
                visit(v,p+(i,),s)
    for k,v in native.items():
        sections.append({'name':k,'source':pointer((ROOT,k)),'domains':domains((k,))})
        visit(v,(ROOT,k),(schema_name(k),))
    return {'sections':sections,'collections':collections,'entities':entities}
