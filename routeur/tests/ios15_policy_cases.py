"""Independent scenarios. No imports from the analyzer."""
from hashlib import sha256
from pathlib import Path
import json

BASE = """version 15.6
hostname DEMO
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 ip access-group EDGE in
 shutdown
!
ip access-list extended EDGE
 10 permit ip 198.51.100.0 0.0.0.255 any
 20 deny ip any any
!
access-list 12 permit 10.1.0.0 0.0.0.255
access-list 12 deny any
line vty 0 4
 access-class 12 in
!
snmp-server community DEMO ro 12
snmp-server host 192.0.2.1 version 2c DEMO
snmp-server enable traps snmp authentication linkup
no snmp-server enable traps snmp linkdown
end
"""
FIELDS = ('protected_internal_prefixes', 'authorized_vty_sources', 'authorized_snmp_sources',
          'approved_snmp_destinations', 'required_snmp_notifications')
DEFAULT = ('203.0.113.0/24', '10.1.0.0/24', '10.1.0.0/24', '192.0.2.1', 'authentication linkup')
IFACE = 'GigabitEthernet0/0'
EDGE = '10 permit ip 198.51.100.0 0.0.0.255 any\n 20 deny ip any any'
HOST = 'snmp-server host 192.0.2.1 version 2c DEMO'
TRAPS = 'snmp-server enable traps snmp authentication linkup'
AGENT = 'snmp-server community DEMO ro 12'
DISABLED = BASE.split(AGENT)[0] + 'no snmp-server\nend\n'
MORE = 'interface GigabitEthernet0/1\n ip address 203.0.113.1 255.255.255.0\n!\n'
SPLIT = '10 deny ip 198.51.100.0 0.0.0.127 any\n 20 deny ip 198.51.100.128 0.0.0.127 any\n 30 permit ip 198.51.100.0 0.0.0.255 any'
def request(cfg=BASE, values=DEFAULT):
    policy = {k:dict(values=v.split(),complete=True) for k,v in zip(FIELDS,values)}
    ctx=dict(snapshot_id=sha256(cfg.encode()).hexdigest(),external_interfaces=[IFACE],
             high_risk_interfaces=[],interface_classification_complete=True)
    return dict(configuration=cfg,os_family='ios',benchmark='CIS_IOS15_V4_1_1',audit_mode='enriched',
                input_completeness='complete',security_context=ctx,security_policy=policy)

def cases():
    out={}
    def add(key, ids, expected, value='=', *, cfg=BASE, partial=False, topology=None, mode='complete',
            context=None, extra=None):
        q=request(cfg)
        q['input_completeness']=mode
        c=q['security_context']
        if topology=='none': q['security_context']={'snapshot_id':c['snapshot_id']}
        if topology in ('internal','risk'): c.update(external_interfaces=[],high_risk_interfaces=[IFACE] if topology=='risk' else [])
        if topology=='partial': c.update(interface_classification_complete=False)
        if topology=='double': c['external_interfaces'].append('GigabitEthernet0/1')
        c.update(context or {})
        p=q['security_policy']
        field=dict(zip('BCDEF',FIELDS)).get(key[0])
        if value=='-': del p[field]
        elif value is None: p[field]=None
        elif field and value!='=': p[field]=dict(values=value.split(),complete=not partial)
        elif partial:p[field]['complete']=False
        if extra: extra(q)
        out[key]=q
    # Expectations are frozen separately by the author, never computed from results.
    for key, ids, expected, value, opts in json.loads(Path(__file__).with_name('ios15_policy_oracle.json').read_text()).get('cases'):
        opt=dict(opts)
        cfg=opt.pop('cfg','BASE')
        if cfg=='off':cfg=DISABLED
        elif cfg=='double':cfg=BASE.replace('ip access-list',MORE+'ip access-list')
        elif cfg=='split':cfg=BASE.replace(EDGE,SPLIT)
        elif cfg=='half':cfg=BASE.replace(EDGE,SPLIT.replace(' 20 deny ip 198.51.100.128 0.0.0.127 any\n',''))
        elif cfg=='shadow':cfg=BASE.replace(EDGE,EDGE.replace('20 deny ip any','20 deny ip 198.51.100.0 0.0.0.255'))
        elif cfg=='second':cfg=BASE.replace(HOST,HOST+'\n'+HOST.replace('.1 version','.2 version'))
        elif cfg=='generic':cfg=BASE.replace(TRAPS,'snmp-server enable traps')
        elif cfg=='BASE':cfg=BASE
        else:
            a,b=cfg
            assert a in BASE
            cfg=BASE.replace(a,b)
        add(key,ids,expected,value,cfg=cfg,**opt)
        q=out[key]
        if key=='A08':q['security_context']['snapshot_id']='a'*64
        if key in ('B11','B12'):q['security_policy']['exceptions']=[value]
        if key=='G01':q['security_policy']={}
        if key=='G02':del q['security_policy']
    return out

