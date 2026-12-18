"""J13.2 independent regressions: security, semantic parity and false decisions.

Synthetic inputs and expected decisions come from the CIS procedures documented
in normative_review.md, not snapshots of the implementation's output.
"""
import importlib
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

import pytest

from juniper.normalize import normalize, trusted
from juniper.evaluation import View
from juniper.operation import analyze_request, validate_response
from juniper.parser import JunosParseError
from juniper.rules import AUTOMATED_RULES

ROOT=(Path(__file__).resolve().parents[3] / 'routeur')


def document(raw, **kwargs):
    return normalize(raw,source_kind=kwargs.pop('source_kind','committed'),
                     input_completeness=kwargs.pop('input_completeness','complete'),**kwargs)


def decision(control, raw, **kwargs):
    return AUTOMATED_RULES[control](View(document(raw,**kwargs)))


def payload(raw, **kwargs):
    return dict(configuration=raw,os_family='junos',configuration_source='committed',
                input_completeness='complete',**kwargs)


def find(response, control):
    return next(f for f in response.audit.findings if f.check_id=='CIS-'+control)


def assert_export_safe(secret='SYNTH-credential@!9'):
    raw=f'''set system host-name "{secret}"
set interfaces ge-0/0/0 description "credential {secret} repeated"
set system login message "warning {secret}"
set system root-authentication encrypted-password "{secret}"
set protocols bgp group EDGE authentication-key "{secret}"
set protocols bgp group EDGE neighbor 192.0.2.9 peer-as 64513
set snmp community "{secret}" authorization read-only
'''
    response=analyze_request(payload(raw))
    validate_response(response,audit_mode='configuration_only')
    leaked=secret in response.model_dump_json()
    assert not leaked, 'credential occurrence in public DTO'
    public=response.normalized
    name=public['common']['system']['identity']['hostname']
    community=next(f['path'][2] for f in public['facts'] if f['path'][:2]==['snmp','community'])
    assert name==community and name.startswith('community-')
    assert any(name in f['path'][-1] for f in public['facts'] if 'description' in f['path'])
    assert find(response,'4.1.1').status.value=='PASS'
    assert find(response,'6.9.1').status.value=='PASS'
    # Comparing metadata and pointers must still work on the actual public DTO.
    for f in response.audit.findings:
        for e in f.evidence:
            assert e.observed_value==' '.join(public['facts'][int(e.json_pointer.split('/')[2])]['path'])
    return raw,response


@pytest.mark.parametrize('secret',['#','zx','xyz','SYNTH-credential@!9','a'*80,'a+b&<tag>/!'])
def test_cross_category_export_protection(secret):
    assert_export_safe(secret)


def test_short_secret_equal_to_syntax_does_not_rewrite_keywords_or_classifications():
    raw='set system host-name info\nset snmp community info authorization read-only\nset system syslog host 192.0.2.20 any info'
    response=analyze_request(payload(raw))
    assert find(response,'6.12.1').status.value=='PASS'
    assert response.normalized['vendor']=='juniper'
    assert response.normalized['common']['system']['identity']['hostname']!='info'
    assert ['system','syslog','host','192.0.2.20','any','info'] in [f['path'] for f in response.normalized['facts']]
    # Syntax token 'info' is deliberately not treated as a credential occurrence.


@pytest.mark.parametrize('declaration',[
    'set protocols bgp group ntp authentication-key SYNTH-OtherRole',
    'set groups ntp protocols bgp group EDGE authentication-key SYNTH-OtherRole\nset apply-groups ntp',
    'set security ike policy P pre-shared-key ascii-text SYNTH-OtherRole',
    'set security ike policy P pre-shared-key hexadecimal SYNTH-OtherRole',
    'set security ike policy secret pre-shared-key ascii-text SYNTH-OtherRole',
    'set security ipsec vpn secret ike pre-shared-key ascii-text SYNTH-OtherRole',
    'set system ntp authentication-key 1 type md5 value SYNTH-OtherRole',
])
def test_credential_roles_do_not_depend_on_names_or_lexical_type(declaration):
    raw='set system host-name SYNTH-OtherRole\n'+declaration
    response=analyze_request(payload(raw))
    leaked='SYNTH-OtherRole' in response.model_dump_json()
    assert not leaked
    assert any(f['secret_kind'] for f in response.normalized['facts'])


@pytest.mark.parametrize('slot',[
    'set version SYNTH-OtherRole',
    'set groups SYNTH-OtherRole system services ssh\nset apply-groups SYNTH-OtherRole',
    'set system services ssh ciphers SYNTH-OtherRole',
    'set system services ssh macs SYNTH-OtherRole',
])
def test_sensitive_value_reuse_in_scalar_list_and_object_references(slot):
    response=analyze_request(payload('set snmp community SYNTH-OtherRole authorization read-only\n'+slot))
    leaked='SYNTH-OtherRole' in response.model_dump_json()
    assert not leaked
    validate_response(response,audit_mode='configuration_only')


def test_short_embedded_secret_and_credential_presence_marker():
    response=analyze_request(payload('set snmp community zx authorization read-only\nset interfaces ge-0/0/0 description embeddedzxvalue'))
    description=next(f['path'][-1] for f in response.normalized['facts'] if 'description' in f['path'])
    assert 'zx' not in description
    doc=document('set system root-authentication encrypted-password configured')
    assert any(f['path'][-1]=='[configured]' for f in doc.model_dump(mode='json')['facts'])
    assert decision('6.9.1','set system root-authentication encrypted-password configured').status=='PASS'


def test_account_alias_reusing_credential_has_no_unsalted_dictionary_fingerprint():
    from hashlib import sha256
    raw='set snmp community SYNTH-UserCredential authorization read-only\nset system login user SYNTH-UserCredential class read-only'
    response=analyze_request(payload(raw))
    community=next(f['path'][2] for f in response.normalized['facts'] if f['path'][:2]==['snmp','community'])
    user=next(f['path'][3] for f in response.normalized['facts'] if f['path'][:3]==['system','login','user'])
    assert user==community
    assert sha256(b'SYNTH-UserCredential').hexdigest()[:12] not in response.model_dump_json()


def test_hmac_alias_and_internal_identity_before_operational_correlation():
    raw='set system host-name SYNTH-NODE\nset snmp community SYNTH-NODE authorization read-only'
    capture={'command':'show version','output':'Hostname: SYNTH-NODE\nModel: vmx\nJunos: 18.3R1.9',
             'source_file':'SYNTH-NODE.capture','captured_at':'2026-12-10T10:00:00Z'}
    response=analyze_request(payload(raw,audit_mode='enriched',show_outputs=[capture]))
    assert response.operational_evidence.captures[0].identity=='MATCHED'
    assert 'SYNTH-NODE' not in response.model_dump_json()
    validate_response(response,audit_mode='enriched')
    doc=document(raw,source_file='SYNTH-NODE.conf')
    assert trusted(doc) and doc.common['system']['identity']['hostname']=='SYNTH-NODE'
    assert 'SYNTH-NODE' not in doc.model_dump_json()
    assert not trusted(doc.model_copy(update={'common':{**doc.common,'system':{}}}))
    from hashlib import sha256
    assert sha256(b'SYNTH-NODE').hexdigest()[:12] not in response.model_dump_json()


def test_lab06_full_public_transaction_has_no_credential_literal():
    from xml.etree import ElementTree as ET
    path=ROOT.parent/'resources/juniper/corpora/Junos_6_tests/06_supervision_xml/configuration.xml'
    raw=path.read_text(encoding='utf-8')
    secret=ET.fromstring(raw).findtext('.//snmp/community/name')
    response=analyze_request(payload(raw))
    assert secret
    leaked=secret in response.model_dump_json()
    assert not leaked, 'credential occurrence in LAB-06 public DTO'
    validate_response(response,audit_mode='configuration_only')
    assert find(response,'6.12.1').status.value=='PASS'
    assert find(response,'6.12.2').status.value=='FAIL'


def test_cli_normalize_audit_json_html_zip_are_protected(tmp_path):
    raw,_=assert_export_safe()
    secret='SYNTH-credential@!9'
    config=tmp_path/'synthetic.set'; config.write_text(raw,encoding='utf-8')
    out=tmp_path/'exports'
    run=subprocess.run([sys.executable,str(ROOT/'audit_cli.py'),str(config),'--output',str(out),
        '--os-family','junos','--benchmark','CIS_JUNIPER_OS_V2_1_0',
        '--configuration-source','committed','--input-completeness','complete'],capture_output=True,timeout=120)
    assert run.returncode==0 and secret.encode() not in run.stdout+run.stderr
    archive_path=next(out.glob('*.zip'))
    assert secret not in archive_path.name
    with ZipFile(archive_path) as archive:
        assert {'normalized.json','audit.json','report.html', 'report.json'}==set(archive.namelist())
        for name in archive.namelist():assert secret.encode() not in archive.read(name)
    from cli import normalize as public_normalize
    assert secret not in json.dumps(public_normalize(raw,os_family='junos'))


def test_http_worker_and_dashboard_dto_do_not_expose_reused_secret():
    import threading
    import urllib.request
    import urllib.error
    from webapp import Handler,LocalServer
    server=LocalServer(('127.0.0.1',0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    raw='set system host-name SYNTH-HttpCredential\nset snmp community SYNTH-HttpCredential authorization read-only'
    try:
        body=json.dumps(payload(raw)).encode()
        request=urllib.request.Request(f'http://127.0.0.1:{server.server_port}/api/analyze',data=body,headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(request,timeout=120) as result:
            public=result.read()
            assert result.status==200
        leaked=b'SYNTH-HttpCredential' in public
        assert not leaked
        assert json.loads(public)['audit_export']['findings']
        invalid=payload(raw,business_context={'unexpected':raw})
        request=urllib.request.Request(request.full_url,data=json.dumps(invalid).encode(),headers={'Content-Type':'application/json'})
        with pytest.raises(urllib.error.HTTPError) as caught:urllib.request.urlopen(request,timeout=120)
        assert caught.value.code==400
        leaked=b'SYNTH-HttpCredential' in caught.value.read()
        assert not leaked
    finally:
        server.shutdown();server.server_close();thread.join(timeout=5)


SET='''set system host-name edge
set system syslog host 192.0.2.20 any info
set system syslog host 192.0.2.21 any warning
set system syslog file messages any critical
set system syslog file messages authorization info
set system syslog file fw firewall any
set system syslog file auth authorization any
set system syslog file cmd interactive-commands any
set snmp community lab-only client-list-name NMS
set snmp client-list NMS default restrict
set snmp client-list NMS 192.0.2.0/24
'''
BRACE='''system { host-name edge; syslog {
host 192.0.2.20 { any info; } host 192.0.2.21 { any warning; }
file messages { any critical; authorization info; }
file fw { firewall any; } file auth { authorization any; } file cmd { interactive-commands any; }
} } snmp { community lab-only { client-list-name NMS; }
client-list NMS { default restrict; 192.0.2.0/24; } }'''
XML='''<configuration xmlns="http://xml.juniper.net/xnm/1.1/xnm"><system><host-name>edge</host-name><syslog>
<host><name>192.0.2.20</name><contents><name>any</name><info/></contents></host>
<host><name>192.0.2.21</name><contents><name>any</name><warning/></contents></host>
<file><name>messages</name><contents><name>any</name><critical/></contents><contents><name>authorization</name><info/></contents></file>
<file><name>fw</name><contents><name>firewall</name><any/></contents></file>
<file><name>auth</name><contents><name>authorization</name><any/></contents></file>
<file><name>cmd</name><contents><name>interactive-commands</name><any/></contents></file>
</syslog></system><snmp><community><name>lab-only</name><client-list-name>NMS</client-list-name></community>
<client-list><name>NMS</name><client-address-list><name>default</name><restrict/></client-address-list>
<client-address-list><name>192.0.2.0/24</name></client-address-list></client-list></snmp></configuration>'''


def test_syslog_snmp_triplet_canonical_paths_all_verdicts_and_evidence():
    responses=[analyze_request(payload(raw)) for raw in (SET,BRACE,XML)]
    canonical=lambda r:sorted((tuple(f['path']),f['active']) for f in r.normalized['facts'])
    assert canonical(responses[0])==canonical(responses[1])==canonical(responses[2])
    outcomes=lambda r:[(f.check_id,f.status.value,f.applicability) for f in r.audit.findings]
    assert outcomes(responses[0])==outcomes(responses[1])==outcomes(responses[2])
    for response in responses:
        validate_response(response,audit_mode='configuration_only')
        assert not response.normalized['issues']
        for c,status in [('6.12.1','PASS'),('6.12.2','FAIL'),('5.3','PASS'),('5.4','PASS'),
                         ('6.12.3','PASS'),('6.12.4','PASS'),('6.12.5','PASS'),('6.12.6','PASS')]:
            assert find(response,c).status.value==status
    xmlfacts=responses[2].normalized['facts']
    projected=[f for f in xmlfacts if f['native_path'] is not None]
    assert len(projected)==9
    assert all(f['source']['source_lines'] and f['native_path']!=f['path'] for f in projected)
    assert any('contents' in f['path'] for f in responses[2].normalized['declarations'])


@pytest.mark.parametrize('fragment,control',[
    ('<system><syslog><host><name>192.0.2.20</name><mystery><any><info/></any></mystery></host></syslog></system>','6.12.1'),
    ('<snmp><client-list><name>NMS</name><mystery>default</mystery></client-list></snmp>','5.4'),
    ('<interfaces><interface><name>lo0</name><unit><name>0</name><family><inet><filter><input><shared-name>G</shared-name></input></filter></inet></family></unit></interface></interfaces>','3.10'),
])
def test_unknown_xml_shapes_disqualify_negative_conclusions(fragment,control):
    doc=document('<configuration>'+fragment+'</configuration>')
    assert any(i.code=='UNSUPPORTED_XML_SHAPE' for i in doc.issues)
    assert AUTOMATED_RULES[control](View(doc)).status=='NEEDS_REVIEW'


@pytest.mark.parametrize('xml',[
    '<rpc-reply><rpc-error/><configuration><system><host-name>edge</host-name></system></configuration></rpc-reply>',
    '<rpc-reply><configuration/></rpc-reply>',
    '<configuration><system><syslog><host><name>one</name><name>two</name><any><info/></any></host></syslog></system></configuration>',
])
def test_rejected_empty_or_ambiguous_xml_cannot_authorize_absence(xml):
    with pytest.raises(JunosParseError):document(xml)


@pytest.mark.parametrize('control,service',[('6.10.6','telnet'),('6.10.8','ftp'),('6.10.9','finger')])
@pytest.mark.parametrize('tail,status',[
    ('','PASS'),('set system services {service}','FAIL'),
    ('set system services {service}\ndeactivate system services {service}','PASS'),
    ('set groups UNUSED system services {service}','PASS'),
    ('set groups USED system services {service}\nset apply-groups USED','FAIL'),
    ('set apply-groups MISSING','NEEDS_REVIEW'),
    ('set system login message "{service} is prohibited"','PASS'),
])
def test_static_service_procedures(control,service,tail,status):
    d=decision(control,'set system host-name edge\n'+tail.format(service=service))
    assert d.status==status
    assert 'runtime listener state is not established' in d.reason


@pytest.mark.parametrize('source,completeness',[('candidate','complete'),('committed','partial'),('unknown','unknown')])
def test_static_unknown_is_not_false(source,completeness):
    for c in ('6.10.6','6.10.8','6.10.9'):
        assert decision(c,'set system host-name edge',source_kind=source,input_completeness=completeness).status=='NEEDS_REVIEW'


@pytest.mark.parametrize('tail,status',[
    ('','PASS'),('authorization none','FAIL'),('authorization warning','NEEDS_REVIEW'),
    ('authorization info','PASS'),('match "only-auth"','FAIL'),('match-strings "link up"','FAIL'),
])
def test_syslog_selector_restrictions(tail,status):
    raw='set system syslog host 192.0.2.20 any info'
    if tail:raw+='\nset system syslog host 192.0.2.20 '+tail
    assert decision('6.12.1',raw).status==status


def test_syslog_quorum_inactive_inherited_and_internal_destinations():
    raw='set system syslog host 192.0.2.20 any info\nset system syslog host 192.0.2.21 any info'
    assert decision('6.12.2',raw).status=='PASS'
    assert decision('6.12.2',raw+'\nset system syslog host 192.0.2.21 authorization none').status=='FAIL'
    assert decision('6.12.2',raw+'\nset system syslog host 192.0.2.21 authorization none\ndeactivate system syslog host 192.0.2.21 authorization').status=='PASS'
    for host in ('127.0.0.1','other-routing-engine','scc-master','192.0.2.5'):
        config=f'set system syslog host {host} any info\nset interfaces lo0 unit 0 family inet address 192.0.2.5/32'
        assert decision('6.12.1',config).status=='FAIL'
    inherited='set groups G system syslog host 192.0.2.20 any info\nset groups G system syslog host 192.0.2.20 authorization info\nset apply-groups G\nset system syslog host 192.0.2.20 authorization none'
    assert decision('6.12.1',inherited).status=='FAIL'
    assert decision('6.12.1',raw+'\nset apply-groups MISSING').status=='NEEDS_REVIEW'
    duplicate='set system syslog host 2001:db8::1 any info\nset system syslog host 2001:0db8:0:0:0:0:0:1 any info'
    assert decision('6.12.2',duplicate).status=='FAIL'


def test_local_syslog_target_facility_filters_and_factory_claim():
    raw='set system syslog file fw firewall any'
    assert decision('6.12.3',raw).status=='PASS'
    assert decision('6.12.3',raw+'\nset system syslog file fw authorization none').status=='PASS'
    assert decision('6.12.3',raw+'\nset system syslog file fw match only-auth').status=='FAIL'
    assert decision('6.12.6','set system host-name edge\nset version 18.3R1.9',platform='vmx').status=='FAIL'


def test_bgp_effective_parameters_and_common_mapping_preserve_scope():
    raw='''set routing-options autonomous-system 64512
set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1
set protocols bgp group A type external
set protocols bgp group A authentication-key synth-only
set protocols bgp group A peer-as 64513
set protocols bgp group A neighbor 192.0.2.1
set protocols bgp group B neighbor 192.0.2.2 peer-as 64514
set routing-instances BLUE instance-type vrf
set routing-instances BLUE route-distinguisher 64512:1
set routing-instances BLUE routing-options autonomous-system 64515
set routing-instances BLUE protocols bgp group C neighbor 192.0.2.3 peer-as 64516
set logical-systems LS protocols bgp group C neighbor 192.0.2.3 peer-as 64517
'''
    doc=document(raw)
    peers=doc.effective_bgp
    assert len(peers)==4
    a=next(p for p in peers if p['address']=='192.0.2.1')
    assert (a['type'],a['remote_as'],a['authentication_key_present'],a['authentication_key_source'])==('external','64513',True,'group')
    assert a['evidence_pointers'] and a['resolution']=='RESOLVED'
    assert AUTOMATED_RULES['4.1.1'](View(doc)).status=='FAIL'
    assert len({(tuple(p['scope']),p['address']) for p in peers})==4
    common=doc.common
    assert common['network_instances'][0]['kind']=='L3VRF'
    assert common['routing']['static_routes'][0]['next_hop']=='192.0.2.1'
    assert len(common['routing']['bgp'])==2 # Logical-system identities cannot fit V1.
    assert common['routing']['bgp'][0]['neighbors'][0]['authentication']['secret_configured'] is True
    assert 'synth-only' not in doc.model_dump_json()


def test_bgp_override_and_unknown_inheritance_cannot_borrow_another_groups_key():
    raw='set protocols bgp group A authentication-key one\nset protocols bgp group A neighbor 192.0.2.1\nset protocols bgp group B neighbor 192.0.2.2'
    doc=document(raw)
    assert [p['authentication_key_present'] for p in doc.effective_bgp]==[True,False]
    assert decision('4.1.1',raw).status=='FAIL'
    assert decision('4.1.1',raw+'\nset apply-groups MISSING').status=='NEEDS_REVIEW'
    assert decision('4.1.1','set system host-name edge').status=='NOT_APPLICABLE'


def test_ntp_boot_requires_temporal_trusted_observation_not_json_or_current_reachability():
    raw='set system host-name edge\nset system ntp boot-server ntp.example.invalid'
    response=analyze_request(payload(raw,audit_mode='enriched',show_outputs=[
        {'command':'show ntp associations','output':'reachable now','device_hostname':'edge',
         'captured_at':'2026-12-10T10:00:00Z'}]))
    assert find(response,'6.7.3').status.value=='NEEDS_REVIEW'
    assert not find(response,'6.7.3').operational_sources
    assert decision('6.7.3','set system host-name edge').status=='FAIL'
    assert decision('6.7.3',raw,input_completeness='partial').status=='NEEDS_REVIEW'


def test_qualified_platform_rejects_conflicting_identity():
    response=analyze_request(payload('set system host-name edge',audit_mode='enriched',show_outputs=[
        {'command':'show version','output':'Hostname: different\nModel: vmx\nJunos: 18.3R1.9',
         'captured_at':'2026-12-10T10:00:00Z'}]))
    assert response.operational_evidence.captures[0].identity=='CONFLICT'
    assert find(response,'6.6.1.2').status.value=='NEEDS_REVIEW'


def test_unqualified_listener_observation_does_not_change_static_service_scope():
    base='set system host-name edge'
    response=analyze_request(payload(base,audit_mode='enriched',show_outputs=[
        {'command':'show system connections','output':'telnet listening ftp listening',
         'device_hostname':'edge','captured_at':'2026-12-10T10:00:00Z'}]))
    assert response.operational_evidence.captures[0].status=='UNSUPPORTED'
    for control in ('6.10.6','6.10.8'):
        f=find(response,control)
        assert f.status.value=='PASS' and not f.operational_sources
        assert 'runtime listener state is not established' in f.reason


def test_secret_classes_uri_passwords_and_invalid_request_errors():
    from juniper.audit import audit_configuration
    raw='''set system host-name SYNTH-UriPassword
set system archival configuration archive-sites scp://user:SYNTH-UriPassword@example.invalid/cfg
set system root-authentication encrypted-password "$6$synth-hash-value"
set system login user operator authentication encrypted-password "$5$synth-sha256"
'''
    doc=document(raw)
    assert {'sha256','sha512'}.issubset({f.secret_kind for f in doc.facts})
    assert 'SYNTH-UriPassword' not in doc.model_dump_json()
    baseline=audit_configuration(doc)
    from unittest.mock import patch
    from juniper.privacy import ExportPolicy
    # Changing only export formatting must not change internal conclusions.
    with patch.object(ExportPolicy,'literal',lambda self,value:value):
        unchanged=audit_configuration(doc)
    assert [(f.check_id,f.status) for f in baseline.findings]==[(f.check_id,f.status) for f in unchanged.findings]
    assert not trusted(doc.model_copy(update={'_export_policy':None}))
    with pytest.raises(ValueError) as caught:
        analyze_request(payload(raw,business_context={'unexpected':raw}))
    assert 'SYNTH-UriPassword' not in str(caught.value)


SCOPE_SET='''set groups G system services ssh protocol-version v2
set apply-groups G
set interfaces lo0 unit 0 family inet filter input guard
set interfaces lo0 unit 0 family inet address 192.0.2.8/32
set firewall family inet filter guard term ok then accept
set routing-options autonomous-system 64512
set protocols bgp group A peer-as 64513
set protocols bgp group A authentication-key synthetic-key
set protocols bgp group A neighbor 192.0.2.1
set routing-instances BLUE instance-type vrf
set routing-instances BLUE protocols bgp group A peer-as 64514
set routing-instances BLUE protocols bgp group A neighbor 192.0.2.2
set logical-systems LS protocols bgp group A peer-as 64515
set logical-systems LS protocols bgp group A neighbor 192.0.2.2
set system services telnet
deactivate system services telnet
'''
SCOPE_BRACE='''groups { G { system { services { ssh { protocol-version v2; } } } } }
apply-groups G;
interfaces { lo0 { unit 0 { family inet { filter { input guard; } address 192.0.2.8/32; } } } }
firewall { family inet { filter guard { term ok { then accept; } } } }
routing-options { autonomous-system 64512; }
protocols { bgp { group A { peer-as 64513; authentication-key synthetic-key; neighbor 192.0.2.1; } } }
routing-instances { BLUE { instance-type vrf; protocols { bgp { group A { peer-as 64514; neighbor 192.0.2.2; } } } } }
logical-systems { LS { protocols { bgp { group A { peer-as 64515; neighbor 192.0.2.2; } } } } }
system { services { inactive: telnet; } }
'''
SCOPE_XML='''<configuration><groups><group><name>G</name><system><services><ssh><protocol-version>v2</protocol-version></ssh></services></system></group></groups><apply-groups>G</apply-groups>
<interfaces><interface><name>lo0</name><unit><name>0</name><family><inet><filter><input><filter-name>guard</filter-name></input></filter><address><name>192.0.2.8/32</name></address></inet></family></unit></interface></interfaces>
<firewall><family><inet><filter><name>guard</name><term><name>ok</name><then><accept/></then></term></filter></inet></family></firewall>
<routing-options><autonomous-system>64512</autonomous-system></routing-options>
<protocols><bgp><group><name>A</name><peer-as>64513</peer-as><authentication-key>synthetic-key</authentication-key><neighbor><name>192.0.2.1</name></neighbor></group></bgp></protocols>
<routing-instances><instance><name>BLUE</name><instance-type>vrf</instance-type><protocols><bgp><group><name>A</name><peer-as>64514</peer-as><neighbor><name>192.0.2.2</name></neighbor></group></bgp></protocols></instance></routing-instances>
<logical-systems><logical-system><name>LS</name><protocols><bgp><group><name>A</name><peer-as>64515</peer-as><neighbor><name>192.0.2.2</name></neighbor></group></bgp></protocols></logical-system></logical-systems>
<system><services><telnet inactive="inactive"/></services></system></configuration>'''


def test_scoped_inherited_bgp_filter_triplet_and_physical_provenance():
    docs=[document(raw) for raw in (SCOPE_SET,SCOPE_BRACE,SCOPE_XML)]
    paths=lambda d:sorted((f.path,f.active) for f in d.facts)
    assert paths(docs[0])==paths(docs[1])==paths(docs[2])
    semantics=lambda d:[{k:v for k,v in peer.items() if k!='evidence_pointers'} for peer in d.effective_bgp]
    assert semantics(docs[0])==semantics(docs[1])==semantics(docs[2])
    from juniper.audit import audit_configuration
    reports=[audit_configuration(d) for d in docs]
    outcomes=lambda r:[(f.check_id,f.status.value,f.applicability) for f in r.findings]
    assert outcomes(reports[0])==outcomes(reports[1])==outcomes(reports[2])
    assert AUTOMATED_RULES['3.10'](View(docs[2])).status=='PASS'
    assert AUTOMATED_RULES['4.1.1'](View(docs[2])).status=='FAIL'
    assert all(f.source.source_lines for d in docs for f in d.facts)
    inherited=next(f for f in docs[2].facts if f.source.source_kind=='inherited')
    assert inherited.source.inherited_from=='G' and inherited.source.source_lines==(1,)
