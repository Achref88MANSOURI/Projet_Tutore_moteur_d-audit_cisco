"""Tests runnable without the original repository; not integration proof."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace
import xml.etree.ElementTree as ET
import pytest
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'overlay'))
from parser.xe17_rules import validate, context_allowed, consume_webauth, mask_webauth_for_official, WEB_PREFIX, WEB_TEXT, WEB_FILE

@pytest.mark.parametrize('rule,values',[
    ('xe17_http_max',{'count':2}),
    ('xe17_http_timeout',{'idle_seconds':600,'life_seconds':86400,'request_limit':100}),
    ('xe17_http_aaa_login',{'list_name':'MGMT'}),
    ('xe17_login_failure_every',{'frequency':3}),
    ('xe17_ssh_algorithms',{'role':'server','category':'encryption','algorithms':'aes256-ctr aes128-ctr'}),
    ('services_ntp_auth_key_xe',{'algorithm':'sha2'}),
])
def test_valid(rule,values):validate(rule,values)

@pytest.mark.parametrize('rule,values',[
    ('xe17_http_max',{'count':17}),
    ('xe17_http_timeout',{'idle_seconds':601,'life_seconds':30,'request_limit':1}),
    ('xe17_http_aaa_login',{'list_name':'MGMT extra'}),
    ('xe17_login_failure_every',{'frequency':0}),
    ('xe17_ssh_algorithms',{'role':'server','category':'encryption','algorithms':'unknown'}),
    ('xe17_ssh_algorithms_remove',{'role':'server','category':'encryption','algorithms':'aes128-ctr aes256-ctr'}),
    ('services_ntp_auth_key_xe',{'algorithm':'unknown'}),
])
def test_invalid(rule,values):
    with pytest.raises(ValueError):validate(rule,values)


def test_archive_context():
    nodes={1:SimpleNamespace(text='archive',parent=None),2:SimpleNamespace(text='log config',parent=1),3:SimpleNamespace(text='other',parent=2)}
    assert context_allowed('xe17_archive_on',SimpleNamespace(parent=2),nodes)
    assert not context_allowed('xe17_archive_on',SimpleNamespace(parent=3),nodes)
    assert not context_allowed('xe17_http_max',SimpleNamespace(parent=1),nodes)


def test_banner_text_file_and_mask():
    assert consume_webauth(WEB_PREFIX+' C notice C',[],0)==(WEB_TEXT,True,0)
    assert consume_webauth(WEB_PREFIX+' flash:notice.html',[],0)==(WEB_FILE,None,0)
    assert consume_webauth(WEB_PREFIX+' ^C',['ip http max-connections 16','^C','end'],0)==(WEB_TEXT,True,2)
    assert consume_webauth(WEB_PREFIX+' ^C^C',[],0)==(WEB_TEXT,False,0)
    with pytest.raises(ValueError):consume_webauth(WEB_PREFIX+' ^C',['body'],0)
    with pytest.raises(ValueError):consume_webauth(WEB_PREFIX,[],0)
    with pytest.raises(ValueError):consume_webauth(WEB_PREFIX+' '+WEB_TEXT,[],0)
    text=WEB_PREFIX+' ^C\nsecret\n^C\nhostname XE\n'
    nodes={1:SimpleNamespace(text=WEB_PREFIX+' '+WEB_TEXT,line=1,end_line=3)}
    assert mask_webauth_for_official(text,nodes)=='!\n!\n!\nhostname XE\n'


def test_template_structure_and_metadata():
    path=ROOT/'overlay/templates/cisco_ios/services/xe17.ttp'
    groups=ET.fromstring('<root>'+path.read_text()+'</root>').findall('group')
    metadata=json.loads((ROOT/'rule_metadata_additions.json').read_text())
    names=[g.attrib['name'].removesuffix('*') for g in groups]
    assert len(names)==len(set(names)) and set(names)==set(metadata)
    assert all(g.attrib['method']=='table' and len(g.text.strip().splitlines())==1 and g.text.strip().startswith('{{ source_line | DIGIT | to_int }}') for g in groups)
