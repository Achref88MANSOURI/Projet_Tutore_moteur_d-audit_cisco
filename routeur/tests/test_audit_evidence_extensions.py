import json
import shutil
import subprocess
from pathlib import Path

import pytest

from web_analysis import analyze_request, validate_public_response


def analyze(commands, platform='ios', completeness='complete'):
    return analyze_request({
        'configuration': 'hostname LAB\n' + commands + '\nend\n',
        'os_family': platform,
        'input_completeness': completeness,
    }, official=False)


def finding(result, identifier):
    return next(f for f in result.audit.findings if f.check_id == 'CIS-' + identifier)


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_explicit_syslog_removal_and_replacement(platform):
    removed = analyze('no logging source-interface', platform, 'partial')
    assert removed.normalized['system']['logging']['source_interface_setting'] == 'removed'
    assert finding(removed, '2.2.7').status.value == 'FAIL'
    assert finding(removed, '2.2.7').evidence[0].json_pointer.endswith('/source_interface_setting')
    origin = next(f for f in removed.provenance.findings if f.check_id == 'CIS-2.2.7')
    assert origin.evidence[0].commands[0].source_line == 2
    validate_public_response(removed)

    configured = analyze('no logging source-interface\nlogging source-interface Loopback0', platform)
    logging = configured.normalized['system']['logging']
    assert logging['source_interface_setting'] == 'configured'
    assert logging['source_interface'] == 'Loopback0'
    uncertain = analyze('no logging source-interface\nlogging source-interface future option', platform)
    assert finding(uncertain, '2.2.7').status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_aux_transport_context_and_unknown_syntax(platform):
    absent = analyze('line aux 0\n no exec', platform)
    assert finding(absent, '1.2.11').status.value == 'NEEDS_REVIEW'
    assert finding(analyze('line aux 0\n transport input none', platform), '1.2.11').status.value == 'PASS'
    assert finding(analyze('line aux 0\n transport input telnet', platform), '1.2.11').status.value == 'FAIL'
    assert finding(analyze('line aux 0\n transport input strange', platform), '1.2.11').status.value == 'NEEDS_REVIEW'


@pytest.mark.parametrize('platform', ['ios', 'iosxe'])
def test_interface_crypto_and_removal(platform):
    result = analyze('''interface Ethernet0
 mtu 1600
 ip mtu 1400
 switchport mode access
 switchport access vlan 20
 switchport trunk native vlan 30
 ip pim dr-priority 7
 ip pim query-interval 40
 ip pim join-prune-interval 60
crypto isakmp policy 10
 encr aes
 hash sha256
 authentication pre-share
 group 14
 lifetime 86400
crypto ipsec transform-set T esp-aes esp-sha-hmac
 mode transport
crypto ipsec profile P
 set transform-set T
 set security-association lifetime seconds 3600
 set security-association lifetime kilobytes 4608000
crypto ipsec security-association lifetime seconds 7200''', platform)
    iface = result.normalized['interfaces'][0]
    assert (iface['mtu'], iface['ipv4']['mtu']) == (1600, 1400)
    assert (iface['switchport_mode'], iface['switchport_access_vlan'], iface['switchport_trunk_native_vlan']) == ('access', 20, 30)
    assert (iface['pim_dr_priority'], iface['pim_query_interval_seconds'], iface['pim_join_prune_interval_seconds']) == (7, 40, 60)
    crypto = result.normalized['vpn']['crypto']
    assert crypto['ikev1_policies'][0]['authentication'] == 'pre-share'
    assert crypto['ikev1_policies'][0]['lifetime_seconds'] == 86400
    assert crypto['proposals'][0]['mode'] == 'transport'
    assert (crypto['ipsec_profiles'][0]['lifetime_seconds'], crypto['ipsec_profiles'][0]['lifetime_kilobytes']) == (3600, 4608000)
    assert crypto['global_lifetime_seconds'] == 7200
    validate_public_response(result)

    removed = analyze('''interface Ethernet0
 ip mtu 1400
 no ip mtu
 ip pim dr-priority 3
 no ip pim dr-priority
crypto isakmp policy 10
 encr aes
no crypto isakmp policy 10
crypto ipsec profile P
 set security-association lifetime seconds 3600
 no set security-association lifetime seconds
crypto ipsec security-association lifetime seconds 7200
no crypto ipsec security-association lifetime seconds''', platform)
    assert removed.normalized['interfaces'][0]['ipv4'].get('mtu') is None
    assert removed.normalized['interfaces'][0].get('pim_dr_priority') is None
    assert not removed.normalized['vpn']['crypto'].get('ikev1_policies')
    assert removed.normalized['vpn']['crypto']['ipsec_profiles'][0].get('lifetime_seconds') is None
    assert removed.normalized['vpn']['crypto'].get('global_lifetime_seconds') is None


def test_html_export_contains_escaped_manual_evidence():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js unavailable')
    result = analyze('interface Ethernet0\n ip proxy-arp\nntp authentication-key 19 md5 HTML_TEST_SECRET 7')
    script = r'''
const fs = require('fs'), vm = require('vm');
const page = fs.readFileSync('web/index.html', 'utf8');
const data = JSON.parse(fs.readFileSync(0, 'utf8'));
data.audit.findings[0].reason = '<img src=x onerror=alert(1)>';
const context = {report:data.audit, normalized:data.normalized, provenance:data.provenance,
                 diagnostics:[], manifest:{rules:[]}};
vm.runInNewContext(page.match(/^const statuses = .*$/m)[0], context);
const labelsStart = page.indexOf('const evidenceFieldLabels =');
vm.runInNewContext(page.slice(labelsStart, page.indexOf('function evidenceValue', labelsStart)), context);
for (const name of ['escapeHtml','statusClass','findingOrigin','safeCommand','evidenceValue','evidenceGroups','evidenceLines','generateHTMLReport']) {
  const start = page.indexOf('function '+name+'(');
  const first = page.slice(start, page.indexOf('\n', start)).trim();
  vm.runInNewContext(first.endsWith('}') ? first : page.slice(start, page.indexOf('\n}', start)+2), context);
}
process.stdout.write(context.generateHTMLReport());
'''
    html = subprocess.run([node, '-e', script], input=result.model_dump_json(), text=True, encoding='utf-8',
                          capture_output=True, check=True).stdout
    assert '/interfaces/0/proxy_arp' in html
    assert '/interfaces/0/name' in html
    assert 'Ethernet0' in html
    assert '<h4 class="evidence-heading">Preuves</h4>' in html
    assert 'ip proxy-arp' in html
    assert 'Interface Ethernet0' in html
    assert '/system/ntp/authentication_keys/0/credential_format' in html
    assert '[Ligne masquée]' in html
    assert 'HTML_TEST_SECRET' not in html
    assert html.count('<section class="finding">') == 88
    assert '&lt;img src=x onerror=alert(1)&gt;' in html
    assert '<img src=x' not in html


def test_displayable_provenance_keeps_line_context_and_masks_credentials():
    secret = 'SYNTHETIC_PROOF_SECRET_83'
    result = analyze('''interface GigabitEthernet0/1
 ip proxy-arp
line aux 0
 exec
ip ssh time-out 120
username operator secret 0 ''' + secret)
    validate_public_response(result)
    for cid, pointer, expected in [
        ('1.2.3', '/system/management/lines/0/exec_disabled', 'exec'),
        ('2.1.1.1.4', '/system/management/ssh/timeout_seconds', 'ip ssh time-out 120'),
        ('3.1.2', '/interfaces/0/proxy_arp', 'ip proxy-arp'),
    ]:
        trace = next(f for f in result.provenance.findings if f.check_id == 'CIS-' + cid)
        evidence = next(e for e in trace.evidence if e.json_pointer == pointer)
        assert evidence.quality.value == 'EXACT'
        assert result.provenance.source_lines[evidence.commands[0].source_line - 1].text.strip() == expected
    assert secret not in result.model_dump_json()
    assert result.provenance.source_lines[-2].masked


def test_proof_tracks_the_last_effective_setting_for_each_interface():
    result = analyze('''interface Ethernet0
 ip proxy-arp
 no ip proxy-arp
interface Ethernet1
 ip proxy-arp
ip ssh time-out 30
ip ssh time-out 120''')
    validate_public_response(result)
    proxy = next(f for f in result.provenance.findings if f.check_id == 'CIS-3.1.2')
    for pointer, expected in [
        ('/interfaces/0/proxy_arp', 'no ip proxy-arp'),
        ('/interfaces/1/proxy_arp', 'ip proxy-arp'),
    ]:
        trace = next(item for item in proxy.evidence if item.json_pointer == pointer)
        assert trace.quality.value == 'EXACT'
        assert [result.provenance.source_lines[c.source_line - 1].text.strip()
                for c in trace.commands] == [expected]
    ssh = next(f for f in result.provenance.findings if f.check_id == 'CIS-2.1.1.1.4')
    assert [result.provenance.source_lines[c.source_line - 1].text.strip()
            for c in ssh.evidence[0].commands] == ['ip ssh time-out 120']


def test_frontend_submits_complete_configuration_and_displays_manual_counts():
    node = shutil.which('node')
    if not node:
        pytest.skip('Node.js unavailable')
    result = analyze('interface Ethernet0\n ip proxy-arp')
    from webapp import _analysis_payload
    payload = _analysis_payload(result)
    payload['duration_ms'] = 1
    script = r'''
const fs = require('fs'), vm = require('vm');
const page = fs.readFileSync('web/index.html', 'utf8');
const payload = JSON.parse(fs.readFileSync(0, 'utf8'));
const elements = {};
const element = id => elements[id] ??= {
  value: id === 'family' ? 'ios' : '', textContent:'', hidden:false, disabled:false,
  replaceChildren(){}, setAttribute(){}, append(){}, addEventListener(){}, style:{},
};
let request;
const context = {
  source:{value:'hostname LAB\nend\n'}, busy:false, reading:false, fileRead:0, version:0, auditRun:0,
  maxBytes:2097152, originalFileText:null, activeController:null, normalized:null,
  report:null, auditExport:null, diagnostics:[], provenance:null, view:'code',
  manifest:{rules:[]}, catalogMeta:null, AbortController, TextEncoder, setTimeout, clearTimeout,
  $:element, document:{querySelector:() => ({hidden:true})},
  resetNormalized(){}, setBusy(){}, message(value){context.lastMessage=value},
  async fetchJson(url, options){request=JSON.parse(options.body);return payload},
  async loadManifestAndCatalog(){}, acceptAuditExport(value){return value},
  acceptDiagnostics(value){return value}, acceptProvenance(value){return value},
  renderCode(){}, treeNode(){return {}}, switchView(){}, renderFindings(){},
  renderDiagnostics(){}, console,
};
for (const name of ['runNormalize','renderKPIs']) {
  const marker = name === 'runNormalize' ? 'async function ' : 'function ';
  const start = page.indexOf(marker + name + '(');
  vm.runInNewContext(page.slice(start, page.indexOf('\n}', start)+2), context);
}
context.runNormalize().then(() => {
  if (request.input_completeness !== 'complete') throw new Error('Unexpected completeness');
  if (elements['kpi-review'].textContent !== payload.audit.counts.NEEDS_REVIEW) throw new Error('Missing manual reviews');
  if (elements['kpi-total'].textContent !== 88) throw new Error('Missing controls');
  if (context.lastMessage.includes('impossible')) throw new Error('Rendering failed');
  process.stdout.write('ok');
}).catch(error => {console.error(error);process.exitCode=1});
'''
    process = subprocess.run([node, '-e', script], input=json.dumps(payload, ensure_ascii=False),
                             text=True, encoding='utf-8', capture_output=True, check=True)
    assert process.stdout == 'ok'
    assert 'id="input-scope"' not in Path('web/index.html').read_text(encoding='utf-8')
