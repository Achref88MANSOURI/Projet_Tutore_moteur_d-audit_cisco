"""Version-specific CIS IOS XE 17 v2.2.2 configured assessment.

Shared evaluators are called via the historical engine, with original IDs and
its original evidence gates. Findings are projected to XE IDs only after that
call; no IOS15 control identifiers are passed into XE predicates or vice versa.
The scope explicitly excludes operational assessment in this release.
"""
from copy import deepcopy
from pathlib import Path
import json

from .catalog.xe17_loader import CISIOSXE17Catalog, BENCHMARK_ID, XE17_SCOPE_ID, check_version
from .models import AuditReport, AuditStatus, CISAuditScope, Evidence, Finding
from .rules.xe17 import Decision, Facts, EVALUATORS, review
from .rules.xe17_configured import REFINEMENTS, supports_required_absence, ntp_relationship, vty_bindings
from .configuration_facts import ConfigurationEvidence

# These shared controls have a semantic limitation even with correct ID
# translation. Their configured witnesses can support review, not certify a
# complete operational result. NTP trusted-key uses a presence check historically,
# while the XE audit text also mentions the configured server count.
REVIEW_POSITIVE = {
    '1.5.2': 'The CIS procedure requires show snmp community; configuration absence does not certify agent state.',
    '1.5.3': 'The CIS procedure requires show snmp community; configuration absence does not certify agent state.',
    '1.5.9': 'The CIS procedure requires show snmp group; effective group inventory is unverified.',
    '2.3.2': 'Remote server configuration alone does not demonstrate a live NTP association.',
}
# Guard old predicates against incomplete command families even on a negative
# witness. These names are from the inspected producing coverage registry.
SHARED_FAMILIES = {
    '1.1.1': ('aaa_enabled_effective',),
    '1.1.2': ('aaa_login','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.3': ('aaa_enable','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.4': ('line_vty_auth','line_vty_auth_effective','aaa_login','aaa_enabled_effective','aaa_members','aaa_servers'),
    '1.1.6': ('aaa_accounting_commands','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.7': ('aaa_accounting_connection','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.8': ('aaa_accounting_exec','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.9': ('aaa_accounting_network','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.1.10': ('aaa_accounting_system','aaa_members','aaa_servers','aaa_enabled_effective'),
    '1.2.2': ('line_vty_transport','line_vty_transport_effective'),
    '1.2.3': ('line_aux_exec','line_aux_exec_effective'),
    '1.2.5': ('line_vty_acl','acl_definitions'),
    '1.2.6': ('line_aux_timeout','line_aux_timeout_effective'),
    '1.2.7': ('line_con_timeout','line_con_timeout_effective'),
    '1.2.8': ('line_vty_timeout','line_vty_timeout_effective'),
    '1.3.1': ('banner_exec',),'1.3.2': ('banner_login',),'1.3.3': ('banner_motd',),
    '1.4.1': ('enable_secret',),'1.4.2': ('password_encryption_effective',),'1.4.3': ('local_users',),
    '1.5.2': ('snmp_communities',),'1.5.3': ('snmp_communities',),
    '1.5.7': ('snmp_hosts','snmp_activity'), '1.5.8': ('snmp_notifications','snmp_activity'), '1.5.9': ('snmp_groups',),
    '2.1.1.1.1': ('xe17_hostname',), '2.1.1.1.2': ('domain_name_effective',),
    '2.1.1.1.5': ('ssh_authentication_retries_effective',), '2.1.4': ('dhcp_service_effective',),
    '2.1.5': ('tcp_keepalives_in_effective',), '2.1.6': ('tcp_keepalives_out_effective',),
    '2.2.2': ('logging_buffered_effective',), '2.2.3': ('logging_console_effective',),
    '2.2.4': ('logging_destinations',), '2.2.5': ('logging_trap_effective',),
    '2.2.6': ('timestamps_debug',), '2.2.7': ('logging_source','xe17_interface_inventory','interface_addresses'),
    '2.3.1.1': ('ntp_authenticate_effective',), '2.3.1.2': ('ntp_authentication_keys',),
    '2.3.1.3': ('ntp_trusted_keys','ntp_authentication_keys','ntp_servers'), '2.3.2': ('ntp_servers',),
    '2.4.1': ('xe17_interface_inventory','interface_addresses'), '2.4.3': ('ntp_source','ntp_servers','xe17_interface_inventory','interface_addresses'),
}
# Require actual configured scalars for old predicates that can resolve a
# release-specific default. This guard does not depend on English reason text.
EXPLICIT_SCALARS = {
    '1.4.2': ('system','ip_services','password_encryption_service'),
    '2.1.1.1.5': ('system','management','ssh','authentication_retries'),
    '2.1.4': ('system','ip_services','dhcp_service_enabled'),
    '2.1.5': ('system','ip_services','tcp_keepalives_in'),
    '2.1.6': ('system','ip_services','tcp_keepalives_out'),
    '2.2.5': ('system','logging','trap_severity'),
}
# Matching audit text does not establish compatibility of the predicate.
# These cases need additional relationships, runtime facts, or normative decisions.
SHARED_REVIEW = {
    '1.5.7': 'SNMP use and the completeness of notification destinations require qualification.',
    '1.5.8': 'SNMP use and notification scope require qualification.',
    '2.1.1.1.5': 'The configured retries and effective SSH service require a qualified XE decision.',
}

MANUAL_HINTS = {
    '1.2.1': 'Review the privileges and authentication policy of every local account.',
    '1.2.4': 'Review ACL content, permitted administration sources and all VTY associations.',
    '1.5.1': 'Establish SNMP business usage and agent status using qualified device evidence.',
    '1.5.4': 'Review all configured and effective community access permissions.',
    '1.5.5': 'Verify ACL association for every community and the authorized source policy.',
    '1.5.6': 'Review SNMP ACL definitions against the authorized management policy.',
    '1.5.10': 'Review the persistent SNMPv3 user inventory and privacy algorithms using show snmp user.',
    '2.1.1.1.3': 'Verify the RSA key actually selected for SSH and its modulus using qualified key evidence.',
    '2.1.1.2': 'Confirm effective SSH version using show ip ssh and the applicable release.',
    '2.1.2': 'Verify effective CDP service state and platform applicability.',
    '2.1.3': 'The audit and remediation spellings differ; qualify BOOTP and DHCP behavior for this release.',
    '2.1.7': 'Check PAD availability and effective service state for this platform.',
    '2.3.1.4': 'Verify each NTP server association, key reference and trusted-key relationship.',
    '2.4.2': 'Review AAA server groups, VRFs and source-interface relationships.',
    '2.4.4': 'Verify the TFTP source-interface and loopback relationship.',
    '3.1.1': 'Verify effective IP source-route policy for the applicable release.',
    '3.1.2': 'Verify Proxy ARP on each applicable interface.',
    '3.1.3': 'Review tunnel inventory and authorized business exceptions.',
    '3.1.4': 'Identify external/high-risk interfaces and review uRPF against topology.',
    '3.2.1': 'Identify external interfaces and assess ordered ACL semantics and authorized exceptions.',
    '3.2.2': 'Verify ingress ACL binding on the external interfaces identified by the auditor.',
    '3.3.3.1': 'Verify relevant BGP peers, templates, authentication inheritance and secret presence.',
}

# Only non-secret, scalar configuration witnesses are exported for native
# predicates. Legacy Evidence has already been sanitized by the shared engine.
def native_evidence(facts, paths):
    out=[]; seen=set()
    for path in paths:
        pointer='/'+'/'.join(x.replace('~','~0').replace('/','~1') for x in path)
        if pointer in seen: continue
        value=facts.value(path)
        if type(value) not in (str,int,bool): continue
        # No user/password/secret data, only enums, booleans, counts, list names
        # and shared evaluator's allowlisted method paths. Restrict string types
        # to public policy tokens; named identities need not be disclosed here.
        if isinstance(value, str):
            enums = ('aaa','enable','local','local-case','group','none','configured','reset','removed',
                     'text','file','builtin','password','secret','ro','rw','md5','cmac-aes-128',
                     'hmac-sha1','hmac-sha2-256','sha1','sha2')
            public_path = (path[0] == 'interfaces' and path[-1] in ('name', 'address', 'kind')
                           or path[:3] == ('system', 'management', 'lines') and path[-1] == 'name'
                           or path[:2] == ('security', 'acls') and path[-1] == 'name'
                           or path[:3] == ('system', 'logging', 'source_interfaces') and path[-1] == 'interface'
                           or path[:2] == ('system', 'ntp') and path[-1] == 'source_interface'
                           or path[:3] == ('system', 'ntp', 'servers') and path[-1] == 'address')
            if value not in enums and not public_path:
                continue
        out.append(Evidence(json_pointer=pointer, observed_value=value));seen.add(pointer)
    return out


def _aaa_assessor(raw):
    from schemas.router_contract_v1 import AAA
    from .rules.cis_relations import assess_method_list
    aaa=AAA.model_validate(raw['system']['aaa'])
    def assess(index, item):
        method=aaa.authentication_method_lists[index]
        status, paths, reason=assess_method_list(aaa,method,'login',index)
        # A method-list may name local as a fallback even when no usable local
        # account exists. For this new control the dependency remains review.
        if status==AuditStatus.PASS and any(m.method in ('local','local-case') for m in method.methods or []):
            if not any(u.credential_configured is True and u.nopassword is not True for u in aaa.local_users or []):
                return review('Local fallback credentials are not established in the supplied configuration.', applicable=True)
        return Decision(status.value, reason,tuple(tuple(p) for p in paths),'APPLICABLE')
    return assess


def _finding(c, decision, *, evidence=(), execution='EXECUTED'):
    return Finding(check_id='CIS-'+c['id'],title=c['title'],status=AuditStatus(decision.status),
        severity='high',reason=decision.reason,evidence=list(evidence),
        recommendation=f"Consult CIS Cisco IOS XE 17.x v2.2.2, recommendation {c['id']} (printed page {c['page']}). Validate remediation on the target image before deployment.",
        references=[],applicability=decision.applicability,execution_status=execution,review_reason=decision.reason_code)


def _shared(c, previous, facts):
    if previous is None or previous.execution_status!='EXECUTED':
        return _finding(c,review('No qualified shared evaluator is available for this control.'),execution='NO_EVALUATOR')
    status=previous.status.value
    detail=previous.reason
    families = SHARED_FAMILIES[c['id']]
    families += tuple('xe17_line_accounting_' + family.removeprefix('aaa_accounting_')
                      for family in families if family.startswith('aaa_accounting_'))
    # Never take an unqualified old default, or a positive result from a partial
    # inventory, as an XE17 assertion. The old evaluator's own per-property
    # gates remain in effect as well.
    if status in ('PASS','FAIL','NOT_APPLICABLE') and not facts.no_gap(*families):
        status='NEEDS_REVIEW';detail='A relevant command family has incomplete parsing or normalization coverage. '+detail
    elif status in ('PASS','FAIL') and c['id'] in EXPLICIT_SCALARS and facts.value(EXPLICIT_SCALARS[c['id']]) is None:
        status='NEEDS_REVIEW';detail='No explicit configured scalar is established; an IOS15 default is not transferred. '+detail
    elif status=='PASS' and c['id']=='2.2.2' and facts.value(('system','logging','buffered_size')) is None:
        status='NEEDS_REVIEW';detail='Buffer presence is known but the buffer size is not established. '+detail
    elif status=='PASS' and c['id']=='2.2.5' and str(facts.value(('system','logging','trap_severity'))).lower() in ('debugging','7'):
        status='NEEDS_REVIEW';detail='CIS audit requests informational (6), while the rationale permits debugging (7); normative ambiguity. '+detail
    elif status in ('PASS','FAIL','NOT_APPLICABLE') and c['id'] in SHARED_REVIEW:
        status='NEEDS_REVIEW';detail=SHARED_REVIEW[c['id']]
    elif status == 'FAIL' and supports_required_absence(c['id'], facts):
        detail = 'Required property is explicitly removed or absent from the qualified configuration. ' + detail
    elif (status in ('PASS', 'FAIL') and (
            not any(facts.observed(family) for family in families)
            or (not any(item.observed_value is not None for item in previous.evidence)
                and not (status == 'FAIL' and c['id'] in ('1.5.2', '1.5.3'))))):
        status='NEEDS_REVIEW';detail='A qualified explicit configuration witness is required.'
    elif status=='PASS' and not facts.complete:
        status='NEEDS_REVIEW';detail='A complete supplied configuration is required for a shared positive decision. '+detail
    elif status=='PASS' and c['id'] in REVIEW_POSITIVE:
        status='NEEDS_REVIEW';detail=REVIEW_POSITIVE[c['id']]+' '+detail
    # Hardware/applicability constraints are not transferred as a proof of N/A.
    elif status=='NOT_APPLICABLE':
        status='NEEDS_REVIEW';detail='Applicability must be qualified for the XE17 device. '+detail
    app=previous.applicability if status!='NEEDS_REVIEW' else ('APPLICABLE' if previous.applicability=='APPLICABLE' else 'APPLICABILITY_UNKNOWN')
    return _finding(c,Decision(status, f"Shared configured predicate (historical IOS15 control {c['legacy_id']}): {detail}",applicability=app),evidence=previous.evidence)


def _manual_finding(control, facts, previous, qualified):
    cid = control['id']
    hint = MANUAL_HINTS.get(cid, 'Review protocol applicability, effective authentication and relevant interface/neighbor evidence.')
    finding = _finding(control, review(hint), execution='MANUAL')
    if not qualified:
        return finding
    note, evidence = None, []
    if cid == '1.2.4':
        decision = vty_bindings(facts, controls_policy=True)
        note, evidence = decision.reason, native_evidence(facts, decision.paths)
    elif cid == '2.3.1.4':
        decision = ntp_relationship(facts)
        peers = sum(row.get('association_type') == 'peer' for row in facts.value(('system','ntp','servers')) or ())
        note = 'Configuration: ' + decision.reason
        paths = decision.paths
        if peers:
            peer = ntp_relationship(facts, association='peer')
            note += ' Separate peer finding: ' + peer.reason
            paths = tuple(dict.fromkeys(paths + peer.paths))
        evidence = native_evidence(facts, paths)
    elif cid == '3.1.1' and facts.observed('source_routing_effective'):
        path = ('system', 'ip_services', 'source_routing')
        state = facts.value(path)
        if type(state) is bool:
            note = 'Configuration: IP source routing is explicitly ' + ('enabled (deviation).' if state else 'disabled.')
            evidence = native_evidence(facts, (path,))
    elif cid == '3.1.2' and facts.no_gap('xe17_interface_inventory', 'xe17_proxy_arp'):
        rows = facts.value(('interfaces',)) or ()
        paths = tuple(('interfaces', str(i), 'proxy_arp') for i, row in enumerate(rows)
                      if type(row.get('proxy_arp')) is bool)
        if paths and facts.observed('xe17_proxy_arp'):
            enabled = sum(facts.value(path) is True for path in paths)
            note = f'Configuration: {enabled} explicit Proxy ARP enablement(s) among {len(paths)} represented settings. Other interfaces or defaults require separate evidence.'
            evidence = native_evidence(facts, paths)
    elif cid == '1.5.4' and facts.observed('snmp_communities'):
        rows = facts.value(('system','snmp','communities')) or ()
        paths = tuple(('system', 'snmp', 'communities', str(i), 'access') for i, row in enumerate(rows)
                      if row.get('access') in ('ro','rw','RO','RW'))
        if paths:
            rw = sum(facts.value(path).lower() == 'rw' for path in paths)
            note = f'Configuration: {rw} RW permission declaration(s) among {len(paths)} represented permissions. Community values are withheld and effective access needs review.'
            evidence = native_evidence(facts, paths)
    elif cid in ('1.5.5', '1.5.6') and facts.observed('snmp_communities'):
        rows = facts.value(('system', 'snmp', 'communities')) or ()
        valid = {(row.get('family'), row.get('name')) for row in facts.value(('security', 'acls')) or ()}
        refs = [(family, row[field]) for row in rows
                for family, field in (('ipv4', 'access_list'), ('ipv6', 'access_list_v6')) if row.get(field)]
        absent = sum(row.get('acl_restriction') == 'absent' for row in rows)
        if refs or absent:
            note = (f'Configuration: {sum(ref in valid for ref in refs)} of {len(refs)} SNMP ACL references match a represented ACL. '
                    f'{absent} represented declaration(s) explicitly lack an ACL. Policy and effective access require review.')
    elif cid.startswith(('3.3.1.', '3.3.2.')) or cid == '3.3.3.1':
        witness = previous.get(control['legacy_id'])
        if witness and witness.status in (AuditStatus.PASS, AuditStatus.FAIL) and witness.evidence:
            note = 'Local routing authentication (' + witness.status.value + '): ' + witness.reason
            evidence = witness.evidence
    if note:
        return finding.model_copy(update={'technical_observation': note[:500], 'evidence': evidence})
    return finding


def verify_registry(catalogue):
    from .cis import _build_evaluator_registry
    registry = _build_evaluator_registry()
    native = {c['predicate'] for c in catalogue.controls if c['strategy'] == 'native'}
    shared = [c for c in catalogue.controls if c['strategy'] == 'shared']
    if native != set(EVALUATORS) or set(SHARED_FAMILIES) != {c['id'] for c in shared}:
        raise ValueError('Incomplete XE17 evaluator registry')
    if any(registry.get(c['legacy_id']) is None for c in shared):
        raise ValueError('Unknown IOS15 evaluator mapping')


def audit_cis_xe17_normalized(normalized_document, *, profile_level=2, include_lower=True,
                              evidence=None, evidence_operation_id=None,
                              input_completeness='unknown', platform_family='iosxe'):
    """Assess XE17 configuration only; imported facts cannot authorize verdicts."""
    if platform_family!='iosxe':raise ValueError('XE17 benchmark requires os_family=iosxe')
    if input_completeness not in ('complete','partial','unknown'):raise ValueError('Invalid input completeness')
    if isinstance(normalized_document,(str,Path)):
        raw=json.loads(Path(normalized_document).read_text(encoding='utf-8-sig'))
    elif hasattr(normalized_document,'model_dump'):raw=normalized_document.model_dump(mode='json')
    else:raw=deepcopy(normalized_document)
    from schemas.router_contract_v1 import RouterContractV1
    RouterContractV1.model_validate(raw)  # preserve exact input for operation MAC
    catalogue=CISIOSXE17Catalog()
    controls=catalogue.controls_for_profile(profile_level,include_lower=include_lower)
    verify_registry(catalogue)
    from .local_scope import validate_scope, qualify
    validate_scope(catalogue.controls)
    version=(raw.get('device') or {}).get('software_version')
    version_known = check_version(version)
    trusted=bool(isinstance(evidence,ConfigurationEvidence) and evidence.declared_os_family=='iosxe'
                 and evidence.valid_for(raw,operation_id=evidence_operation_id))
    coverage={}
    if trusted:
        for item in evidence.facts.coverage:
            # Conflicting duplicates fail closed, even if a future producer emits them.
            coverage[item.family]=coverage.get(item.family,True) and item.covered and (item.family!='xe17_version' or item.relevant==1)
    facts=Facts(raw,trusted,input_completeness=='complete' and trusted
                and evidence.configuration_source == 'running_config_all',coverage)
    qualified=version_known and facts.observed('xe17_version')
    previous={}
    if qualified and any(c['strategy']=='shared' for c in controls):
        from .cis import audit_cis_normalized
        report=audit_cis_normalized(raw,profile_level=2,include_lower=True,evidence=evidence,
            evidence_operation_id=evidence_operation_id,input_completeness=input_completeness,
            platform_family='iosxe', _allow_platform_defaults=False)
        previous={f.check_id.removeprefix('CIS-'):f for f in report.findings}
    findings=[]
    for c in controls:
        cid=c['id']
        if c['strategy']=='manual':
            finding = _manual_finding(c, facts, previous, qualified)
        elif not qualified:
            finding = _finding(c, review('Live sealed normalization evidence and a qualified IOS XE 17 version declaration are required.'))
        elif cid in REFINEMENTS:
            decision = REFINEMENTS[cid](facts)
            if decision.status == 'PASS' and not facts.complete:
                decision = review('Configuration completeness is needed for this positive decision.', *decision.paths, applicable=True)
            finding = _finding(c, decision, evidence=native_evidence(facts, decision.paths))
        elif c['strategy'] == 'shared':
            finding = _shared(c, previous.get(c['legacy_id']), facts)
            size = facts.value(('system','logging','buffered_size')) if cid == '2.2.2' else None
            if finding.status == AuditStatus.PASS and type(size) is int and size < 64000:
                finding = finding.model_copy(update={'technical_observation': f'Configured buffer {size} bytes is below the CIS sizing recommendation of 64,000 bytes.'})
            if cid == '2.1.4' and facts.no_gap('xe17_dhcp_pools', 'xe17_dhcp_relay'):
                pools = len(facts.value(('system', 'dhcp', 'pools')) or ())
                relays = sum(len(row.get('dhcp_relays') or ()) for row in facts.value(('interfaces',)) or ())
                if pools or relays:
                    finding = finding.model_copy(update={'technical_observation':
                        f'Configuration: {pools} DHCP pool(s) and {relays} relay destination(s). Approved need and operational use require review.'})
            if cid == '1.5.8' and facts.no_gap('snmp_notifications'):
                trap = facts.value(('system', 'snmp', 'trap_config')) or {}
                if trap:
                    enabled, disabled = len(trap.get('notification_types') or ()), len(trap.get('disabled_notification_types') or ())
                    finding = finding.model_copy(update={'technical_observation':
                        f'Configuration declares {enabled} enabled and {disabled} disabled SNMP notification type(s). '
                        'Approved notification scope and effective delivery require review.'})
        else:
            d = EVALUATORS[c['predicate']](facts, _aaa_assessor(raw) if c['predicate'] == 'http_auth' else None)
            if d.status == 'PASS' and not facts.complete:
                d = review('A complete supplied configuration is required for this positive decision.',
                           *d.paths, applicable=True)
            finding = _finding(c, d, evidence=native_evidence(facts, d.paths))
        findings.append(qualify(finding, facts))
    counts={s.value:sum(f.status==s for f in findings) for s in AuditStatus}
    execution={s:sum(f.execution_status==s for f in findings) for s in ('EXECUTED','NO_EVALUATOR','MANUAL')}
    cumulative=profile_level==2 and include_lower
    return AuditReport(profile={'cis_enabled':True,'name':'CIS IOS XE 17 v2.2.2 '+('Level 1 + Level 2' if cumulative else f'Level {profile_level}'),
        'benchmark_id':BENCHMARK_ID,'benchmark_version':'2.2.2','level_1_enabled':profile_level==1 or cumulative,
        'level_2_enabled':profile_level==2,'cumulative':cumulative,'eligible_level_1_controls':sum(c['profile_level']=='Level 1' for c in controls),
        'eligible_level_2_controls':sum(c['profile_level']=='Level 2' for c in controls)},findings=findings,counts=counts,
        execution_counts=execution,scope=CISAuditScope(scope_id=XE17_SCOPE_ID,catalog_controls=len(controls),
            eligible_controls=len(controls),evaluator_controls=sum(c['assessment']=='Automated' for c in controls),excluded_controls=[],
            executed_controls=execution['EXECUTED'],unevaluated_automatic_controls=execution['NO_EVALUATOR'],manual_controls=execution['MANUAL'],
            input_completeness=input_completeness,platform_family='iosxe'),
        compliance_notice='XE17 v2.2.2 configured assessment only. Manual controls are retained for review. Device identity, effective defaults, operational state and CIS certification are not established.')
