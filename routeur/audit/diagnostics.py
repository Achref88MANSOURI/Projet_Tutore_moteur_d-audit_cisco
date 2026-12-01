"""Non-CIS configuration consistency diagnostics over canonical V1 facts.

Diagnostics are deliberately separate from :class:`AuditReport`: they do not
change CIS findings, counts, applicability, or catalogue coverage.
"""
from collections import Counter
from typing import Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

from .models import AuditModel
from .resolvers.effective_configuration import EffectiveConfiguration, effective_context


class DiagnosticEvidence(AuditModel):
    json_pointer: str
    observed_value: StrictBool | StrictInt | StrictStr | None


class ConfigurationDiagnostic(AuditModel):
    diagnostic_id: str
    title: str
    status: Literal['CONSISTENT', 'INCONSISTENT', 'NEEDS_REVIEW', 'NOT_APPLICABLE']
    severity: Literal['warning', 'information']
    summary: str
    evidence: list[DiagnosticEvidence] = Field(default_factory=list)


def _qualified(context, family: str) -> bool:
    effective = effective_context(context)
    return bool(effective and effective.qualifies(family=family))


def _trusted(identifier: int, intervals: list[dict]) -> tuple[bool, int | None]:
    for index, interval in enumerate(intervals):
        start = interval.get('identifier')
        end = interval.get('range_end') or start
        if isinstance(start, int) and isinstance(end, int) and start <= identifier <= end:
            return True, index
    return False, None


def ntp_key_consistency(raw: dict, context: EffectiveConfiguration | None = None) -> ConfigurationDiagnostic:
    """Cross-check NTP server keys against defined and trusted key identities.

    No credential value is read or emitted. Missing declarations become a
    definitive inconsistency only when their command inventories are qualified
    by the operation-bound effective context.
    """
    ntp = ((raw.get('system') or {}).get('ntp') or {})
    servers = [(index, item) for index, item in enumerate(ntp.get('servers') or [])
               if item.get('association_type') == 'server']
    definitions = ntp.get('authentication_keys') or []
    intervals = ntp.get('trusted_keys') or []
    definition_ids = {
        item.get('identifier') for item in definitions
        if isinstance(item.get('identifier'), int) and item.get('secret_configured') is True
    }
    evidence: list[DiagnosticEvidence] = []

    if not servers:
        return ConfigurationDiagnostic(
            diagnostic_id='NTP-REL-01',
            title='NTP authentication key consistency',
            status='NOT_APPLICABLE' if _qualified(context, 'ntp_servers') else 'NEEDS_REVIEW',
            severity='information',
            summary=(
                'No NTP server association exists in the qualified complete server-command inventory.'
                if _qualified(context, 'ntp_servers') else
                'No NTP server association is observed, and exhaustive absence is not qualified.'
            ),
        )

    undefined = 0
    untrusted = 0
    missing_association = 0
    unresolved = 0
    consistent = 0
    for server_index, server in servers:
        pointer = f'/system/ntp/servers/{server_index}/key_id'
        identifier = server.get('key_id')
        evidence.append(DiagnosticEvidence(json_pointer=pointer, observed_value=identifier))
        if not isinstance(identifier, int):
            if _qualified(context, 'ntp_servers'):
                missing_association += 1
            else:
                unresolved += 1
            continue

        if identifier not in definition_ids:
            if _qualified(context, 'ntp_authentication_keys'):
                undefined += 1
            else:
                unresolved += 1
            continue

        trusted, interval_index = _trusted(identifier, intervals)
        if not trusted:
            if _qualified(context, 'ntp_trusted_keys'):
                untrusted += 1
            else:
                unresolved += 1
            continue

        definition_index = next(index for index, item in enumerate(definitions)
                                if item.get('identifier') == identifier)
        evidence.append(DiagnosticEvidence(
            json_pointer=f'/system/ntp/authentication_keys/{definition_index}/identifier',
            observed_value=identifier,
        ))
        evidence.append(DiagnosticEvidence(
            json_pointer=f'/system/ntp/trusted_keys/{interval_index}/identifier',
            observed_value=intervals[interval_index]['identifier'],
        ))
        consistent += 1

    # A definite negative witness is not masked by a separate unresolved server.
    if missing_association or undefined or untrusted:
        details = []
        if missing_association:
            details.append(f'{missing_association} server association(s) without a key identifier')
        if undefined:
            details.append(f'{undefined} server association(s) referencing an undefined authentication key')
        if untrusted:
            details.append(f'{untrusted} server association(s) referencing a key outside the trusted-key set')
        if unresolved:
            details.append(f'{unresolved} additional association(s) remain indeterminate')
        return ConfigurationDiagnostic(
            diagnostic_id='NTP-REL-01',
            title='NTP authentication key consistency',
            status='INCONSISTENT',
            severity='warning',
            summary='; '.join(details) + '. Credential material is withheld.',
            evidence=evidence,
        )

    complete_dependencies = all(_qualified(context, family) for family in
                                ('ntp_servers', 'ntp_authentication_keys', 'ntp_trusted_keys'))
    if unresolved or not complete_dependencies:
        reason = (
            f'{unresolved} observed server association(s) cannot be fully checked because key-definition '
            'or trusted-key absence is not qualified.' if unresolved else
            'Observed server associations appear coherent, but coverage of server, key or trust commands is not qualified.'
        )
        return ConfigurationDiagnostic(
            diagnostic_id='NTP-REL-01',
            title='NTP authentication key consistency',
            status='NEEDS_REVIEW',
            severity='information',
            summary=reason + ' Credential material is withheld.',
            evidence=evidence,
        )

    return ConfigurationDiagnostic(
        diagnostic_id='NTP-REL-01',
        title='NTP authentication key consistency',
        status='CONSISTENT',
        severity='information',
        summary=(f'All {consistent} NTP server association(s) reference a defined and trusted key identifier. '
                 'Credential material and operational synchronization are not assessed.'),
        evidence=evidence,
    )


def evaluate_configuration_diagnostics(
        raw: dict, context: EffectiveConfiguration | None = None) -> tuple[ConfigurationDiagnostic, ...]:
    diagnostics = [ntp_key_consistency(raw, context)]
    if context is None or context.platform_family != 'iosxe':
        return tuple(diagnostics)
    if context.parser_coverage_trusted and context.configuration_evidence:
        from .catalog.xe17_loader import check_version
        from .resolvers.vpn import ikev2_authentication_coverage, resolve_vpn
        from .rules.xe17 import Facts

        configuration, _ = context.configuration_evidence
        versions = [item for item in configuration.facts.coverage if item.family == 'xe17_version']
        if check_version(context.software_version) and len(versions) == 1 and versions[0].covered and versions[0].relevant == 1:
            facts = Facts(raw, True, context.qualifies() and configuration.configuration_source == 'running_config_all',
                          dict.fromkeys(context.incomplete_families, False))
            relations = resolve_vpn(facts)
            for kind, title in (
                ('tunnel_ipsec_profile', 'Tunnel to IPsec profile'),
                ('ipsec_transform_set', 'IPsec profile to transform set'),
                ('ipsec_ikev2_profile', 'IPsec profile to IKEv2 profile'),
                ('ikev2_keyring', 'IKEv2 profile to keyring'),
                ('ikev2_keyring_peers', 'IKEv2 keyring peer declarations'),
                ('ikev2_proposal', 'IKEv2 policy to proposal'),
                ('ikev2_policy_selection', 'IKEv2 policy selection'),
            ):
                counts = Counter(relation.status for relation in relations if relation.kind == kind)
                if not counts:
                    continue
                inconsistent = bool(counts['UNRESOLVED_REFERENCE'] or counts['CONTRADICTORY_REFERENCE'])
                status = ('INCONSISTENT' if inconsistent else 'CONSISTENT' if set(counts) == {'RESOLVED'}
                          else 'NEEDS_REVIEW')
                detail = ', '.join(f'{count} {state.lower().replace("_", " ")}'
                                   for state, count in sorted(counts.items()) if count)
                diagnostics.append(ConfigurationDiagnostic(
                    diagnostic_id='XE17-VPN-' + kind.upper().replace('_', '-'), title=title,
                    status=status, severity='warning' if inconsistent else 'information',
                    summary=detail + '. Negotiated state and peer settings require separate evidence.'))
            psk = Counter(ikev2_authentication_coverage(facts, relations))
            if psk:
                diagnostics.append(ConfigurationDiagnostic(
                    diagnostic_id='XE17-VPN-IKEV2-PSK-COVERAGE', title='IKEv2 configured PSK material',
                    status='NEEDS_REVIEW', severity='information',
                    summary='; '.join(f'{count} profile(s): {state}' for state, count in sorted(psk.items()))
                    + '. Peer matching, alternate authentication methods and negotiated state are separate.'))
    system = raw['system']
    bindings = ((system.get('management') or {}).get('http') or {}).get('access_classes') or ()
    known = {(row.get('family'), row.get('name')) for row in (raw.get('security') or {}).get('acls') or ()}
    evidence = [DiagnosticEvidence(json_pointer=f'/system/management/http/access_classes/{i}/acl',
                                   observed_value=row['acl'])
                for i, row in enumerate(bindings) if row.get('acl') is not None]
    if evidence:
        missing = sum((row['family'], row['acl']) not in known for row in bindings if row.get('acl') is not None)
        qualified = _qualified(context, 'xe17_http_acl') and _qualified(context, 'acl_definitions')
        diagnostics.append(ConfigurationDiagnostic(
            diagnostic_id='XE17-HTTP-ACL', title='HTTP access-class references',
            status=('CONSISTENT' if not missing else 'INCONSISTENT') if qualified else 'NEEDS_REVIEW',
            severity='warning' if missing else 'information',
            summary=f'{missing} referenced ACL(s) lack a represented definition for their address family. Filtering policy is not assessed.',
            evidence=evidence))
    size = (system.get('logging') or {}).get('buffered_size')
    if type(size) is int and 0 < size < 64000 and context.parser_coverage_trusted and 'logging_buffered_effective' not in context.incomplete_families:
        diagnostics.append(ConfigurationDiagnostic(
            diagnostic_id='XE17-SYSLOG-BUFFER-SIZING', title='Syslog buffer sizing',
            status='NEEDS_REVIEW', severity='information',
            summary='The configured buffer is smaller than the 64,000-byte sizing recommendation.',
            evidence=[DiagnosticEvidence(json_pointer='/system/logging/buffered_size', observed_value=size)]))
    return tuple(diagnostics)
