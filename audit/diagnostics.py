"""Non-CIS configuration consistency diagnostics over canonical V1 facts.

Diagnostics are deliberately separate from :class:`AuditReport`: they do not
change CIS findings, counts, applicability, or catalogue coverage.
"""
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
    return (ntp_key_consistency(raw, context),)
