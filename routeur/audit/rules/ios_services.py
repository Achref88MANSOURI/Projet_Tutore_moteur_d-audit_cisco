"""CIS decisions on qualified service properties and their evidence needs."""
from dataclasses import dataclass

from schemas.operational_evidence_v1 import CommandTarget, EvidenceNeed
from ..models import AuditStatus as S
from ..resolvers import ios_services


LOGGING = frozenset({'2.2.1', '2.2.3', '2.2.5'})
CONFIGURATION = frozenset({'2.1.2', '2.1.3', '3.1.1'})
CONTROLS = CONFIGURATION | LOGGING | {'1.2.11'}
NEEDS = {
    '2.1.2': ('show cdp', ('cdp_enabled',)),
    '2.2.1': ('show logging', ('logging_enabled',)),
    '2.2.3': ('show logging', ('console_enabled', 'console_severity')),
    '2.2.5': ('show logging', ('trap_severity',)),
}
PROPERTY = {'2.1.2': 'global CDP enabled', '2.1.3': 'BOOTP enabled',
            '3.1.1': 'IPv4 source routing enabled', '2.2.1': 'global Syslog enabled',
            '2.2.3': 'console logging severity or enabled state',
            '2.2.5': 'trap logging severity', '1.2.11': 'AUX 0 inbound transports blocked'}


@dataclass(frozen=True)
class ServiceAssessment:
    result: tuple
    sources: tuple[str, ...] = ()
    need: EvidenceNeed | None = None
    target_identified: bool = False
    additional_needs: tuple[EvidenceNeed, ...] = ()


def evaluate(raw, control, context, normalize_severity, configured):
    if control not in CONFIGURATION and not context.operational_qualified:
        return configured()
    if not ios_services.ios_eligible(context):
        return ServiceAssessment((S.NEEDS_REVIEW, [], 'The platform or IOS release is not qualified for this service resolution'),
                                 context.observed_platform.sources if context.observed_platform else ())
    if control == '1.2.11':
        state = ios_services.aux(raw, context)
    elif control in LOGGING:
        state = ios_services.logging(raw, context, control, normalize_severity)
    else:
        resolve = {'2.1.2': ios_services.cdp, '2.1.3': ios_services.bootp,
                   '3.1.1': ios_services.source_routing}[control]
        state = resolve(raw, context)
    need = None
    if state.blocker == 'AUX_ABSENT':
        status, detail = S.NOT_APPLICABLE, 'The complete terminal inventory establishes that there is no AUX port'
    elif state.value is None:
        status, detail = S.NEEDS_REVIEW, state.reason or 'The required service property remains unknown'
        if state.blocker:
            need = EvidenceNeed(reason_code=state.blocker, controls=(control,))
        elif control in NEEDS:
            command, fields = NEEDS[control]
            need = EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=(control,), required_fields=fields,
                                target=CommandTarget(command=command))
        elif control == '1.2.11':
            args = (str(state.line_id),) if state.line_id is not None else ()
            need = EvidenceNeed(reason_code='CAPTURE_REQUIRED', controls=(control,),
                                required_fields=('transport_input',) if args else ('tty_inventory',),
                                target=CommandTarget(command='show line', arguments=args),
                                condition='identified_target_missing_field' if args else None)
    else:
        passes = {
            '2.1.2': state.value is False, '2.1.3': state.value is False,
            '3.1.1': state.value is False, '2.2.1': state.value is True,
            '2.2.3': type(state.value) is int and state.value == 2,
            '2.2.5': state.value in (6, 7), '1.2.11': state.value is True,
        }[control]
        status = S.PASS if passes else S.FAIL
        origin = ('operational and configuration evidence' if state.sources and state.paths else
                  'operational evidence' if state.sources else 'configuration')
        detail = state.reason or f'Qualified {origin} establishes {PROPERTY[control]} = {state.value}'
    return ServiceAssessment((status, [list(path) for path in state.paths], detail), state.sources, need,
                             state.line_id is not None)
