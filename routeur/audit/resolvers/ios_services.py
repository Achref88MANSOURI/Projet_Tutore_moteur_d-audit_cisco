"""Qualify configured and observed IOS service facts independently."""
from dataclasses import dataclass
import re

from schemas.operational_evidence_v1 import Capture
from normalizer.common.line_intervals import identity


@dataclass(frozen=True)
class Resolution:
    value: bool | int | None = None
    paths: tuple[tuple[str, ...], ...] = ()
    sources: tuple[str, ...] = ()
    reason: str = ''
    line_id: int | None = None
    blocker: str | None = None


@dataclass(frozen=True)
class Observation:
    capture: Capture | None
    conflicting_sources: tuple[str, ...] = ()

    def value(self, field):
        return self.capture.result.value(field) if self.capture else None

    @property
    def sources(self):
        return (self.capture.capture_id,) if self.capture else self.conflicting_sources


def observation(context, command, arguments=()):
    captures = [c for c in context.service_captures
                if c.target.command == command and c.target.arguments == arguments]
    if len(captures) == 1 and not captures[0].diagnostics:
        return Observation(captures[0])
    conflict_codes = {'CONFLICTING_OUTPUTS', 'CONFLICTING_FIELDS', 'CONFLICTING_LINE_TYPE'}
    return Observation(None, tuple(c.capture_id for c in captures if conflict_codes.intersection(c.diagnostics)))


def ios_eligible(context):
    platform = context.observed_platform
    return context.platform_family == 'ios' and not (platform and platform.blocked)


def _release(context):
    version = observation(context, 'show version')
    observed = version.value('version') if version.value('os_family') == 'ios' else None
    return (observed or context.software_version or '', version.sources if observed else ())


def _default(context, value, family, reference, *, qualified=True):
    release, _ = _release(context)
    return context.default(value, family=family + '_effective', rule='IOS_SERVICE_DEFAULT',
                           reference_id=reference, qualification='IOS_15_SERVICE', platforms=('ios',),
                           blocked=not (qualified and ios_eligible(context) and
                                        re.fullmatch(r'15\.\d+(?:\(\d+[a-z]?\)[a-z0-9]*)?', release, re.I))).value


def _configured(raw, context, section, name, family):
    if family + '_effective' in context.incomplete_families:
        return Resolution()
    value = raw['system'][section].get(name)
    return Resolution(value, (('system', section, name),) if value is not None else ())


def _compare(config, observed, value):
    sources = config.sources + (observed.sources if value is not None or observed.conflicting_sources else ())
    if observed.conflicting_sources or (config.value is not None and value is not None and (
            type(value) is not type(config.value) or value != config.value)):
        return Resolution(paths=config.paths, sources=sources,
                          blocker='SOURCE_CONFLICT', reason='Conflicting configuration or operational evidence')
    return Resolution(value if value is not None else config.value, config.paths, sources, config.reason)


def cdp(raw, context):
    config = _configured(raw, context, 'ip_services', 'cdp_enabled', 'cdp_global')
    capture = observation(context, 'show cdp')
    state = _compare(config, capture, capture.value('cdp_enabled'))
    if state.value is not None or state.blocker:
        return state
    if any(c.target.command == 'show cdp' for c in context.service_captures):
        return state
    version = observation(context, 'show version')
    model = version.value('model')
    # Cisco 10000 series hardware identifiers seen in IOS platform banners.
    exception = model is not None and bool(re.fullmatch(r'(?:cisco|c)?(?:10000|10005|10008)(?:[-/].+)?', model, re.I))
    default = _default(context, not exception, 'cdp_global', 'Cisco CDP Command Reference (cdp run)',
                       qualified=model is not None)
    return Resolution(default, sources=version.sources if default is not None else (),
                      reason='Documented IOS CDP platform default' if default is not None else '')


def bootp(raw, context):
    server = _configured(raw, context, 'ip_services', 'bootp_server_enabled', 'bootp_server')
    if server.value is False:
        return server
    ignore = _configured(raw, context, 'ip_services', 'dhcp_bootp_ignore', 'dhcp_bootp')
    dhcp = _configured(raw, context, 'ip_services', 'dhcp_service_enabled', 'dhcp_service')
    paths = server.paths + ignore.paths + dhcp.paths
    release, version_sources = _release(context)
    qualified_ignore = bool(re.fullmatch(r'15\.\d+(?:\(\d+[a-z]?\)[a-z0-9]*)?', release, re.I))
    active_dhcp = dhcp.value if dhcp.value is not None else _default(
        context, True, 'dhcp_service', 'Cisco IOS 15M&T DHCP Configuration Guide')
    if ignore.value is True:
        if qualified_ignore and active_dhcp is True and 'bootp_server_effective' not in context.incomplete_families:
            return Resolution(False, paths, version_sources, 'Cisco IOS DHCP server is configured to ignore BOOTP requests')
        return Resolution(paths=paths, sources=version_sources, reason='Effect of BOOTP ignore is unresolved for this DHCP service and release')
    if active_dhcp is False or 'dhcp_service_effective' in context.incomplete_families:
        return Resolution(paths=paths, reason='BOOTP service state is unresolved with DHCP disabled or unresolved')
    default_accept = _default(context, False, 'dhcp_bootp', 'Cisco IP Addressing Services Command Reference (ip dhcp bootp ignore)')
    if ignore.value is not False and default_accept is None:
        return Resolution(paths=paths, reason='BOOTP request handling by DHCP is unknown')
    if server.value is not None:
        return Resolution(server.value, paths, version_sources if ignore.value is None else ())
    enabled = _default(context, True, 'bootp_server', 'Cisco Configuration Fundamentals Command Reference (ip bootp server)')
    return Resolution(enabled, paths, version_sources if enabled else (),
                      'Documented IOS BOOTP server default' if enabled else 'BOOTP server state is unknown')


def source_routing(raw, context):
    config = _configured(raw, context, 'ip_services', 'source_routing', 'source_routing')
    if config.value is not None:
        return config
    value = _default(context, True, 'source_routing', 'Cisco IP Addressing Services Command Reference (ip source-route)')
    return Resolution(value, sources=_release(context)[1] if value else (),
                      reason='Documented IOS IPv4 source-routing default' if value else 'IPv4 source-routing state is unknown')


def _restored_trap_threshold(context):
    family = 'logging_trap_effective'
    if not context.qualifies(family=family, platforms=('ios',)):
        return Resolution()
    evidence, _ = context.configuration_evidence
    # A covered last command with no remaining severity is a reset. An
    # omitted command has no coverage entry and cannot supply this witness.
    if not any(item.family == family and item.covered for item in evidence.facts.coverage):
        return Resolution()
    value = context.default(6, family=family, platforms=('ios',), rule='TRAP_SEVERITY_RESTORED',
                            reference_id='C07', qualification='IOS_15_MT_SYSLOG').value
    if value is None:
        return Resolution()
    _, sources = _release(context)
    paths = () if sources else (('device', 'software_version'),)
    return Resolution(value, paths, sources, 'The last trap command restores the documented IOS 15M&T informational threshold (6)')


def logging(raw, context, control, normalize_severity):
    capture = observation(context, 'show logging')
    if control == '2.2.1':
        config = _configured(raw, context, 'logging', 'enabled', 'logging_enabled')
        return _compare(config, capture, capture.value('logging_enabled'))
    console = control == '2.2.3'
    name = 'console' if console else 'trap'
    config = _configured(raw, context, 'logging', name + '_severity', 'logging_' + name)
    if console:
        flag = _configured(raw, context, 'logging', 'console_logging', 'logging_console')
        if flag.value is False:
            config = flag
    if config.value is not False:
        if not console and config.value is None:
            config = _restored_trap_threshold(context)
        else:
            config = Resolution(normalize_severity(config.value), config.paths)
    if capture.value(name + '_enabled') is False:
        if console and capture.value('logging_enabled') is True:
            return _compare(config, capture, False)
        if config.value is None:
            return Resolution(sources=capture.sources, blocker='EVIDENCE_INSUFFICIENT', reason='Syslog output shows the destination suspended and its threshold is hidden')
        return Resolution(config.value, config.paths, config.sources + capture.sources,
                          config.reason or 'Configured threshold retained while Syslog output hides it')
    return _compare(config, capture, capture.value(name + '_severity'))


def aux(raw, context):
    summary = observation(context, 'show line')
    if summary.conflicting_sources:
        return Resolution(sources=summary.sources, blocker='SOURCE_CONFLICT', reason='Conflicting terminal inventory')
    rows = summary.value('tty_inventory') or ()
    complete = bool(rows and summary.capture.qualified_completeness == 'complete')
    aux_rows = [row for row in rows if row.line_type == 'AUX']
    zero = [row for row in aux_rows if row.relative_id == 0]
    if not zero and complete and len(aux_rows) == 1 and aux_rows[0].relative_id is None:
        zero = aux_rows
    line = zero[0] if len(zero) == 1 else None
    base = ('system', 'management', 'lines')
    configured = []
    named_aux = False
    for index, entry in enumerate(raw['system']['management'].get('lines') or ()):
        try:
            span = identity(entry['name'])
        except ValueError:
            continue
        named = span.kind == 'aux' and span.first == 0
        named_aux |= named
        absolute = (line and span.kind == 'absolute' and span.first <= line.absolute_id <= span.last)
        gap = f'line_{span.kind}_transport_subject:{entry["name"]}'
        selection = entry.get('allowed_transports')
        if (named or absolute) and selection is not None and gap not in context.incomplete_families:
            protocols = tuple(sorted(selection))
            configured.append((protocols, base + (str(index), 'allowed_transports')))
    paths = tuple(path for _, path in configured)
    types = {row.absolute_id: row.line_type for row in rows}
    contradictory_details = []
    for capture in context.service_captures:
        if capture.target.command != 'show line' or not capture.target.arguments or capture.diagnostics:
            continue
        number = capture.result.value('line_identity')
        detail_type = capture.result.value('line_type')
        inventory_type = types.get(number)
        if (detail_type == 'AUX' and (inventory_type not in (None, 'AUX') or (complete and inventory_type is None))
                or inventory_type == 'AUX' and detail_type not in (None, 'AUX')):
            contradictory_details.append(capture.capture_id)
    if contradictory_details:
        return Resolution(paths=paths, sources=summary.sources + tuple(contradictory_details),
                          blocker='SOURCE_CONFLICT', reason='Conflicting AUX types in the inventory and line detail')
    if complete and not aux_rows:
        if named_aux:
            return Resolution(paths=paths, sources=summary.sources, blocker='SOURCE_CONFLICT', reason='AUX configuration conflicts with the terminal inventory')
        return Resolution(sources=summary.sources, blocker='AUX_ABSENT')
    if len(configured) > 1 and len({protocols for protocols, _ in configured}) > 1:
        return Resolution(paths=paths, sources=summary.sources, blocker='SOURCE_CONFLICT', reason='Conflicting AUX settings across aliases')
    config = configured[0][0] if configured else None
    if not line:
        return Resolution(config == () if config is not None else None, paths,
                          sources=summary.sources if complete else (),
                          blocker='EVIDENCE_INSUFFICIENT' if complete and config is None else None,
                          reason='AUX identity is ambiguous in the complete inventory' if complete else '')
    ordinal = line.absolute_id
    detail = observation(context, 'show line', (str(ordinal),))
    sources = summary.sources + detail.sources
    typed = detail.value('line_type')
    selection = detail.value('transport_input')
    if detail.conflicting_sources or (typed and typed != 'AUX') or (selection and selection.mode == 'conflict'):
        return Resolution(paths=paths, sources=sources, blocker='SOURCE_CONFLICT', reason='Conflicting AUX type or input transports')
    if selection and detail.value('line_identity') == ordinal:
        protocols = (('all',) if selection.mode == 'all' else selection.protocols)
        expanded_all = config == ('all',) and selection.mode == 'protocols'
        if config is not None and config != protocols and not expanded_all:
            return Resolution(paths=paths, sources=sources, blocker='SOURCE_CONFLICT', reason='Conflicting configured and observed AUX input transports')
        return Resolution(not protocols, paths, sources, line_id=ordinal)
    return Resolution(config == () if config is not None else None, paths, summary.sources, line_id=ordinal)
