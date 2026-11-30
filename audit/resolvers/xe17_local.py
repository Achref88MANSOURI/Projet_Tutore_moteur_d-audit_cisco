"""Resolve XE assertions from sealed configuration and command-specific observations."""
from collections import defaultdict
from ipaddress import ip_address
import re

from audit.catalog.xe17_loader import BENCHMARK_ID, XE17_ENRICHED_SCOPE_ID
from audit.configuration_facts import ConfigurationEvidence
from audit.models import AuditReport, AuditStatus as Status
from audit.rules.xe17 import HTTP, HTTPS, LOG, SSH, Facts, http_auth, timeout_compliance
from normalizer.common.line_intervals import identity
from schemas.operational_evidence_v1 import CommandTarget
from show_parsers.snmp import pseudonym
from show_parsers.xe17_needs import evidence_needs

SEVERITIES = ('emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging')
COMMUNITIES = 'show snmp community'
GROUPS = 'show snmp group'
SSH_SHOW = 'show ip ssh'
RSA_SHOW = 'show crypto key mypubkey rsa'
HTTP_SHOW = 'show ip http server status'
HTTPS_SHOW = 'show ip http server secure status'
HTTP_IDS = ('1.1.5', '1.2.9', '1.2.10')
TIMERS = {'1.2.6': ('AUX', 'aux'), '1.2.7': ('CTY', 'con'), '1.2.8': ('VTY', 'vty')}
FIELD_WITNESSES = frozenset({SSH_SHOW, RSA_SHOW, COMMUNITIES, GROUPS, 'show snmp user', 'show logging', 'show line'})


def _version(value):
    match = re.fullmatch(r'17\.(\d+)(?:\.(\d+)([a-zA-Z]?))?', value or '')
    return (int(match[1]), int(match[2]) if match[2] is not None else None,
            (match[3] or '').lower()) if match else None


def _same_release(config, observed):
    left, right = _version(config), _version(observed)
    return bool(left and right and left[0] == right[0] and (left[1] is None or left[1:] == right[1:]))


def _severity(value):
    if isinstance(value, str):
        token = value.lower()
        if token in SEVERITIES:
            return SEVERITIES.index(token)
        if token in '01234567' and len(token) == 1:
            return int(token)
    return None


def _usable(capture, *, witness=False):
    return (capture.identity == 'hostname_matches' and not capture.diagnostics
            and capture.time_relation != 'different_collection_times'
            and (capture.result.status in ('SUCCESS', 'EMPTY_CONFIRMED') and capture.qualified_completeness != 'partial'
                 or witness and capture.result.status in ('SUCCESS', 'PARTIAL')))


class XE17Resolution:
    def __init__(self, document, report, configuration, captures):
        self.document, self.report, self.configuration = document, report, configuration
        coverage = {}
        for item in configuration.facts.coverage:
            coverage[item.family] = coverage.get(item.family, True) and item.covered
        self.facts = Facts(document, True, report.scope.input_completeness == 'complete', coverage)
        self.supplied = captures
        self.captures = {c.target: c for c in captures}
        self.findings = {f.check_id.removeprefix('CIS-'): f for f in report.findings}
        self.patches = {}
        self.blockers = {}
        self.gaps = defaultdict(list)
        self.platform, self.version = self._platform()

    def _platform(self):
        versions = [item for item in self.configuration.facts.coverage if item.family == 'xe17_version']
        if (len(versions) != 1 or versions[0].relevant != 1 or not self.facts.observed('xe17_version', 'xe17_hostname')
                or not self.facts.value(('system', 'identity', 'hostname'))
                or not _version(self.facts.value(('device', 'software_version')))):
            return 'blocked', None
        capture = self.captures.get(CommandTarget(command='show version'))
        if not capture or not _usable(capture):
            return ('conflict' if capture and (
                capture.identity == 'mismatch' or 'CONFLICTING_OUTPUTS' in capture.diagnostics) else 'missing'), None
        if (capture.result.value('os_family') != 'iosxe'
                or not _same_release(self.facts.value(('device', 'software_version')), capture.result.value('version'))):
            return 'conflict', None
        return 'qualified', capture

    def capture(self, command, arguments=(), *, witness=False):
        item = self.captures.get(CommandTarget(command=command, arguments=arguments))
        return item if self.version is not None and item and _usable(item, witness=witness) else None

    def need(self, cid, command, *fields, arguments=()):
        if cid not in self.findings or self.findings[cid].status != Status.NEEDS_REVIEW or cid in self.blockers:
            return
        target = CommandTarget(command=command, arguments=arguments)
        previous = self.captures.get(target)
        if previous and (previous.identity == 'mismatch' or 'CONFLICTING_OUTPUTS' in previous.diagnostics):
            self.blockers[cid] = 'SOURCE_CONFLICT'
            self.gaps.pop(cid, None)
            return
        # A positively parsed output won't yield a different field by resubmission.
        if previous and _usable(previous, witness=command in FIELD_WITNESSES):
            missing = tuple(field for field in fields if previous.result.value(field) is None)
            if self.platform == 'missing' and len(missing) < len(fields):
                self.gaps[cid].append((CommandTarget(command='show version'), ('os_family', 'version', 'hostname')))
            if previous.qualified_completeness != 'partial' or not missing:
                return
            fields = missing
        self.gaps[cid].append((target, fields))

    def update(self, cid, text, captures, *, status=None, conflict=False):
        finding = self.findings.get(cid)
        if not finding or not self.version:
            return
        if conflict:
            self.blockers[cid] = 'SOURCE_CONFLICT'
            self.gaps.pop(cid, None)
        elif cid in self.blockers:
            return
        elif finding.status != Status.NEEDS_REVIEW:
            return
        earlier = self.patches.get(cid, {}).get('operational_sources', ())
        changes = {'operational_sources': tuple(dict.fromkeys(
            (self.version.capture_id, *earlier, *(capture.capture_id for capture in captures))))}
        if conflict:
            changes.update(status=Status.NEEDS_REVIEW,
                           reason='Unresolved conflict between qualified sources. ' + text + ' ' + finding.reason)
        elif finding.execution_status == 'MANUAL':
            changes['technical_observation'] = text
        elif status is not None:
            changes.update(status=status, applicability='APPLICABLE' if status != Status.NOT_APPLICABLE else 'NOT_APPLICABLE',
                           reason=text)
        else:
            changes['technical_observation'] = text
        self.patches[cid] = changes

    def scalar_conflict(self, cid, capture, observed, path, family, *, convert=None):
        if observed is None or not self.facts.observed(family):
            return False
        configured = self.facts.value(path)
        if convert:
            configured = convert(configured)
        if configured is not None and observed != configured:
            self.update(cid, 'The observed value differs from the represented configuration.', (capture,), conflict=True)
            return True
        return False

    def ssh(self):
        capture = self.capture(SSH_SHOW, witness=True)
        enabled = capture.result.value('enabled') if capture else None
        for cid, field, attribute, family in (
            ('2.1.1.1.4', 'timeout', 'timeout_seconds', 'ssh_timeout_effective'),
            ('2.1.1.1.5', 'retries', 'authentication_retries', 'ssh_authentication_retries_effective'),
            ('2.1.1.2', 'ssh_version', 'version', 'ssh_version_effective'),
        ):
            if not self.facts.no_gap(family):
                continue
            value = capture.result.value(field) if enabled is True else None
            convert = (lambda version: {1: '1.5', 2: '2.0'}.get(version)) if field == 'ssh_version' else None
            if capture and self.scalar_conflict(cid, capture, value, SSH + (attribute,), family, convert=convert):
                continue
            configured = self.facts.value(SSH + (attribute,)) if self.facts.observed(family) else None
            if enabled is False:
                self.update(cid, 'SSH is reported disabled. The enabled-service requirement remains to be reviewed.',
                            (capture,))
            elif value is None:
                if field != 'ssh_version' or configured is not None:
                    self.need(cid, SSH_SHOW, 'enabled', field)
            elif field == 'ssh_version' and value in ('1.5', '1.99', '2.0'):
                self.update(cid, 'Live SSH reports version ' + value + '.', (capture,))
            elif field == 'timeout' and value != 0:
                compliant = timeout_compliance(value, threshold=60, maximum=120)
                if compliant is not None:
                    self.update(cid, 'The observed active SSH authentication timeout was compared with the CIS maximum of 60 seconds.',
                                (capture,), status=Status.PASS if compliant else Status.FAIL)
            elif field == 'retries':
                status = Status.PASS if value <= 3 else Status.FAIL
                self.update(cid, 'Active SSH authentication retries were compared with the CIS maximum of 3.',
                            (capture,), status=status)

        # The benchmark marks RSA as manual. An inventory alone doesn't establish
        # which key SSH uses. Require the explicitly selected general-purpose key.
        cid = '2.1.1.1.3'
        name = self.facts.value(SSH + ('rsa_keypair_name',))
        rsa = self.capture(RSA_SHOW, witness=True)
        rows = rsa.result.value('rsa_keys') if rsa else None
        if capture and capture.result.value('rsa_keys_absent') is True and rows:
            self.update(cid, 'SSH reports the RSA prerequisite absent, while an RSA inventory is represented.',
                        (capture, rsa), conflict=True)
            return
        if not name or not self.facts.observed('ssh_rsa_keypair_selection_effective'):
            if rows:
                self.update(cid, 'RSA keys are observed. No qualified selection identifies the key used by SSH.', (rsa,))
            return
        if not rsa:
            self.need(cid, RSA_SHOW, 'rsa_keys')
        elif rows and (selected := [key for key in rows if key.key_name == name]):
            if (len(selected) == 1 and selected[0].usage == 'general_purpose'
                    and selected[0].decode_state == 'VALID_DER' and selected[0].size_consistency != 'conflict'
                    and selected[0].decoded_bits is not None):
                bits = selected[0].decoded_bits
                inventory = ('Completeness is unqualified. ' if rsa.qualified_completeness != 'complete' else '')
                bound = ' below 2048' if bits < 2048 else ''
                self.update(cid, f'A general-purpose RSA row matching the configured selection has {bits} bits{bound}. '
                            + inventory + 'Actual use by SSH remains subject to manual review.', (rsa,))
            else:
                self.update(cid, 'The selected label has an ambiguous use, duplicate identity or unqualified DER size.', (rsa,))
        elif rows and rsa.qualified_completeness == 'complete' and enabled is True:
            self.update(cid, 'The configured selection is missing from the qualified RSA inventory although SSH is active.',
                        (capture, rsa), conflict=True)

    def snmp(self):
        for cid, category, suffix in (('1.5.2', 'private', '152'), ('1.5.3', 'public', '153')):
            if not self.facts.no_gap('snmp_communities'):
                continue
            capture = self.capture(COMMUNITIES, witness=True)
            if not capture:
                self.need(cid, COMMUNITIES, 'communities')
                continue
            rows = capture.result.value('communities') or ()
            exists = any(row.category == category and row.state == 'active' for row in rows)
            sealed = self.configuration.facts
            configured = getattr(sealed, 'forbidden_' + suffix + '_active')
            removed = getattr(sealed, 'forbidden_' + suffix + '_removed')
            complete = capture.qualified_completeness == 'complete'
            if (exists and removed and configured is not True) or (not exists and complete and configured is True):
                self.update(cid, 'SNMP evidence disagrees on an active forbidden community category.',
                            (capture,), conflict=True)
            elif exists:
                self.update(cid, 'An active forbidden SNMP community category was observed.', (capture,), status=Status.FAIL)
            elif complete and (rows or capture.result.status == 'EMPTY_CONFIRMED'):
                self.update(cid, 'The qualified complete observation contains no active community of this category.',
                            (capture,), status=Status.PASS)

        cid = '1.5.9'
        configured_groups = self.facts.value(('system', 'snmp', 'groups')) or ()
        groups = self.capture(GROUPS, witness=True)
        rows = groups.result.value('groups') or () if groups else ()
        v3 = [row for row in rows if row.security_model == 'v3' and row.state == 'active']
        if self.facts.no_gap('snmp_groups'):
            if not groups:
                self.need(cid, GROUPS, 'groups')
            else:
                # Different model/context rows can share a group label. Compare
                # only active v3 rows with a unique, matching configured context.
                known = defaultdict(set)
                for item in configured_groups:
                    if (item.get('version') == 'v3' and item.get('name') and item.get('security_level')
                            and self.facts.observed('snmp_groups')):
                        key = (pseudonym(item['name']), None)
                        known[key].add(item['security_level'])
                if any(row.context_known and row.security_level != 'unknown'
                       and (levels := known.get((row.group_id, row.context_id)))
                       and row.security_level not in levels for row in v3):
                    self.update(cid, 'The same SNMPv3 group and context have different security levels.',
                                (groups,), conflict=True)
                elif any(row.security_level in ('auth', 'noauth') for row in v3):
                    self.update(cid, 'An active SNMPv3 group without privacy was observed.', (groups,), status=Status.FAIL)
                elif (groups.qualified_completeness == 'complete' and v3
                      and all(row.security_level == 'priv' for row in v3)):
                    self.update(cid, 'All active SNMPv3 groups in the qualified complete observation use privacy.',
                                (groups,), status=Status.PASS)
                elif any(row.state == 'active' and row.security_model in ('v1', 'v2c') for row in rows):
                    self.update(cid, 'An active SNMPv1 or SNMPv2c group was observed. The privacy control applies to SNMPv3 groups.',
                                (groups,))

        users = self.capture('show snmp user', witness=True)
        if users:
            active = [row for row in users.result.value('users') or () if row.state == 'active']
            if active:
                weak = sum(row.privacy_protocol in ('DES', '3DES', 'NONE') for row in active)
                aes = sum(row.privacy_protocol.startswith('AES') for row in active)
                legacy_auth = sum(row.auth_protocol in ('MD5', 'NONE') for row in active)
                acl = sum(row.acl.state == 'present' for row in active)
                sources = [users]
                local = self.capture('show snmp engineid')
                engine_id = local.result.value('local_engine') if local else None
                text = (f'Active SNMPv3 rows: {aes} with AES, {weak} with weaker or absent privacy, '
                        f'{legacy_auth} with MD5 or absent authentication, {acl} with an ACL.')
                if engine_id:
                    sources.append(local)
                    text += f' {sum(row.engine_id == engine_id for row in active)} row(s) match the observed local engine.'
                self.update('1.5.10', text + ' Effective use and completeness remain to be reviewed.', sources)
        elif v3 or any(item.get('version') == 'v3' for item in configured_groups):
            self.need('1.5.10', 'show snmp user', 'users')
        for cid, command, field, label in (
            ('1.5.1', 'show snmp', 'snmp_agent_enabled', 'SNMP'),
            ('2.1.2', 'show cdp', 'cdp_enabled', 'CDP'),
        ):
            capture = self.capture(command)
            state = capture.result.value(field) if capture else None
            if type(state) is bool:
                self.update(cid, f'{label} is reported {"enabled" if state else "disabled"}. Its business need is undetermined.',
                            (capture,))

    def line_timers(self):
        summary = self.capture('show line', witness=True)
        inventory = summary.result.value('tty_inventory') if summary else None
        try:
            spans = [(identity(line['name']), line) for line in
                     self.facts.value(('system', 'management', 'lines')) or ()]
        except ValueError:
            return
        if (summary and inventory and summary.qualified_completeness == 'complete'
                and all(row.line_type != 'AUX' for row in inventory)
                and all(span.kind != 'aux' for span, _ in spans)
                and not any(not value for family, value in self.facts.coverage.items() if family.startswith('line_aux'))):
            self.update('1.2.3', 'The qualified complete line inventory contains no AUX line.',
                        (summary,), status=Status.NOT_APPLICABLE)
        for cid, (line_type, namespace) in TIMERS.items():
            family = f'line_{namespace}_timeout'
            if any(state is False and (key.startswith(family) or key.startswith('line_absolute_timeout'))
                   for key, state in self.facts.coverage.items()):
                continue
            if not inventory:
                self.need(cid, 'show line', 'tty_inventory')
                continue
            rows = [row for row in inventory if row.line_type == line_type
                    and (namespace != 'con' or row.relative_id in (None, 0))]
            if namespace == 'con' and len(rows) != 1:
                continue
            complete = summary.qualified_completeness == 'complete'
            relative = {row.relative_id for row in rows if row.relative_id is not None}
            # A sole console can be mapped to relative console 0 by type only
            # when a fully qualified inventory rules out another console.
            singleton_console = namespace == 'con' and complete and sum(
                row.line_type == 'CTY' for row in inventory) == 1
            if singleton_console:
                relative.add(0)
            absolute = {row.absolute_id for row in rows}
            # Every relevant configured segment must map without guessing.
            unbound = False
            for span, line in spans:
                if (span.kind == namespace and (namespace == 'aux' or line.get('idle_timeout_seconds') is not None)
                        and sum(span.first <= n <= span.last for n in relative) != span.last - span.first + 1):
                    unbound = True
                if span.kind == 'absolute' and line.get('idle_timeout_seconds') is not None and any(
                        span.first <= row.absolute_id <= span.last for row in rows):
                    if sum(span.first <= n <= span.last for n in absolute) != span.last - span.first + 1:
                        unbound = True
            if not rows and complete and namespace == 'aux' and not unbound:
                self.update(cid, 'The qualified complete line inventory contains no AUX line.', (summary,),
                            status=Status.NOT_APPLICABLE)
            timeouts = []
            sources = [summary]
            invalid = False
            for row in rows:
                detail = self.capture('show line', (str(row.absolute_id),))
                seconds = detail.result.value('idle_exec_seconds') if detail else None
                if detail and (detail.result.value('line_identity') != row.absolute_id
                               or detail.result.value('line_type') not in (None, row.line_type)):
                    self.update(cid, 'The line detail and inventory refer to different identities or line types.',
                                (summary, detail), conflict=True)
                    invalid = True
                    continue
                matches = [line for span, line in spans if
                           span.kind == 'absolute' and span.first <= row.absolute_id <= span.last or
                           span.kind == namespace and (
                               row.relative_id is not None and span.first <= row.relative_id <= span.last
                               or singleton_console and span.first == span.last == 0)]
                configured = [line['idle_timeout_seconds'] for line in matches if line.get('idle_timeout_seconds') is not None]
                if len(set(configured)) > 1 or (seconds is not None and configured and seconds not in configured):
                    if detail:
                        self.update(cid, 'Configured and observed timeouts differ for a mapped management line.',
                                    (summary, detail), conflict=True)
                    invalid = True
                    continue
                if type(seconds) is int:
                    timeouts.append(seconds)
                    sources.append(detail)
                elif not unbound:
                    self.need(cid, 'show line', 'idle_exec_seconds', arguments=(str(row.absolute_id),))
            if invalid or unbound:
                continue
            if any(not 1 <= value <= 600 for value in timeouts):
                self.update(cid, 'A qualified line has an idle EXEC timeout outside 1–600 seconds.',
                            sources, status=Status.FAIL)
            elif complete and rows and len(timeouts) == len(rows):
                self.update(cid, 'All relevant lines in the qualified inventory have an idle EXEC timeout of 1–600 seconds.',
                            sources, status=Status.PASS)

    def http(self):
        general, secure = self.capture(HTTP_SHOW), self.capture(HTTPS_SHOW)
        http = general.result.value('http_enabled') if general else None
        general_https = general.result.value('https_enabled') if general else None
        specific_https = secure.result.value('https_enabled') if secure else None
        https = specific_https if specific_https is not None else general_https
        https_capture = secure if specific_https is not None else general
        state_sources = tuple(c for c in (general, https_capture) if c)
        for cid in HTTP_IDS + ('1.3.4',):
            if type(general_https) is bool and type(specific_https) is bool and general_https != specific_https:
                self.update(cid, 'The two HTTPS observations report different states.', (general, secure), conflict=True)
                continue
            left = self.scalar_conflict(cid, general, http, HTTP + ('enabled',), 'xe17_http_server')
            right = self.scalar_conflict(cid, https_capture, https, HTTPS + ('enabled',), 'xe17_http_secure_server')
            if left or right or cid not in HTTP_IDS or not self.facts.no_gap('xe17_http_server', 'xe17_http_secure_server'):
                continue
            if http is https is False:
                if general_https is False:
                    self.update(cid, 'One qualified live observation reports HTTP and HTTPS both disabled.',
                                (general,), status=Status.PASS)
                else:
                    self.update(cid, 'HTTP and HTTPS are reported disabled in separate captures. '
                                'Concurrent service state remains undetermined.', state_sources)
                continue
            if http is not True and https is not True:
                if http is None:
                    self.need(cid, HTTP_SHOW, 'http_enabled', 'https_enabled')
                if general and https is None:
                    self.need(cid, HTTPS_SHOW, 'https_enabled')
                continue
            field, prop, family = {
                '1.1.5': ('http_auth_method', 'authentication', 'xe17_http_authentication'),
                '1.2.9': ('http_max_connections', 'max_connections', 'xe17_http_max_connections'),
                '1.2.10': ('http_idle_seconds', 'timeout_idle_seconds', 'xe17_http_timeout_policy'),
            }[cid]
            if not self.facts.no_gap(family):
                continue
            observed = general.result.value(field) if general else None
            if self.scalar_conflict(cid, general, observed, HTTP + (prop,), family):
                continue
            if observed is None:
                self.need(cid, HTTP_SHOW, field)
            elif http is not True and general_https is not True:
                self.update(cid, 'The parameter and HTTPS enablement are reported in separate captures. '
                            'Concurrent service state remains undetermined.', state_sources)
            elif cid == '1.1.5':
                if observed == 'enable':
                    self.update(cid, 'The active HTTP service uses shared enable-password authentication.',
                                state_sources, status=Status.FAIL)
                elif observed == 'aaa' and self.facts.value(HTTP + ('authentication',)) == 'aaa':
                    from audit.cis_xe17 import _aaa_assessor
                    decision = http_auth(self.facts, _aaa_assessor(self.document), service_observed=True)
                    if decision.status in ('PASS', 'FAIL'):
                        self.update(cid, decision.reason, state_sources, status=Status(decision.status))
                elif observed == 'local':
                    self.blockers[cid] = 'NORMATIVE_AMBIGUITY'
            elif type(observed) is int and observed > 0:
                limit = 2 if cid == '1.2.9' else 600
                self.update(cid, f'The qualified observed HTTP setting was compared with the CIS maximum of {limit}.',
                            state_sources, status=Status.PASS if observed <= limit else Status.FAIL)

    def logging(self):
        capture = self.capture('show logging', witness=True)
        for cid, prefix, level in (('2.2.3', 'console', 2), ('2.2.5', 'trap', 6)):
            family = f'logging_{prefix}_effective'
            if not self.facts.no_gap(family):
                continue
            enabled = capture.result.value(f'{prefix}_enabled') if capture else None
            severity = capture.result.value(f'{prefix}_severity') if capture else None
            globally_enabled = capture.result.value('logging_enabled') if capture else None
            if self.scalar_conflict(cid, capture, globally_enabled, LOG + ('enabled',), 'logging_enabled_effective'):
                continue
            if prefix == 'console' and self.scalar_conflict(cid, capture, enabled,
                    LOG + ('console_logging',), family):
                continue
            if self.scalar_conflict(cid, capture, severity, LOG + (f'{prefix}_severity',), family, convert=_severity):
                continue
            configured = _severity(self.facts.value(LOG + (f'{prefix}_severity',))) if self.facts.observed(family) else None
            if prefix == 'trap' and 7 in (severity, configured):
                self.blockers[cid] = 'NORMATIVE_AMBIGUITY'
                continue
            if enabled is False or globally_enabled is False:
                # A configured severity is not an enabled logging service.
                if configured is not None:
                    self.update(cid, 'A configured logging level conflicts with disabled logging for this target.',
                                (capture,), conflict=True)
                else:
                    self.update(cid, 'The required logging target is explicitly disabled.', (capture,), status=Status.FAIL)
            elif enabled is True and type(severity) is int:
                self.update(cid, f'The observed logging level was compared with {SEVERITIES[level]}.',
                            (capture,), status=Status.PASS if severity == level else Status.FAIL)
            else:
                self.need(cid, 'show logging', 'logging_enabled', f'{prefix}_enabled', f'{prefix}_severity')

    def ntp(self):
        if not self.facts.observed('ntp_servers'):
            return
        local = {entry['address'] for interface in self.facts.value(('interfaces',)) or ()
                 for family in ('ipv4', 'ipv6') for entry in (interface.get(family) or {}).get('addresses') or ()}
        servers = set()
        for server in self.facts.value(('system', 'ntp', 'servers')) or ():
            if server.get('association_type') != 'server' or server.get('network_instance'):
                continue
            try:
                address = ip_address(server['address'])
            except ValueError:
                continue
            if str(address) not in local and not address.is_loopback and not address.is_unspecified:
                servers.add(str(address))
        if not servers:
            return
        capture = self.capture('show ntp associations')
        if not capture:
            self.need('2.3.2', 'show ntp associations', 'ntp_associations')
        elif any(row.configured and row.reach > 0 and row.address in servers
                 for row in capture.result.value('ntp_associations') or ()):
            self.update('2.3.2', 'A configured non-loopback NTP server has a reachable local association. '
                        'Authentication was not evaluated.', (capture,), status=Status.PASS)

    def evaluate(self):
        self.blockers['2.2.1'] = 'NORMATIVE_AMBIGUITY'
        for resolve in (self.ssh, self.snmp, self.line_timers, self.http, self.logging, self.ntp):
            resolve()
        findings = [f.model_copy(update=self.patches[f.check_id.removeprefix('CIS-')])
                    if f.check_id.removeprefix('CIS-') in self.patches else f for f in self.report.findings]
        counts = {status.value: sum(f.status == status for f in findings) for status in Status}
        report = self.report.model_copy(update={'findings': findings, 'counts': counts})
        return report, evidence_needs(report, self.gaps, self.blockers, self.platform, self.supplied)


def resolve(document, report, configuration, transaction=None):
    """The worker builds the transaction itself and never accepts imported facts."""
    if (type(report) is not AuditReport or report.profile.get('benchmark_id') != BENCHMARK_ID
            or not isinstance(configuration, ConfigurationEvidence)
            or configuration.declared_os_family != 'iosxe'
            or configuration.configuration_source != 'running_config_all'
            or not configuration.valid_for(document, operation_id=configuration.operation_id)):
        raise ValueError('Unqualified XE17 operation')
    bundle = None
    if transaction is not None:
        from show_parsers.transaction import OperationalTransaction
        if type(transaction) is not OperationalTransaction:
            raise ValueError('Invalid XE17 observation transaction')
        bundle = transaction.project(document, configuration.operation_id)
    state = XE17Resolution(document, report, configuration, bundle.captures if bundle else ())
    result, needs = state.evaluate()
    if bundle is None:
        return result, None, needs
    notice = ('Manual observation origin and freshness remain unverified. Capture times need not coincide; '
              'version qualifies platform and hostname, not the observation date.')
    if state.platform != 'qualified' and bundle.captures:
        notice += ' Observations were not used because platform and hostname could not be qualified together.'
    result = result.model_copy(update={
        'compliance_notice': result.compliance_notice + ' ' + notice,
        'scope': result.scope.model_copy(update={'scope_id': XE17_ENRICHED_SCOPE_ID}),
    })
    return result, bundle.model_copy(update={'needs': needs}), needs
