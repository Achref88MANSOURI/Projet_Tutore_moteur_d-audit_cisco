"""Resolve XE assertions from sealed configuration and command-specific observations."""
from collections import Counter, defaultdict
from ipaddress import ip_address
import re

from audit.catalog.xe17_loader import BENCHMARK_ID, XE17_ENRICHED_SCOPE_ID
from audit.configuration_facts import ConfigurationEvidence
from audit.models import AuditReport, AuditStatus as Status, TechnicalResult
from audit.rules.xe17 import (
    HTTP, HTTPS, HTTP_LOCAL_REVIEW, LOG, SNMP, SNMP_HOSTS, SSH, Facts, http_auth, http_state, snmp_agent_setting,
    snmp_notification_hosts, snmp_notification_types, timeout_compliance,
)
from audit.rules.xe17_configured import ntp_server_targets, snmpv3_group_absence, vty_bindings, vty_ipv6_observation
from normalizer.common.line_intervals import identity
from schemas.operational_evidence_v1 import CommandTarget
from show_parsers.snmp import privacy, pseudonym
from show_parsers.xe17_needs import evidence_needs

SEVERITIES = ('emergencies', 'alerts', 'critical', 'errors', 'warnings', 'notifications', 'informational', 'debugging')
AGENT = 'show snmp'
COMMUNITIES = 'show snmp community'
GROUPS = 'show snmp group'
HOSTS = 'show snmp host'
WEBAUTH = 'show ip admission status banners'
SSH_SHOW = 'show ip ssh'
RSA_SHOW = 'show crypto key mypubkey rsa'
HTTP_SHOW = 'show ip http server status'
HTTPS_SHOW = 'show ip http server secure status'
HTTP_IDS = ('1.1.5', '1.2.9', '1.2.10')
TIMERS = {'1.2.6': ('AUX', 'aux'), '1.2.7': ('CTY', 'con'), '1.2.8': ('VTY', 'vty')}
FIELD_WITNESSES = frozenset({SSH_SHOW, RSA_SHOW, COMMUNITIES, GROUPS, HOSTS, WEBAUTH,
                             'show snmp user', 'show logging', 'show line'})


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

    def need(self, cid, command, *fields, arguments=(), inventory=False, hardware=False):
        if cid not in self.findings or self.findings[cid].status != Status.NEEDS_REVIEW or cid in self.blockers:
            return
        target = CommandTarget(command=command, arguments=arguments)
        previous = self.captures.get(target)
        if previous and (previous.identity == 'mismatch' or 'CONFLICTING_OUTPUTS' in previous.diagnostics):
            self.blockers[cid] = 'SOURCE_CONFLICT'
            self.gaps.pop(cid, None)
            return
        if previous and previous.result.status == 'UNSUPPORTED' and not previous.diagnostics:
            if not self.gaps.get(cid):
                self.blockers[cid] = 'UNSUPPORTED_FORMAT'
            return
        condition = 'hardware_inventory_required' if hardware else None
        if previous and _usable(previous, witness=command in FIELD_WITNESSES):
            missing = tuple(field for field in fields if previous.result.value(field) is None)
            if self.platform == 'missing' and not missing:
                self.gaps[cid].append((CommandTarget(command='show version'), ('os_family', 'version', 'hostname'), None))
            if inventory and previous.qualified_completeness != 'complete':
                condition = ('qualify_existing_inventory' if previous.result.exhaustive and not missing
                             else 'complete_inventory_required')
            elif not missing:
                return
            else:
                fields = missing
        elif inventory and not hardware:
            condition = 'complete_inventory_required'
        self.gaps[cid].append((target, fields, condition))

    def update(self, cid, text, captures, *, status=None, conflict=False, technical_scope=None,
               limitations=(), technical_applicability=None, review_reason=None, review_applicability=None):
        finding = self.findings.get(cid)
        if not finding or not self.version:
            return
        patch = self.patches.get(cid, {})
        previous_result = patch.get('technical_result', finding.technical_result)
        if conflict:
            self.blockers[cid] = 'SOURCE_CONFLICT'
            self.gaps.pop(cid, None)
        elif cid in self.blockers:
            return
        elif finding.status != Status.NEEDS_REVIEW:
            return
        earlier = patch.get('operational_sources', ())
        changes = {'operational_sources': tuple(dict.fromkeys(
            (self.version.capture_id, *earlier, *(capture.capture_id for capture in captures))))}
        if conflict:
            changes.update(status=Status.NEEDS_REVIEW, review_reason='SOURCE_CONFLICT',
                           applicability='APPLICABLE' if finding.applicability == 'APPLICABLE' else 'APPLICABILITY_UNKNOWN',
                           reason=patch['reason'] if patch.get('review_reason') == 'SOURCE_CONFLICT' else
                           'Unresolved conflict between qualified sources. ' + text + ' ' + finding.reason)
        elif finding.execution_status == 'MANUAL':
            if previous_result and previous_result.status == Status.FAIL and status != Status.FAIL:
                return
            if previous_result and previous_result.status == Status.FAIL and previous_result.reason != text:
                text = previous_result.reason + ' ' + text
            changes['technical_observation'] = text[:500]
        elif status is not None:
            changes.update(status=status, applicability='APPLICABLE' if status != Status.NOT_APPLICABLE else 'NOT_APPLICABLE',
                           reason=text, review_reason=None)
        elif review_reason:
            changes.update(reason=text, review_reason=review_reason,
                           applicability=review_applicability or finding.applicability)
        else:
            changes['technical_observation'] = text
        if finding.execution_status == 'MANUAL' and (technical_scope or conflict and previous_result):
            if conflict and previous_result:
                if patch.get('review_reason') == 'SOURCE_CONFLICT':
                    text = previous_result.reason
                else:
                    text += ' Prior technical evidence: ' + previous_result.reason
            result_status = Status.NEEDS_REVIEW if conflict else status or Status.NEEDS_REVIEW
            applicability = ('NOT_APPLICABLE' if result_status == Status.NOT_APPLICABLE else
                             technical_applicability or (
                                 'APPLICABLE' if result_status != Status.NEEDS_REVIEW
                                 or (previous_result and previous_result.applicability == 'APPLICABLE')
                                 else 'APPLICABILITY_UNKNOWN'))
            prior_limits = previous_result.limitations if previous_result else ()
            result_limits = tuple(dict.fromkeys((*limitations, *prior_limits,
                                                'Official manual assessment requires auditor review.')))
            changes['technical_result'] = TechnicalResult(
                status=result_status, scope=technical_scope or previous_result.scope, applicability=applicability,
                source='combined' if finding.evidence or (previous_result and previous_result.source != 'observation')
                else 'observation', reason=text[:1000], evidence=finding.evidence,
                operational_sources=changes['operational_sources'], limitations=result_limits[:8])
            changes['technical_observation'] = text[:500]
        self.patches[cid] = {**patch, **changes}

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
            if enabled is False:
                self.update(cid, 'SSH is reported disabled. The enabled-service requirement remains to be reviewed.',
                            (capture,))
            elif value is None:
                self.need(cid, SSH_SHOW, 'enabled', field)
            elif field == 'ssh_version' and value in ('1.5', '1.99', '2.0'):
                self.update(cid, 'The active SSH service reports version ' + value + '.', (capture,),
                            status=Status.PASS if value == '2.0' else Status.FAIL,
                            technical_scope='Observed SSH service protocol version',
                            limitations=('The supplied observation has no verified device-side collection timestamp.',))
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
                self.update(cid, 'RSA keys are observed. No qualified selection identifies the key used by SSH.', (rsa,),
                            technical_scope='RSA inventory and selection')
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
                            + inventory + 'Actual use by SSH remains subject to manual review.', (rsa,),
                            status=Status.FAIL if bits < 2048 else None, technical_scope='Modulus of the configured named RSA key',
                            limitations=('The captures do not identify the key used by an SSH session.',))
            else:
                self.update(cid, 'The selected label has an ambiguous use, duplicate identity or unqualified DER size.', (rsa,))
        elif rows and rsa.qualified_completeness == 'complete' and enabled is True:
            self.update(cid, 'The configured selection is missing from the qualified RSA inventory although SSH is active.',
                        (capture, rsa), conflict=True)

    def snmp(self):
        agent_states = [(capture, value) for command in (AGENT, COMMUNITIES)
                        if (capture := self.capture(command))
                        and type(value := capture.result.value('snmp_agent_enabled')) is bool]
        observed_states = {value for _, value in agent_states}
        configured_state = snmp_agent_setting(self.facts)
        state_conflict = (len(observed_states) > 1
                          or configured_state is not None and bool(observed_states - {configured_state}))
        enabled = next(iter(observed_states)) if len(observed_states) == 1 else None
        sources = tuple(capture for capture, _ in agent_states)
        if state_conflict:
            for cid in ('1.5.1', '1.5.7', '1.5.8'):
                self.update(cid, 'The sources disagree on the SNMP agent state.', sources, conflict=True)
        elif type(enabled) is bool:
            self.update('1.5.1', f'SNMP agent is reported {"enabled" if enabled else "disabled"}. Its business need is undetermined.',
                        sources, technical_scope='Observed SNMP agent state',
                        limitations=('A business declaration is needed to assess whether SNMP is required.',),
                        technical_applicability='APPLICABLE')
        else:
            self.need('1.5.1', AGENT, 'snmp_agent_enabled')
        self.snmp_communities()
        if not state_conflict:
            self.snmp_notifications(enabled, sources)

        # A stopped agent does not eliminate a persistent group/user to check.
        may_collect = not state_conflict and enabled is not False and not (
            enabled is None and configured_state is False)
        configured_groups = self.facts.value(SNMP + ('groups',)) or ()
        configured_v3 = any(row.get('version') == 'v3' for row in configured_groups)
        v3_rows = self.snmp_groups(configured_groups, may_collect=may_collect)
        self.snmp_users(may_collect=configured_v3 or bool(self.facts.value(SNMP + ('users',)))
                        or (may_collect and bool(v3_rows)))

    def snmp_communities(self):
        if not self.facts.no_gap('snmp_communities'):
            return
        capture = self.capture(COMMUNITIES, witness=True)
        rows = capture.result.value('communities') if capture else None
        complete = bool(capture and capture.qualified_completeness == 'complete' and capture.result.exhaustive)
        for cid, category, suffix in (('1.5.2', 'private', '152'), ('1.5.3', 'public', '153')):
            if not rows:
                if capture and _usable(capture) and capture.result.value('snmp_agent_enabled') is False:
                    self.update(cid, 'The community command reports the agent disabled. Persistent community '
                                'inventory is still required.', (capture,), review_reason='INVENTORY_INCOMPLETE')
                else:
                    self.need(cid, COMMUNITIES, 'communities', inventory=True)
                continue
            matching = [row for row in rows if row.category == category]
            active = any(row.state == 'active' for row in matching)
            sealed = self.configuration.facts
            configured = getattr(sealed, 'forbidden_' + suffix + '_active')
            removed = getattr(sealed, 'forbidden_' + suffix + '_removed')
            if (active and removed and configured is not True) or (not matching and complete and configured is True):
                self.update(cid, 'SNMP evidence disagrees on the presence of a forbidden community category.',
                            (capture,), conflict=True)
            elif active:
                self.update(cid, 'An active forbidden SNMP community category was observed.', (capture,), status=Status.FAIL)
            elif matching and complete:
                self.update(cid, 'The qualified inventory still lists a forbidden community category with an '
                            'inactive row. Its removal remains uncertain.', (capture,), review_reason='EVIDENCE_INSUFFICIENT')
            elif complete and all(row.state != 'unknown' for row in rows):
                self.update(cid, 'The qualified complete observation contains no community of this category.',
                            (capture,), status=Status.PASS)
            else:
                self.need(cid, COMMUNITIES, 'communities', inventory=True)

    def snmp_notifications(self, enabled, agent_sources):
        controls = (('1.5.7', snmp_notification_hosts), ('1.5.8', snmp_notification_types))
        hosts = self.capture(HOSTS, witness=True)
        recipients = (hosts.result.value('hosts') or ()) if hosts else ()
        configured = self.facts.value(SNMP_HOSTS) or ()
        expected = None
        if (hosts and hosts.qualified_completeness == 'complete' and self.facts.complete
                and self.facts.no_gap('snmp_hosts') and not any(row.get('vrf') for row in configured)):
            try:
                expected = {(str(ip_address(row['destination'])), row['type']) for row in configured}
            except ValueError:
                pass  # The format has no name resolution or VRF identity.
        if expected is not None and expected != {(row.destination, row.notification_mode) for row in recipients}:
            for cid, _ in controls:
                self.update(cid, 'The configured and observed notification destinations or modes disagree.',
                            (hosts,), conflict=True)
            return

        for cid, assess in controls:
            sources = agent_sources
            if recipients and (cid == '1.5.7' or enabled is False and not configured):
                sources = (*sources, hosts)
            decision = assess(self.facts, agent_enabled=enabled, observed_hosts=recipients)
            if sources:
                text = decision.reason
                if cid == '1.5.7' and recipients:
                    text += f' The device display contains {len(recipients)} destination row(s).'
                self.update(cid, text, sources,
                            status=Status(decision.status) if decision.status != 'NEEDS_REVIEW' else None,
                            review_reason=decision.reason_code, review_applicability=decision.applicability)
            if decision.status == 'NEEDS_REVIEW' and enabled is None and self.facts.complete and self.facts.no_gap(
                    'snmp_activity', 'snmp_hosts', 'snmp_notifications'):
                self.need(cid, AGENT, 'snmp_agent_enabled')
        if self.facts.no_gap('snmp_hosts') and (configured or recipients):
            self.need('1.5.7', HOSTS, 'hosts', inventory=True)

    def snmp_groups(self, configured, *, may_collect):
        cid = '1.5.9'
        groups = self.capture(GROUPS, witness=True)
        rows = (groups.result.value('groups') or ()) if groups else ()
        v3 = [row for row in rows if row.security_model == 'v3']
        if not self.facts.no_gap('snmp_groups'):
            return v3
        known = defaultdict(set)
        for row in configured:
            if row.get('version') == 'v3':
                # The covered configuration syntax declares only the default context.
                known[pseudonym(row['name'])].add(row.get('security_level'))
        if not groups:
            if may_collect or known:
                self.need(cid, GROUPS, 'groups', inventory=True)
            return v3
        finding = self.findings.get(cid)
        default = {row.group_id: row for row in v3 if row.context_known and row.context_id is None}
        complete = (groups.qualified_completeness == 'complete' and groups.result.exhaustive
                    and all(row.security_model != 'unknown' and row.state != 'unknown' for row in rows)
                    and all(row.context_known and row.security_level != 'unknown' for row in v3))
        missing = known.keys() - default.keys()
        conflicts = {key for key, row in default.items() if key in known and row.state == 'active'
                     and row.security_level != 'unknown' and row.security_level not in known[key]}
        weak = {'auth', 'noauth'}
        configured_violation = any(levels <= weak for key, levels in known.items() if key not in conflicts)
        observed_violation = any(
            row.state == 'active' and row.security_level in weak
            and (row.context_id is not None or row.group_id not in conflicts)
            and (row.context_known or row.group_id not in known or known[row.group_id] == {row.security_level})
            for row in v3)
        if conflicts and not (configured_violation or observed_violation):
            self.update(cid, 'The same SNMPv3 group in the default context has conflicting security levels.',
                        (groups,), conflict=True)
        elif finding and finding.status == Status.NOT_APPLICABLE and v3:
            self.update(cid, 'Observed SNMPv3 rows require reconciliation with the qualified persistent configuration.',
                        (groups,), conflict=True)
        elif observed_violation or conflicts and configured_violation:
            text = ('A persistent or active SNMPv3 group is demonstrably configured without privacy.'
                    + (' Other group rows still require reconciliation.' if conflicts or missing else ''))
            if finding and finding.status == Status.FAIL and (conflicts or missing):
                self.patches[cid] = {'technical_observation': text,
                                     'operational_sources': (self.version.capture_id, groups.capture_id)}
            else:
                self.update(cid, text, (groups,), status=Status.FAIL)
        elif complete and missing and finding and finding.status != Status.FAIL:
            self.update(cid, 'A configured default-context group is missing from the qualified complete inventory.',
                        (groups,), conflict=True)
        elif complete and v3 and not missing and self.facts.complete and all(
                row.security_level == 'priv' for row in v3) and all(levels == {'priv'} for levels in known.values()):
            self.update(cid, 'All observed SNMPv3 groups use privacy and all configured groups match by model and context.',
                        (groups,), status=Status.PASS)
        elif complete and not v3 and snmpv3_group_absence(self.facts):
            self.update(cid, 'The qualified configuration and group inventory establish no SNMPv3 target.',
                        (groups,), status=Status.NOT_APPLICABLE)
        elif may_collect or known:
            self.need(cid, GROUPS, 'groups', inventory=True)
            if not self.gaps.get(cid) and finding and finding.status == Status.NEEDS_REVIEW:
                self.blockers.setdefault(cid, 'INVENTORY_INCOMPLETE')
        return v3

    def snmp_users(self, *, may_collect):
        cid, command = '1.5.10', 'show snmp user'
        users = self.capture(command, witness=True)
        if users:
            rows = users.result.value('users') or ()
            aes = sum(row.privacy_protocol in ('AES128', 'AES192', 'AES256') for row in rows)
            local = self.capture('show snmp engineid')
            engine_id = local.result.value('local_engine') if local else None
            remote_engines = defaultdict(set)
            if local:
                for engine in local.result.value('remote_engines') or ():
                    remote_engines[(engine.address, engine.port)].add(engine.engine_id)
            configured = defaultdict(set)
            unmapped = []
            for row in self.facts.value(('system', 'snmp', 'users')) or ():
                if row.get('version') != '3':
                    continue
                engines = (remote_engines[(row['remote_ip'], row.get('remote_port') or 162)]
                           if row.get('remote_ip') else {engine_id} if engine_id else set())
                if len(engines) != 1 or not row.get('group_reference'):
                    unmapped.append(privacy(row.get('privacy_algorithm')))
                    continue
                key = (pseudonym(row['username']), next(iter(engines)), pseudonym(row['group_reference']))
                configured[key].add(privacy(row.get('privacy_algorithm')))
            observed = {(row.user_id, row.engine_id, row.group_id): row for row in rows}
            conflicts = {key for key, row in observed.items() if key in configured and row.state == 'active'
                         and row.privacy_protocol != 'UNKNOWN' and 'UNKNOWN' not in configured[key]
                         and configured[key] != {row.privacy_protocol}} if self.facts.observed('snmp_users') else set()
            weak = sum(1 for key, row in observed.items() if key not in conflicts
                       and row.privacy_protocol in ('DES', '3DES', 'NONE') and row.engine_id
                       and row.group_id and row.state != 'unknown')
            configured_violation = self.facts.observed('snmp_users') and (
                bool({'DES', '3DES'}.intersection(unmapped))
                or any(values <= {'DES', '3DES'} for key, values in configured.items() if key not in conflicts))
            if conflicts and not (configured_violation or weak):
                self.update(cid, 'Qualified configured and observed privacy values differ for the same user, engine and group.',
                            (users, local), conflict=True)
                return
            complete = (users.qualified_completeness == 'complete' and users.result.exhaustive and bool(rows)
                        and all(row.engine_id and row.group_id and row.state != 'unknown'
                                and row.auth_protocol not in ('UNKNOWN', 'NONE')
                                for row in rows))
            missing = configured.keys() - observed.keys()
            configuration_qualified = self.facts.complete and self.facts.no_gap('snmp_users')
            matched = not unmapped and not missing and all(
                values <= {'UNKNOWN', observed[key].privacy_protocol} for key, values in configured.items())
            status = (Status.FAIL if weak or configured_violation and conflicts else Status.PASS
                      if complete and aes == len(rows) and configuration_qualified and matched else None)
            text = f'SNMPv3 inventory contains {aes} row(s) with AES and {weak} with weaker or explicitly absent privacy.'
            if unmapped or missing:
                text += ' The configured user inventory has unmatched identities, groups or engines.'
            if conflicts:
                text += ' Other user rows have conflicting privacy declarations.'
            if configured and local:
                sources = (users, local)
            else:
                sources = (users,)
            self.update(cid, text, sources, status=status, technical_scope='SNMPv3 user privacy and inventory reconciliation',
                        limitations=('All observed engines are retained. Delivery and peer use require separate evidence.',))
            if status is None and may_collect:
                if unmapped:
                    self.need(cid, 'show snmp engineid', 'local_engine', 'remote_engines')
                self.need(cid, command, 'users', inventory=True)
                if complete and (missing or unmapped) and not self.gaps.get(cid):
                    self.blockers[cid] = 'INVENTORY_INCOMPLETE'
        elif may_collect:
            self.need(cid, command, 'users', inventory=True)

    def cdp(self):
        cid = '2.1.2'
        cdp = self.capture('show cdp')
        state = cdp.result.value('cdp_enabled') if cdp else None
        configured = (self.facts.value(('system', 'ip_services', 'cdp_enabled'))
                      if self.facts.observed('cdp_global_effective') else None)
        scope = 'Global CDP service setting'
        limits = ('Business exceptions and interface-level CDP use require separate evidence.',)
        if type(state) is bool:
            conflict = type(configured) is bool and state != configured
            text = ('The explicit global CDP setting and qualified observation disagree.' if conflict else
                    'CDP is observed enabled. The technical deviation is subject to the business exception assessment.' if state
                    else 'CDP is observed disabled globally.')
            self.update(cid, text, (cdp,), status=Status.FAIL if state else Status.PASS, conflict=conflict,
                        technical_scope=scope, limitations=limits, technical_applicability='APPLICABLE')
        elif configured is not False:
            self.need(cid, 'show cdp', 'cdp_enabled')

    def proxy_arp(self):
        cid, command = '3.1.2', 'show ip interface'
        finding = self.findings.get(cid)
        if not finding or not self.facts.no_gap('xe17_interface_inventory', 'xe17_proxy_arp'):
            return
        qualified_settings = self.facts.observed('xe17_proxy_arp')
        rows = self.facts.value(('interfaces',)) or ()
        unresolved, observed, enabled = [], [], []
        configured_enabled = False
        targets = []
        for row in rows:
            # CommandTarget rejects arbitrary CLI tokens or arguments.
            name = ''.join(row['name'].split())
            try:
                targets.append(CommandTarget(command=command, arguments=(name,)))
            except ValueError:
                targets.append(None)
        target_counts = Counter(targets)
        for row, target in zip(rows, targets):
            # A capture cannot identify one row when configuration names share a target.
            if target is None or target_counts[target] > 1:
                unresolved.append(None)
                continue
            capture = self.capture(command, target.arguments)
            value = capture.result.value('proxy_arp') if capture else None
            configured = row.get('proxy_arp') if qualified_settings else None
            if type(value) is bool:
                if type(configured) is bool and configured != value:
                    self.update(cid, 'The configuration and the interface observation disagree on Proxy ARP.',
                                (capture,), conflict=True)
                    return
                observed.append(capture)
                if value:
                    enabled.append(capture)
            if configured is True:
                configured_enabled = True
            if value is None and configured is None:
                ipv4 = row.get('ipv4') or {}
                unresolved.append(target if ipv4.get('addresses') or ipv4.get('assignment_method') else None)
        scope = 'IPv4 Proxy ARP settings by interface'
        if enabled:
            self.update(cid, 'A qualified interface observation explicitly shows Proxy ARP enabled.',
                        (enabled[0],), status=Status.FAIL, technical_scope=scope)
        elif configured_enabled:
            return
        elif observed and not unresolved and self.facts.complete:
            self.update(cid, 'Every interface in the qualified configuration inventory has a configuration or observation showing Proxy ARP disabled.',
                        tuple(observed), status=Status.PASS, technical_scope=scope,
                        limitations=('The interface inventory is based on the supplied configuration.',))
        elif observed:
            self.update(cid, 'Observed interfaces have Proxy ARP disabled. Some targets remain unqualified.',
                        tuple(observed), technical_scope=scope)
        if not enabled and self.facts.complete:
            for target in unresolved:
                if target is not None:
                    self.need(cid, command, 'interface_identity', 'proxy_arp', arguments=target.arguments)

    def _line_value(self, spans, row, namespace, relative, field, suffix):
        values = set()
        for span, entry in spans:
            number = row.absolute_id if span.kind == 'absolute' else relative if span.kind == namespace else None
            if number is not None and span.first <= number <= span.last and entry.get(field) is not None:
                if self.facts.observed(f'line_{span.kind}_{suffix}_subject:{entry["name"]}'):
                    values.add(entry[field])
        return values

    def line_timers(self):
        summary = self.capture('show line', witness=True)
        inventory = summary.result.value('tty_inventory') if summary else None
        spans = [(identity(line['name']), line) for line in self.facts.value(('system', 'management', 'lines')) or ()]
        complete = bool(inventory and summary.qualified_completeness == 'complete')
        if complete and '1.2.5' in self.findings:
            decision = vty_bindings(self.facts, inventory=inventory)
            original = self.findings['1.2.5'].status
            if decision.reason_code == 'SOURCE_CONFLICT' or (original == Status.PASS and decision.status == 'FAIL'):
                self.update('1.2.5', decision.reason, (summary,), conflict=True)
            elif decision.status in ('PASS', 'FAIL'):
                self.update('1.2.5', decision.reason, (summary,), status=Status(decision.status))
            ipv6 = vty_ipv6_observation(self.facts, inventory=inventory)
            if ipv6 and '1.2.5' in self.patches:
                self.patches['1.2.5']['technical_observation'] = ipv6
        elif self.facts.complete and self.facts.no_gap('line_absolute_acl_effective') and any(
                span.kind == 'absolute' and row.get('access_classes') for span, row in spans):
            self.need('1.2.5', 'show line', 'tty_inventory', inventory=True)
        properties = {'1.2.3': ('AUX', 'aux', 'exec_disabled', 'exec')}
        properties.update({cid: (kind, ns, 'idle_timeout_seconds', 'timeout') for cid, (kind, ns) in TIMERS.items()})
        details = {c.target.arguments[0]: c for c in self.supplied if c.target.command == 'show line'
                   and c.target.arguments and _usable(c, witness=True) and self.version}
        by_ordinal = {row.absolute_id: row for row in inventory or ()}
        for cid, (line_type, namespace, field, suffix) in properties.items():
            if cid not in self.findings:
                continue
            if not self.facts.no_gap(f'line_{namespace}_{suffix}', f'line_{namespace}_{suffix}_effective',
                                     f'line_absolute_{suffix}_effective'):
                continue
            if not inventory:
                self.need(cid, 'show line', 'tty_inventory', inventory=True, hardware=namespace == 'aux')
                continue
            all_rows = [row for row in inventory if row.line_type == line_type]
            declared = [(span, line) for span, line in spans if span.kind == namespace]
            disagreements = [detail for ordinal, detail in details.items()
                             if ((row := by_ordinal.get(int(ordinal)))
                                 and detail.result.value('line_type') not in (None, row.line_type)
                                 and line_type in (row.line_type, detail.result.value('line_type'))
                                 or row is None and complete and detail.result.value('line_type') == line_type)]
            if disagreements:
                self.update(cid, 'A line detail and the terminal inventory disagree on type or presence.',
                            (summary, *disagreements), conflict=True)
                continue
            if namespace == 'aux' and not all_rows:
                if complete:
                    if declared:
                        self.update(cid, 'Configured AUX lines conflict with a complete inventory containing no AUX.',
                                    (summary,), conflict=True)
                    else:
                        self.update(cid, 'The qualified complete terminal inventory contains no AUX line.',
                                    (summary,), status=Status.NOT_APPLICABLE)
                else:
                    self.need(cid, 'show line', 'tty_inventory', inventory=True, hardware=True)
                continue
            singleton = (namespace in ('con', 'aux') and complete and len(all_rows) == 1
                         and all_rows[0].relative_id is None and all(span.first == span.last == 0 for span, _ in declared))
            rows = [(row, 0 if singleton else row.relative_id) for row in all_rows
                    if namespace == 'vty' or row.relative_id == 0 or singleton]
            if not rows:
                self.need(cid, 'show line', 'tty_inventory', inventory=True, hardware=namespace == 'aux')
                continue
            relatives = {relative for _, relative in rows if relative is not None}
            if (namespace == 'vty' and complete and self.findings[cid].status == Status.PASS
                    and any(relative is not None and not any(span.first <= relative <= span.last for span, _ in declared)
                            for _, relative in rows)):
                self.update(cid, 'The qualified inventory includes VTY lines outside the configured interval coverage.',
                            (summary,), conflict=True)
                continue
            unbound = any(line.get(field) is not None and
                          sum(span.first <= n <= span.last for n in relatives) != span.last - span.first + 1
                          for span, line in declared)
            values, sources = [], [summary]
            for row, relative in rows:
                configured = self._line_value(spans, row, namespace, relative, field, suffix)
                detail = details.get(str(row.absolute_id))
                observed = detail.result.value('idle_exec_seconds') if detail and suffix == 'timeout' else None
                if len(configured) > 1 or observed is not None and configured and observed not in configured:
                    self.update(cid, 'The same terminal line has conflicting configured or observed settings.',
                                (summary, detail) if observed is not None else (summary,), conflict=True)
                    continue
                if unbound:
                    continue
                if observed is not None:
                    values.append(1 <= observed <= 600)
                    sources.append(detail)
                elif configured:
                    value = next(iter(configured))
                    values.append(value if suffix == 'exec' else 1 <= value <= 600)
                elif suffix == 'timeout':
                    self.need(cid, 'show line', 'idle_exec_seconds', arguments=(str(row.absolute_id),))
                elif complete and self.facts.complete:
                    values.append(False)
            if unbound:
                self.need(cid, 'show line', 'tty_inventory', inventory=True, hardware=namespace == 'aux')
            elif False in values:
                self.update(cid, 'A mapped applicable line has a qualified setting outside the CIS requirement.',
                            sources, status=Status.FAIL)
            elif complete and values and len(values) == len(rows):
                self.update(cid, 'All applicable mapped lines have a qualified setting within the CIS requirement.',
                            sources, status=Status.PASS)
            elif values and len(values) == len(rows):
                self.need(cid, 'show line', 'tty_inventory', inventory=True, hardware=namespace == 'aux')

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
            if left or right or not self.facts.no_gap('xe17_http_server', 'xe17_http_secure_server'):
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
                if cid == '1.3.4' and http_state(self.facts)[0] == 'enabled':
                    self.webauth(())
                    continue
                if http is None:
                    self.need(cid, HTTP_SHOW, 'http_enabled', 'https_enabled')
                if general and https is None:
                    self.need(cid, HTTPS_SHOW, 'https_enabled')
                continue
            if cid == '1.3.4':
                self.webauth(state_sources)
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
                    self.update(cid, HTTP_LOCAL_REVIEW, state_sources, review_reason='NORMATIVE_AMBIGUITY',
                                review_applicability='APPLICABLE')
            elif type(observed) is int and observed > 0:
                limit = 2 if cid == '1.2.9' else 600
                self.update(cid, f'The qualified observed HTTP setting was compared with the CIS maximum of {limit}.',
                            state_sources, status=Status.PASS if observed <= limit else Status.FAIL)

    def webauth(self, state_sources):
        if not self.facts.no_gap('xe17_webauth'):
            return
        cid = '1.3.4'
        maps = self.facts.value(HTTP + ('webauth_parameter_maps',)) or ()
        capture = self.capture(WEBAUTH, witness=True)
        observed = capture.result.value('webauth_maps') if capture else None
        if observed:
            present = sum(row.text_present is True for row in observed)
            self.update(cid, f'The banner preview represents {len(observed)} parameter map(s) and {present} with nonempty content. '
                        'Effective association, actual display and the legal notice remain subject to review.',
                        (*state_sources, capture))
        elif any(row.get('banner_kind') == 'file' or row.get('banner_text_present') is None for row in maps):
            self.need(cid, WEBAUTH, 'webauth_maps')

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
        cid = '2.3.2'
        targets, unresolved = ntp_server_targets(self.facts)
        if not self.facts.observed('ntp_servers') or not (targets or unresolved):
            return
        collisions = defaultdict(int)
        unqualified_names = False
        for row in self.facts.value(('system', 'ntp', 'servers')) or ():
            try:
                collisions[str(ip_address(row['address']))] += 1
            except ValueError:
                unqualified_names = True
        matchable = {str(address) for _, vrf, address in targets
                     if vrf is None and collisions[str(address)] == 1 and not unqualified_names}
        finding = self.findings.get(cid)
        if not finding:
            return
        capture = self.capture('show ntp associations')
        matches = [row for row in (capture.result.value('ntp_associations') or ()) if
                   row.configured and row.address in matchable] if capture else []
        note = []
        if matches:
            note.append(f'{len(matches)} association(s) match unique default-scope server addresses. '
                        f'{sum(row.reach > 0 for row in matches)} report nonzero reach. '
                        f'{sum(row.selected for row in matches)} report system-peer selection.')
        if unresolved or len(matchable) != len(targets):
            note.append('Unscoped output cannot qualify VRF associations, shared addresses or DNS names.')
        if matches:
            patch = self.patches.setdefault(cid, {})
            patch['technical_observation'] = (' '.join(note) + ' Synchronization and authentication remain separate.')[:500]
            patch['operational_sources'] = (self.version.capture_id, capture.capture_id)

    def evaluate(self):
        self.blockers['2.2.1'] = 'NORMATIVE_AMBIGUITY'
        for resolve in (self.ssh, self.snmp, self.cdp, self.proxy_arp, self.line_timers, self.http, self.logging, self.ntp):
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
