"""XE17 predicates. Normalized facts only; no raw configuration or show parsing.

Coverage is a prerequisite to a configured verdict, not an assertion about
actual device state. No absent value is silently replaced with a default.
"""
from dataclasses import dataclass
from enum import StrEnum

HTTP = ('system','management','http')
HTTPS = ('system','management','https')
AAA = ('system','aaa')
SSH = ('system','management','ssh')
ARCHIVE = ('system','config_archive','config_logging')
LOG = ('system','logging')
SNMP = ('system', 'snmp')
SNMP_AGENT = SNMP + ('enabled',)
SNMP_HOSTS = SNMP + ('hosts',)
SNMP_TRAPS = SNMP + ('trap_config',)
SNMP_TYPES = frozenset({'authentication', 'linkup', 'linkdown', 'coldstart', 'warmstart'})
HTTP_LOCAL_REVIEW = ('Cisco supports direct local HTTP authentication. '
                     'The CIS procedure specifies a default or named AAA login list.')

@dataclass(frozen=True)
class Decision:
    status: str
    reason: str
    paths: tuple[tuple[str,...], ...] = ()
    applicability: str = 'APPLICABILITY_UNKNOWN'
    reason_code: str | None = None

@dataclass(frozen=True)
class Facts:
    document: dict
    trusted: bool
    complete: bool
    coverage: dict[str,bool]

    def value(self, path):
        obj = self.document
        for key in path:
            if isinstance(obj, dict):
                if key not in obj: return None
                obj = obj[key]
            elif isinstance(obj, list) and key.isdigit() and int(key) < len(obj):
                obj = obj[int(key)]
            else: return None
        return obj

    def observed(self, *families):
        # Presence in coverage is required for positive configured witnesses.
        return self.trusted and all(self.coverage.get(f) is True for f in families)

    def no_gap(self, *families):
        return self.trusted and all(self.coverage.get(f) is not False for f in families)

    def property_state(self, value, *families, removed=False, default=False):
        """Classify a target after its predicate has excluded alternatives."""
        if not self.trusted:
            return PropertyState.UNKNOWN
        if not self.no_gap(*families):
            return PropertyState.COVERAGE_GAP
        if removed and value is not None:
            return PropertyState.CONFLICT
        if removed and self.observed(*families):
            return PropertyState.REMOVED
        if default:
            return PropertyState.DEFAULT_UNKNOWN
        if value is not None:
            if not self.observed(*families):
                return PropertyState.UNKNOWN
            return PropertyState.DISABLED if value is False else PropertyState.PRESENT
        return PropertyState.ABSENT if self.complete else PropertyState.UNKNOWN


class PropertyState(StrEnum):
    PRESENT = 'present'
    DISABLED = 'disabled'
    REMOVED = 'removed'
    ABSENT = 'qualified_absence'
    UNKNOWN = 'unknown'
    DEFAULT_UNKNOWN = 'default_unknown'
    COVERAGE_GAP = 'coverage_gap'
    CONFLICT = 'conflict'


def review(reason, *paths, applicable=False, code=None):
    return Decision('NEEDS_REVIEW', reason, tuple(paths),
                    'APPLICABLE' if applicable else 'APPLICABILITY_UNKNOWN', code)


def verdict(ok, reason, *paths):
    return Decision('PASS' if ok else 'FAIL', reason, tuple(paths), 'APPLICABLE')


def http_state(f):
    paths = (HTTP+('enabled',), HTTPS+('enabled',))
    values = tuple(f.value(p) for p in paths)
    known = tuple(f.observed(k) for k in ('xe17_http_server','xe17_http_secure_server'))
    if any(v is True and k for v,k in zip(values,known)):
        return 'enabled',paths
    if f.complete and all(v is False and k for v,k in zip(values,known)):
        return 'disabled',paths
    return 'unknown',paths


def web_service(f):
    state, paths = http_state(f)
    if state == 'disabled':
        # Benchmark additional information explicitly treats both services off
        # as satisfying the four HTTP-related controls, not N/A.
        return verdict(True, 'Both HTTP and HTTPS are explicitly disabled in the qualified supplied configuration.', *paths)
    if state != 'enabled':
        return review('HTTP/HTTPS enablement cannot be determined from qualified configuration evidence.', *paths)
    return None


def http_auth(f, assess_aaa=None, *, service_observed=False):
    gate = None if service_observed else web_service(f)
    if gate: return gate
    method_path = HTTP+('authentication',)
    list_path = HTTP+('authentication_method_list',)
    setting = HTTP+('authentication_setting',)
    method = f.value(method_path)
    paths = (method_path, list_path, setting)
    if not f.observed('xe17_http_authentication') or f.value(setting) != 'configured':
        return review('Explicit HTTP authentication is absent or not qualified; effective method requires review.', *paths, applicable=True)
    if method == 'enable':
        return verdict(False, 'Shared enable-password authentication does not establish the local-user or AAA login policy.', *paths)
    if method == 'local':
        return review(HTTP_LOCAL_REVIEW, *paths, applicable=True, code='NORMATIVE_AMBIGUITY')
    if method == 'aaa':
        enabled = AAA+('enabled',)
        if not f.observed('aaa_enabled'):
            return review('AAA enablement is not qualified.', *paths, enabled, applicable=True)
        if f.value(enabled) is False:
            return verdict(False,'HTTP AAA is selected while AAA is explicitly disabled.',*paths,enabled)
        if f.value(enabled) is not True or not f.complete or not f.observed('aaa_login') or not f.no_gap('aaa_members','aaa_servers','local_users'):
            return review('AAA method-list inventory or dependencies are not qualified.',*paths,enabled,applicable=True)
        name = f.value(list_path) or 'default'  # Cisco ip http authentication aaa selects default login list.
        lists = f.value(AAA+('authentication_method_lists',)) or []
        matches = [(i,m) for i,m in enumerate(lists) if m.get('name')==name and m.get('service')=='login' and m.get('privilege_level') is None]
        if len(matches) != 1 or assess_aaa is None:
            return review('A unique effective AAA login method list is not established.',*paths,enabled,applicable=True)
        i,item = matches[0]
        decision = assess_aaa(i,item)
        return Decision(decision.status, decision.reason, paths+(enabled,)+decision.paths, 'APPLICABLE')
    return review('Unqualified HTTP authentication mode.',*paths,applicable=True)


def http_connections(f, _=None):
    gate = web_service(f)
    if gate: return gate
    p=HTTP+('max_connections',); setting=HTTP+('max_connections_setting',)
    v=f.value(p)
    if not f.observed('xe17_http_max_connections') or f.value(setting)!='configured' or type(v) is not int or v<1:
        return review('No qualified positive connection limit is established; do not substitute a platform default.',p,setting,applicable=True)
    # v2.2.2 p.53 Additional Information explicitly says maximum two.
    return verdict(v<=2,'Configured HTTP/HTTPS connection limit is compared with the CIS maximum of 2.',p)


def http_idle(f, _=None):
    gate=web_service(f)
    if gate:return gate
    p=HTTP+('timeout_idle_seconds',); setting=HTTP+('timeout_policy_setting',)
    v=f.value(p)
    if not f.observed('xe17_http_timeout_policy') or f.value(setting)!='configured' or type(v) is not int or v<=0:
        return review('No qualified positive HTTP idle timeout is established.',p,setting,applicable=True)
    return verdict(v<=600,'Configured HTTP idle timeout is compared with the CIS maximum of 600 seconds.',p)


def webauth(f, _=None):
    gate=web_service(f)
    if gate:return gate
    p=HTTP+('webauth_banner_kind',); t=HTTP+('webauth_banner_text_present',)
    maps=HTTP+('webauth_parameter_maps',)
    # Benchmark explicitly references the classic banner. Modern parameter-maps
    # alone do not establish its effective association or legal message.
    kind, modern = f.value(p), f.value(maps)
    state = f.property_state(None if kind == 'removed' else kind, 'xe17_webauth', removed=kind == 'removed')
    if not f.no_gap('xe17_http_server', 'xe17_http_secure_server', 'xe17_webauth'):
        return review('Web services or a banner command have incomplete coverage.', p, t, maps, applicable=True)
    if state == PropertyState.PRESENT and kind == 'text' and f.value(t) is True and not modern:
        return verdict(True,'Nonempty legacy WebAuth banner is explicitly configured; actual display is not asserted.',p,t)
    if f.complete and not modern and (state in (PropertyState.ABSENT, PropertyState.REMOVED)
                                      or state == PropertyState.PRESENT and kind == 'text' and f.value(t) is False):
        return verdict(False,'An enabled web service has no nonempty classic banner in the qualified configuration.',p,t)
    reason = ('The modern parameter-map requires evidence of its effective association and legal notice.' if modern else
              'The classic banner file, default or effective text requires review.')
    return review(reason,p,t,maps,applicable=True, code='EVIDENCE_INSUFFICIENT')


def timeout_compliance(value, *, threshold, maximum=None):
    if type(value) is not int or value < 0 or maximum is not None and value > maximum:
        return None
    return 1 <= value <= threshold


def ssh_timeout(f, _=None):
    p=SSH+('timeout_seconds',); v=f.value(p)
    compliant = timeout_compliance(v, threshold=60, maximum=120) if v != 0 else None
    if not f.observed('ssh_timeout_effective') or compliant is None:
        return review('No qualified nonzero SSH authentication timeout is established.', p, applicable=True)
    return verdict(compliant, 'The configured SSH authentication timeout was compared with the CIS maximum of 60 seconds.', p)


def snmp_agent_setting(f):
    return f.value(SNMP_AGENT) if f.observed('xe17_snmp_agent_switch') else None


def _snmp_agent_state(enabled):
    return 'enabled' if enabled is True else 'disabled' if enabled is False else 'undetermined'


def _snmp_notifications_out_of_scope(f, agent_enabled, hosts, observed_hosts, enabled_types):
    if (agent_enabled is False and f.complete and f.no_gap('snmp_activity', 'snmp_hosts', 'snmp_notifications')
            and not hosts and not observed_hosts and not enabled_types):
        return Decision('NOT_APPLICABLE', 'The observed SNMP agent is disabled. The qualified configuration has no '
                        'notification destinations or enabled generic SNMP notification types. '
                        'Business notification need remains undetermined.', applicability='NOT_APPLICABLE')
    return None


def snmp_notification_hosts(f, _=None, *, agent_enabled=None, observed_hosts=()):
    hosts = f.value(SNMP_HOSTS) or ()
    paths = tuple(SNMP_HOSTS + (str(i), 'type') for i in range(len(hosts)))
    if not f.complete or not f.no_gap('snmp_hosts'):
        return review('Complete configuration coverage is needed to assess SNMP notification destinations.',
                      code='EVIDENCE_INSUFFICIENT')
    out_of_scope = _snmp_notifications_out_of_scope(
        f, agent_enabled, hosts, observed_hosts, f.value(SNMP_TRAPS + ('notification_types',)))
    if out_of_scope:
        return out_of_scope
    traps = sum(row.get('type') == 'traps' for row in hosts)
    return review(f'Operational agent state: {_snmp_agent_state(agent_enabled)}. '
                  f'The qualified configuration declares {traps} trap '
                  f'destination(s) and {len(hosts) - traps} inform destination(s). Notification need and '
                  'destination authorization require business evidence. Delivery remains undetermined.',
                  *paths, code='CONTEXT_REQUIRED')


def snmp_notification_types(f, _=None, *, agent_enabled=None, observed_hosts=()):
    hosts = f.value(SNMP_HOSTS) or ()
    settings = f.value(SNMP_TRAPS) or {}
    enabled = settings.get('notification_types') or ()
    disabled = settings.get('disabled_notification_types') or ()
    paths = tuple(SNMP_TRAPS + (field, str(i)) for field, types in (
        ('notification_types', enabled), ('disabled_notification_types', disabled)) for i in range(len(types)))
    if not f.complete or not f.no_gap('snmp_activity', 'snmp_hosts', 'snmp_notifications'):
        return review('Complete configuration coverage is needed to determine the generic SNMP trap settings.',
                      code='EVIDENCE_INSUFFICIENT')
    out_of_scope = _snmp_notifications_out_of_scope(f, agent_enabled, hosts, observed_hosts, enabled)
    if out_of_scope:
        return out_of_scope
    selected = tuple(SNMP_HOSTS + (str(i), 'notification_types', str(j))
                     for i, row in enumerate(hosts) if row.get('type') == 'traps'
                     for j, token in enumerate(row.get('notification_types') or ()) if token == 'snmp')
    summary = (f'Operational agent state: {_snmp_agent_state(agent_enabled)}. The qualified configuration '
               f'represents {len(enabled)} enabled and {len(disabled)} disabled generic SNMP trap type(s).')
    if agent_enabled is True and selected:
        if not enabled:
            return verdict(False, 'A trap destination explicitly selects SNMP notifications, but no generic SNMP '
                           'trap type is enabled in the qualified configuration. Delivery remains undetermined.',
                           *selected, *paths, SNMP_TRAPS + ('enabled',))
        if set(enabled) < SNMP_TYPES:
            return verdict(True, 'A trap destination explicitly selects SNMP notifications and the qualified '
                           'configuration enables a restricted set of named generic SNMP trap types. '
                           'The approved policy and actual delivery remain undetermined.', *selected, *paths)
        return review(summary + ' The full set can originate from an unrestricted command. '
                      'Explicit selection cannot be established from this configuration.',
                      *selected, *paths, applicable=True, code='EVIDENCE_INSUFFICIENT')
    return review(summary + ' An enabled agent and an explicit generic SNMP trap destination selection '
                  'are needed to establish configured applicability. Business notification need and delivery '
                  'remain undetermined.', *selected, *paths,
                  code='CONTEXT_REQUIRED' if agent_enabled is not None else 'EVIDENCE_INSUFFICIENT')


def archive_logging(f, _=None):
    p, setting = (ARCHIVE + (field,) for field in ('enabled', 'enabled_setting'))
    known = f.observed('xe17_archive_logging')
    enabled = f.value(p)
    if known and type(enabled) is bool and f.value(setting) == 'configured':
        state = f'Configuration change logging under archive log config is explicitly {"enabled" if enabled else "disabled"}.'
    elif known and f.value(setting) == 'reset':
        state = 'The archive configuration logging setting is reset. Its effective default is undetermined.'
    elif f.complete and f.no_gap('xe17_archive_logging'):
        state = 'The qualified configuration establishes no explicit archive configuration logging setting.'
    else:
        state = 'The archive configuration logging setting is undetermined from the supplied evidence.'
    return review(state + ' CIS 2.2.1 filters Syslog destinations (logging host) in the audit and configures '
                  'archive change logging in the remediation. An approved interpretation is required.',
                  *((p, setting) if known else ()), applicable=True, code='NORMATIVE_AMBIGUITY')


def login_logging(f, _=None):
    paths=(LOG+('login_success_logging',),LOG+('login_failure_logging',))
    keys=('xe17_login_on-success','xe17_login_on-failure')
    known=[f.observed(k) for k in keys]
    values=[f.value(p) for p in paths]
    if any(k and v is False for k,v in zip(known,values)):
        return verdict(False,'At least one login event category is explicitly disabled.',*paths)
    if all(known) and all(v is True for v in values):
        # Frequency zero or unexpected sampling policy needs interpretation;
        # CIS does not define a universal every-N threshold.
        if f.value(LOG+('login_success_logging_every',)) == 0:
            return review('Success logging frequency is explicitly zero; its effective semantics are not qualified.',*paths,applicable=True)
        return verdict(True,'Success and failure login logging are both explicitly configured.',*paths)
    return review('Both login logging categories must be established; missing values are not inferred.',*paths,applicable=True)

EVALUATORS={'http_auth':http_auth,'http_connections':http_connections,'http_idle':http_idle,'webauth':webauth,'ssh_timeout':ssh_timeout,'archive_logging':archive_logging,'login_logging':login_logging,
            'snmp_notification_hosts': snmp_notification_hosts, 'snmp_notification_types': snmp_notification_types}
