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
        return review('Direct local HTTP authentication is supported by Cisco; the CIS procedure specifies a default or named AAA login list.',
                      *paths, applicable=True)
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


def archive_logging(f, _=None):
    p=ARCHIVE+('enabled',); setting=ARCHIVE+('enabled_setting',)
    # The benchmark audit filters logging host and expects no result; its
    # remediation enables archive logging. These are different features.
    return review('CIS 2.2.1 audit and remediation are inconsistent. Archive logging is reported as static evidence; a normative decision is deferred.',
                  *((p, setting) if f.observed('xe17_archive_logging') else ()), applicable=True, code='NORMATIVE_AMBIGUITY')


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

EVALUATORS={'http_auth':http_auth,'http_connections':http_connections,'http_idle':http_idle,'webauth':webauth,'ssh_timeout':ssh_timeout,'archive_logging':archive_logging,'login_logging':login_logging}
