"""Offline Huawei V1 audit. The public operation starts from a local raw capture."""
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
from typing import Literal

from pydantic import JsonValue

from ..models import Model
from ..normalize import normalize_huawei
from ..parser import parse_huawei
from ..privacy import Credentials
from ..v1_facts import FactIndex, Unresolved
from .catalogue import BENCHMARK_ID, load_catalogue
from .policy import policies_for
from .qualification import qualify
from .rules import IMPLEMENTED, Excluded, core_targets, observe, policy_inventory

Verdict = Literal['PASS', 'FAIL', 'NOT_APPLICABLE', 'NOT_VERIFIABLE']
VERDICTS = ('PASS', 'FAIL', 'NOT_APPLICABLE', 'NOT_VERIFIABLE')
REASONS = {
    'EXPECTED_VALUE_MET': 'La valeur observée répond à la comparaison du catalogue.',
    'EXPECTED_VALUE_NOT_MET': 'La valeur observée échoue à la comparaison du catalogue.',
    'PLATFORM_OR_RELEASE_UNQUALIFIED': 'Le modèle ou la release de la cible reste à qualifier.',
    'CAPTURE_SOURCE_OR_COMPLETENESS_UNPROVEN': 'La source ou la complétude de la capture reste à établir.',
    'CAPTURE_CONTAINS_UNQUALIFIED_LINES': 'La capture contient des lignes ou marqueurs dont la portée reste indéterminée.',
    'INHERITANCE_UNRESOLVED': 'Un groupe de configuration ou un héritage reste à résoudre.',
    'DEVICE_ID_UNRESOLVED': 'Le sysname nécessaire au rapprochement de politique reste à établir.',
    'POLICY_MISSING_OR_INVALID': 'Le profil local ou un paramètre requis manque ou ne respecte pas son schéma.',
    'POLICY_TARGET_MISSING': 'Le profil ne fournit aucune cible pour cet équipement et ce contrôle.',
    'OBSERVED_TARGET_POLICY_MISSING': 'Un objet observé dans le périmètre ne possède aucune ligne de politique.',
    'POLICY_DUPLICATE_TARGET': 'Plusieurs lignes de politique désignent la même cible.',
    'POLICY_EXCLUDED': 'Le profil local atteste une dérogation approuvée pour cette cible.',
    'QUALIFIED_INVENTORY_EMPTY': 'L’inventaire qualifié ne contient aucun objet concerné.',
    'DAD_RECOVERY_EXPLICITLY_DISABLED': 'La reprise automatique après conflit DAD est explicitement désactivée.',
    'DECLARATION_MISSING_OR_AMBIGUOUS': 'Il manque une déclaration unique pour résoudre la valeur.',
    'DECLARATION_FIELD_MISSING': 'La déclaration ne fournit pas le champ requis.',
    'DECLARATION_UNRESOLVED': 'Une déclaration requise est conflictuelle ou non qualifiée.',
    'ACL_EMPTY_AMBIGUOUS_OR_UNSUPPORTED': 'La définition ACL est vide, ambiguë ou comporte une forme non couverte.',
    'APPLICABILITY_UNRESOLVED': 'L’applicabilité à cette cible reste à confirmer.',
}


class ObjectResult(Model):
    object: dict[str, JsonValue]
    status: Verdict
    reason: str
    qualification_reasons: tuple[str, ...] = ()
    explanation: str = ''
    observed: JsonValue = None
    expected: JsonValue = None
    lines: tuple[int, ...] = ()
    policy_source: str | None = None


class Finding(Model):
    check_id: str
    title: str
    domain: str
    security_plane: str
    priority: Literal['P1', 'P2']
    core_classification: Literal['CORE-A', 'CORE-B']
    status: Verdict
    reason: str
    requirement: str
    expected_comparison: dict[str, JsonValue]
    applicability: Literal['APPLICABLE', 'NOT_APPLICABLE', 'APPLICABILITY_UNKNOWN']
    applicability_conditions: dict[str, JsonValue]
    references: list[dict[str, JsonValue]]
    recommendation: JsonValue
    remediation_precautions: JsonValue
    limitations: tuple[str, ...]
    evaluation_unit: str
    aggregation_logic: JsonValue
    objects: list[ObjectResult]
    evidence: list[dict[str, JsonValue]]


class Report(Model):
    engine_version: Literal['1.0.0'] = '1.0.0'
    profile: dict[str, str]
    source: dict[str, JsonValue]
    counts: dict[str, int]
    findings: list[Finding]


@dataclass(frozen=True)
class AuditOperation:
    normalized: dict
    audit: Report


def compare(control, value, expected):
    allowed = control['parameters_to_extract']['recognized_values_or_witnesses']
    operator = control['expected_values']['operator']
    if allowed and operator == 'subset' and (not value or not set(value) <= set(allowed)):
        raise Unresolved('OBSERVED_ALGORITHM_OUTSIDE_DOMAIN')
    if allowed and operator != 'subset' and value not in allowed:
        raise Unresolved('OBSERVED_VALUE_OUTSIDE_DOMAIN')
    if operator in ('positive_le', 'ge'):
        if type(value) is not int or value < 0 or (value == 0 and control['control_id'] != 'MP-07'):
            raise Unresolved('OBSERVED_NUMERIC_VALUE_UNQUALIFIED')
        if control['control_id'] == 'DP-15' and not 5 <= value <= 120:
            raise Unresolved('OBSERVED_VALUE_OUTSIDE_DOMAIN')
        return 0 < value <= expected if operator == 'positive_le' else value >= expected
    if operator == 'eq':
        return type(value) is type(expected) and value == expected
    if operator == 'in':
        return value in expected
    if operator == 'subset':
        return bool(value) and set(value) <= set(expected)
    if operator == 'intersects':
        if not value:
            raise Unresolved('COLLECTOR_INVENTORY_EMPTY')
        return bool(set(value) & set(expected))
    if operator == 'outside':
        return ip_address(value) not in ip_network(expected)
    raise ValueError('HUAWEI_UNKNOWN_COMPARISON')


def qualified_capture(configuration):
    return next(iter(qualify(configuration).reasons), None)


def assess_object(index, control, target, params, state, origin):
    index.lines.clear()
    value, expected = None, None
    try:
        if state == 'POLICY_EXCLUDED':
            raise Excluded(state)
        if state:
            raise Unresolved(state)
        operand = control['expected_values']['operand']
        expected = params[operand[1:]] if control['expected_values']['source'] == 'policy' else operand
        value = observe(index, control['control_id'], target, params)
        status = 'PASS' if compare(control, value, expected) else 'FAIL'
        reason = 'EXPECTED_VALUE_MET' if status == 'PASS' else 'EXPECTED_VALUE_NOT_MET'
    except Unresolved as exc:
        status, reason = 'NOT_VERIFIABLE', str(exc)
    except Excluded as exc:
        status, reason = 'NOT_APPLICABLE', str(exc)
    return ObjectResult(object=target, status=status, reason=reason, observed=value,
                        expected=expected, lines=tuple(sorted(index.lines)), policy_source=origin)


def evaluate_control(index, control, schema, device, profile, gate):
    check = control['control_id']
    if gate:
        return [ObjectResult(object={}, status='NOT_VERIFIABLE', reason=gate)]
    try:
        index.lines.clear()
        if check == 'DP-19' and (disabled := index.find('v1_dad_off', ())):
            index.one(disabled)
            return [ObjectResult(object={'device_id': device}, status='NOT_APPLICABLE',
                                 reason='DAD_RECOVERY_EXPLICITLY_DISABLED', lines=tuple(sorted(index.lines)))]
        if schema:
            rows = policies_for(profile, device, control, schema)
        else:
            targets = core_targets(index, check, device)
            if not targets:
                return [ObjectResult(object={}, status='NOT_APPLICABLE', reason='QUALIFIED_INVENTORY_EMPTY')]
            rows = [(target, {}, None, None) for target in targets]
        results = [assess_object(index, control, *row) for row in rows]
        covered = {frozenset(r.object.items()) for r in results}
        missing = {}
        for target, fact in policy_inventory(index, check, device):
            identity = frozenset(target.items())
            if identity not in covered:
                missing.setdefault(identity, set()).update(fact.lines)
        for identity, lines in missing.items():
            results.append(ObjectResult(object=dict(sorted(identity)), status='NOT_VERIFIABLE',
                                        reason='OBSERVED_TARGET_POLICY_MISSING', lines=tuple(sorted(lines))))
        return results
    except Unresolved as exc:
        return [ObjectResult(object={}, status='NOT_VERIFIABLE', reason=str(exc),
                             lines=tuple(sorted(index.lines)))]


def aggregate_statuses(statuses):
    return next((value for value in ('FAIL', 'NOT_VERIFIABLE', 'PASS', 'NOT_APPLICABLE')
                 if value in statuses), 'NOT_VERIFIABLE')


def _evaluate(configuration, profile, credentials):
    controls, schemas, _ = load_catalogue()
    if set(IMPLEMENTED) != {c['control_id'] for c in controls}:
        raise ValueError('HUAWEI_RULE_REGISTRY_MISMATCH')
    index = FactIndex(configuration)
    qualification = qualify(configuration)
    device = None
    try:
        device = index.get('hostname', ())
    except Unresolved:
        pass
    findings = []
    counts = dict.fromkeys(VERDICTS, 0)
    for control in controls:
        check = control['control_id']
        schema = schemas.get(check)
        reasons, lines = qualification.for_control(control)
        if schema and device is None and check != 'DP-19':
            reasons += ('DEVICE_ID_UNRESOLVED',)
        if reasons:
            if schema and (not isinstance(profile, dict) or profile.get('profile_version') != '1.0'):
                reasons += ('POLICY_MISSING_OR_INVALID',)
            objects = [ObjectResult(object={}, status='NOT_VERIFIABLE', reason=reasons[0],
                                    qualification_reasons=reasons, lines=lines)]
        else:
            objects = evaluate_control(index, control, schema, device, profile, None)
        for i, obj in enumerate(objects):
            update = {'explanation': REASONS.get(obj.reason, obj.reason.replace('_', ' ').capitalize())}
            if credentials.matches(obj.object):
                update['object'] = {key: '[masqué]' if credentials.matches(value) else value
                                    for key, value in obj.object.items()}
            for field in ('observed', 'expected'):
                if credentials.matches(getattr(obj, field)):
                    update[field] = '[masqué]'
            objects[i] = obj.model_copy(update=update)
        statuses = {obj.status for obj in objects}
        status = aggregate_statuses(statuses)
        counts[status] += 1
        reasons = ' '.join(dict.fromkeys(obj.explanation for obj in objects if obj.status == status))
        evidence = [{'json_pointer': f'/findings/{len(findings)}/objects/{i}',
                     'observed_value': obj.model_dump(mode='json')}
                    for i, obj in enumerate(objects) if obj.lines or obj.policy_source]
        findings.append(Finding(
            check_id=check, title=control['title'], domain=control['domain'],
            security_plane=control['security_plane'], priority=control['priority'],
            core_classification=control['core_classification'], status=status, reason=reasons,
            requirement=control['requirement'], expected_comparison=control['expected_values'],
            applicability=('NOT_APPLICABLE' if status == 'NOT_APPLICABLE' else 'APPLICABLE'
                           if statuses & {'PASS', 'FAIL'} else 'APPLICABILITY_UNKNOWN'),
            applicability_conditions=control['applicability_conditions'],
            references=control['normative_references'] + control['technical_references'],
            recommendation=control['remediation'], remediation_precautions=control['remediation_precautions'],
            limitations=control['limitations'], evaluation_unit=control['evaluation_unit'],
            aggregation_logic=control['aggregation_logic'], objects=objects, evidence=evidence,
        ))
    parsed = configuration.parsed
    unqualified = [s.line for s in parsed.statements
                   if s.marker or s.status not in ('recognized', 'structure', 'metadata')]
    return Report(profile={'name': 'Huawei NetEngine 8000 V1.0', 'benchmark': BENCHMARK_ID},
                  source={'model': parsed.platform, 'release': parsed.release,
                          'observed_release': parsed.observed_release, 'export_kind': parsed.export_kind,
                          'capture_echo_seen': parsed.capture_echo_seen, 'declared_complete': parsed.declared_complete,
                          'terminator_seen': parsed.terminator_seen,
                          'qualification_issue': next(iter(qualification.reasons), None),
                          'qualification_issues': list(qualification.reasons),
                          'unqualified_line_count': len(unqualified), 'first_unqualified_lines': unqualified[:50]},
                  counts=counts, findings=findings)


def analyze_configuration(text, *, platform=None, release=None, declared_complete=False, policy=None) -> AuditOperation:
    """Parse, normalize and audit in one operation. Policy is a local explicit input."""
    credentials = Credentials(audit_v1=True)
    parsed = parse_huawei(text, platform=platform, release=release,
                         declared_complete=declared_complete, audit_v1=True, _credentials=credentials)
    configuration = normalize_huawei(parsed, audit_v1=True)
    normalized = configuration.model_dump(mode='json')
    return AuditOperation(normalized=normalized, audit=_evaluate(configuration, policy, credentials))
