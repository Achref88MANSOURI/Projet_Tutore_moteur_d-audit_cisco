"""CIS RSA and SSH: configuration, observation and conformity remain distinct."""
from dataclasses import dataclass

from ..models import AuditStatus as S

CONTROLS = frozenset({'2.1.1.1.3', '2.1.1.1.4', '2.1.1.1.5', '2.1.1.2'})


@dataclass(frozen=True)
class RSASSHAssessment:
    result: tuple
    sources: tuple[str, ...]
    reason_code: str | None = None


def evaluate(cid, context, configured):
    inv = context.rsa_ssh
    sources = inv.sources('show ip ssh', *(['show crypto key mypubkey rsa'] if cid == '2.1.1.1.3' else []))
    field = {'2.1.1.1.4': 'timeout', '2.1.1.1.5': 'retries', '2.1.1.2': 'ssh_version'}.get(cid)
    config_field = {'timeout': 'timeout_seconds', 'retries': 'authentication_retries', 'ssh_version': 'version'}.get(field, 'rsa_keypair_name')
    paths = ['system', 'management', 'ssh', config_field]
    def result(status, detail, code=None):
        return RSASSHAssessment((status, paths, detail), sources, code)
    if cid == '2.1.1.1.3':
        state, bits = inv.rsa(context)
        if state == 'CONFLICT':
            return result(S.NEEDS_REVIEW, 'RSA public size, selection or SSH absence observations conflict; no key is substituted')
        if state == 'MISSING':
            return result(S.FAIL, 'The explicitly selected RSA pair is absent from the qualified inventory, or the documented SSH response establishes its missing RSA prerequisite')
        if state == 'QUALIFIED':
            return result(S.PASS if bits >= 2048 else S.FAIL,
                          f'The explicitly selected General Purpose RSA public key decodes to {bits} bits; CIS requires at least 2048, independently of SSH availability')
        return result(S.NEEDS_REVIEW, 'A qualified selected RSA key and valid public DER are required; unknown usage, implicit ordering, generation history and announced size alone do not establish the effective modulus')
    prop = inv.property(field, context)
    if not prop.qualified:
        return result(S.NEEDS_REVIEW, 'Platform or the last relevant SSH setting is not qualified')
    if prop.conflict:
        return result(S.NEEDS_REVIEW, 'Configured and observed SSH values contradict one another; both sources are retained')
    provided = inv.provided('show ip ssh')
    if provided and inv.usable('show ip ssh') is None:
        return result(S.NEEDS_REVIEW, 'The supplied SSH observation was rejected or conflicts with another capture')
    if field == 'ssh_version':
        if inv.ssh_value('enabled') is not True or prop.observed is None:
            return result(S.NEEDS_REVIEW, 'An active SSH protocol version is not established; a configured version or disabled service is not operational compliance')
        if prop.observed in ('1.5', '1.99'):
            return result(S.FAIL, 'Active SSH advertises version 1.5 or compatibility 1.99; version 2 must be exclusive')
        if prop.observed == '2.0':
            return result(S.PASS, 'Active SSH exclusively advertises version 2.0')
        return result(S.NEEDS_REVIEW, 'The advertised SSH version is outside the qualified protocol versions')
    if not provided:
        # Existing configured-setting predicates stay available; they assert no activity.
        return RSASSHAssessment(configured(), sources)
    if inv.ssh_value('enabled') is not True and prop.configured is None:
        return result(S.NEEDS_REVIEW, 'SSH is inactive or its activation is unknown; no qualified configured authentication setting is available')
    value = prop.observed if prop.observed is not None else prop.configured
    if value is None:
        return result(S.NEEDS_REVIEW, 'The SSH authentication property is unknown')
    basis = ('Configured policy with SSH inactive/unknown; no availability claim. '
             if inv.ssh_value('enabled') is not True else 'Qualified configured/observed SSH authentication setting. ')
    if field == 'timeout':
        if not 0 <= value <= 120:
            return result(S.NEEDS_REVIEW, 'SSH timeout is outside the qualified IOS 0-120 domain')
        if 1 <= value <= 60:
            return result(S.PASS, basis + 'Authentication timeout lies within 1-60 seconds')
        return result(S.NEEDS_REVIEW, basis + ('The benchmark does not settle compliance for the 61-120 interval'
                      if value else 'Timeout zero has no established compliance interpretation'), 'NORMATIVE_AMBIGUITY')
    if not 0 <= value <= 5:
        return result(S.NEEDS_REVIEW, 'SSH retries are outside the qualified IOS 0-5 domain')
    return result(S.PASS if value <= 3 else S.FAIL, basis + 'The maximum authentication retry policy is 3')
