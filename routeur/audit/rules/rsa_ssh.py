"""CIS RSA and SSH: configuration, observation and conformity remain distinct."""
from dataclasses import dataclass

from ..models import AuditStatus as S
from ..resolvers.rsa_ssh import RSAState

CONTROLS = frozenset({'2.1.1.1.3', '2.1.1.1.4', '2.1.1.1.5', '2.1.1.2'})

_RSA_REVIEW_REASONS = {
    RSAState.CONFIGURATION_UNQUALIFIED: 'The platform or configuration coverage for RSA selection is not qualified',
    RSAState.CAPTURE_MISSING: 'The RSA public key inventory has not been supplied',
    RSAState.CAPTURE_UNUSABLE: 'The supplied RSA capture was rejected or does not establish any usable inventory',
    RSAState.INVENTORY_INCOMPLETE: 'A qualified complete RSA inventory is required to establish compliance or absence of the selected pair',
    RSAState.SELECTION_UNKNOWN: 'The RSA inventory does not establish which key is selected for SSH',
    RSAState.SELECTION_AMBIGUOUS: 'Multiple RSA keys with the selected name prevent establishing the SSH linkage',
    RSAState.USAGE_UNKNOWN: 'The selected key has no qualified RSA usage',
    RSAState.USAGE_UNSUITABLE: 'The selected name identifies a specialized key rather than a qualified General Purpose key for SSH',
    RSAState.SIZE_UNKNOWN: 'The selected key modulus is not established by valid public RSA DER',
    RSAState.SIZE_CONFLICT: 'The selected key has conflicting announced and decoded RSA sizes',
    RSAState.SOURCE_CONFLICT: 'Observed SSH state and the RSA inventory disagree about the selected key or the RSA prerequisite',
}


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
        if state == RSAState.SELECTED_KEY_MISSING:
            return result(S.FAIL, 'The configured RSA selection names a pair absent from the qualified complete inventory')
        if state == RSAState.PREREQUISITE_MISSING:
            return result(S.FAIL, 'The qualified SSH response establishes that the RSA prerequisite for SSH is missing')
        if state == RSAState.QUALIFIED:
            return result(S.PASS if bits >= 2048 else S.FAIL,
                          f'The explicitly selected General Purpose RSA public key decodes to {bits} bits; CIS requires at least 2048, independently of SSH availability')
        return result(S.NEEDS_REVIEW, _RSA_REVIEW_REASONS[state], state)
    prop = inv.property(field, context)
    if not prop.qualified:
        return result(S.NEEDS_REVIEW, 'Platform or the last relevant SSH setting is not qualified',
                      'INVENTORY_INCOMPLETE')
    if prop.conflict:
        return result(S.NEEDS_REVIEW, 'Configured and observed SSH values contradict one another; both sources are retained', 'SOURCE_CONFLICT')
    provided = inv.provided('show ip ssh')
    if provided and inv.usable('show ip ssh') is None:
        return result(S.NEEDS_REVIEW, 'The supplied SSH observation was rejected or conflicts with another capture',
                      'SOURCE_CONFLICT' if any('CONFLICTING_OUTPUTS' in c.diagnostics for c in inv.captures
                                               if c.target.command == 'show ip ssh') else 'CAPTURE_UNUSABLE')
    if field == 'ssh_version':
        if not provided and prop.configured == '1.5':
            return result(S.FAIL, 'The configured SSH version is 1, below the required version 2. SSH activation is unknown.')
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
