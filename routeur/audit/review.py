"""Adapt IOS evaluator diagnostics without changing their compliance predicates."""
from dataclasses import dataclass

from schemas.operational_evidence_v1 import EvidenceNeed
from .resolvers.rsa_ssh import RSAState
from .rules import ios_services, rsa_ssh


TTY = {'1.1.5', '1.2.8'}


@dataclass(frozen=True)
class ReviewPlan:
    primary: str
    needs: tuple[EvidenceNeed, ...] = ()
    derive_requests: bool = False
    rsa_state: RSAState | None = None
    missing_lines: tuple[int, ...] = ()


def plan_review(cid, assessment, context, detail, sources, *, normative=False):
    """Return plan, public explanation and only the sources relevant to this review."""
    platform = context.observed_platform
    need = getattr(assessment, 'need', None)
    code = getattr(assessment, 'reason_code', None)
    missing = getattr(assessment, 'missing', ())
    state = code if isinstance(code, RSAState) else None

    def block(reason):
        return EvidenceNeed(reason_code=reason, controls=(cid,))

    if normative:
        code = 'NORMATIVE_AMBIGUITY'
    if code == 'NORMATIVE_AMBIGUITY':
        return ReviewPlan(code, (block(code),)), detail, sources

    # Business declarations can settle SNMP scope without consulting the platform.
    depends = (cid in TTY | ios_services.CONTROLS | rsa_ssh.CONTROLS or cid == '3.1.4'
               or cid.startswith('1.5.') and need and need.reason_code == 'SOURCE_CONFLICT')
    if platform and platform.blocked and depends:
        extra = getattr(assessment, 'additional_needs', ())
        plan = ReviewPlan(platform.reason, (block(platform.reason), *extra), rsa_state=state)
        explanation = (f'IOS platform prerequisite blocked ({platform.diagnostic}). '
                       'Check the device and configured release. Replace or remove the affected version capture.')
        return plan, explanation, platform.sources

    if need:
        reason = 'EVIDENCE_INSUFFICIENT' if need.target else need.reason_code
        return ReviewPlan(reason, (need,)), detail, sources

    if state:
        reason = {
            RSAState.SOURCE_CONFLICT: 'SOURCE_CONFLICT', RSAState.SIZE_CONFLICT: 'SOURCE_CONFLICT',
            RSAState.INVENTORY_INCOMPLETE: 'INVENTORY_INCOMPLETE',
            RSAState.CONFIGURATION_UNQUALIFIED: 'INVENTORY_INCOMPLETE',
        }.get(state, 'EVIDENCE_INSUFFICIENT')
        if state == RSAState.CAPTURE_UNUSABLE and any(
                c.target.command == 'show crypto key mypubkey rsa' and 'CONFLICTING_OUTPUTS' in c.diagnostics
                for c in context.rsa_ssh.captures):
            reason = 'SOURCE_CONFLICT'
        return ReviewPlan(reason, (block(reason),), state.needs_capture, state), detail, sources

    if cid in {'1.2.4', '1.2.5'}:
        # No adapter establishes named VTY support or policy suitability.
        reason = 'EVIDENCE_INSUFFICIENT'
        return ReviewPlan(reason, (block(reason),)), detail, sources

    if cid in TTY:
        summaries = tuple(c for c in context.service_captures
                          if c.target.command == 'show line' and not c.target.arguments)
        if not context.tty and summaries:
            # A wholly unreadable import is recorded in the bundle but contributed no fact.
            if any('CONFLICTING_OUTPUTS' in c.diagnostics for c in summaries):
                sources = tuple(c.capture_id for c in summaries)
                code = 'SOURCE_CONFLICT'
        elif context.tty and cid == '1.2.8':
            # Repeated detail targets were withheld together at preflight.
            targets = {c.target for c in context.service_captures if c.capture_id in sources}
            sources = tuple(c.capture_id for c in context.service_captures if c.target in targets)
        collect = code != 'SOURCE_CONFLICT' and (not context.tty or not context.tty.complete)
    else:
        collect = cid.startswith('1.5.') or cid in rsa_ssh.CONTROLS and code in (None, 'CAPTURE_UNUSABLE')

    # A generic review is an explanation, never evidence or a speculative command.
    reason = code if code in ('INVENTORY_INCOMPLETE', 'SOURCE_CONFLICT') else 'EVIDENCE_INSUFFICIENT'
    return ReviewPlan(reason, (block(reason),), collect, missing_lines=missing), detail, sources
