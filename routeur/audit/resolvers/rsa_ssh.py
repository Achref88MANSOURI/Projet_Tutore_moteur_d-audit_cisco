"""Correlate sealed RSA/SSH facts with configured selection; no CLI parsing."""
from dataclasses import dataclass
from enum import StrEnum, auto


class RSAState(StrEnum):
    """Private resolution outcomes shared by the verdict and evidence requests."""

    QUALIFIED = auto()
    CONFIGURATION_UNQUALIFIED = auto()
    CAPTURE_MISSING = auto()
    CAPTURE_UNUSABLE = auto()
    INVENTORY_INCOMPLETE = auto()
    SELECTION_UNKNOWN = auto()
    SELECTION_AMBIGUOUS = auto()
    USAGE_UNKNOWN = auto()
    USAGE_UNSUITABLE = auto()
    SIZE_UNKNOWN = auto()
    SIZE_CONFLICT = auto()
    SOURCE_CONFLICT = auto()
    SELECTED_KEY_MISSING = auto()
    PREREQUISITE_MISSING = auto()

    @property
    def needs_capture(self):
        return self in {
            self.CAPTURE_MISSING, self.CAPTURE_UNUSABLE, self.INVENTORY_INCOMPLETE,
            self.USAGE_UNKNOWN, self.SIZE_UNKNOWN, self.SIZE_CONFLICT,
        }


@dataclass(frozen=True)
class SSHProperty:
    configured: int | str | None
    observed: int | str | None
    conflict: bool
    qualified: bool


@dataclass(frozen=True)
class RSASSHContext:
    captures: tuple
    configuration: dict
    platform_ok: bool

    def capture(self, command):
        matches = [c for c in self.captures if c.target.command == command]
        return matches[0] if len(matches) == 1 else None

    def provided(self, command):
        return any(c.target.command == command for c in self.captures)

    def usable(self, command):
        c = self.capture(command)
        return c if self.platform_ok and c and not c.diagnostics and c.result.status in ('SUCCESS', 'PARTIAL') else None

    def sources(self, *commands):
        return tuple(c.capture_id for c in self.captures if c.target.command in commands)

    def ssh_value(self, name):
        c = self.usable('show ip ssh')
        return c.result.value(name) if c else None

    def property(self, name, context):
        field, family = {'timeout': ('timeout_seconds', 'ssh_timeout_effective'),
                         'retries': ('authentication_retries', 'ssh_authentication_retries_effective'),
                         'ssh_version': ('version', 'ssh_version_effective')}[name]
        configured = self.configuration.get(field)
        if name == 'ssh_version':
            configured = {1: '1.5', 2: '2.0'}.get(configured)
        observed = self.ssh_value(name)
        qualified = (self.platform_ok and context.parser_coverage_trusted
                     and family not in context.incomplete_families)
        return SSHProperty(configured, observed,
                           configured is not None and observed is not None and configured != observed,
                           qualified)

    def rsa(self, context):
        """Resolve the selected key before using inventory completeness."""
        if not self.platform_ok or not context.qualifies(family='ssh_rsa_keypair_selection_effective'):
            return RSAState.CONFIGURATION_UNQUALIFIED, None
        command = 'show crypto key mypubkey rsa'
        c = self.usable(command)
        rows = c.result.value('rsa_keys') if c else None
        ssh_capture = self.usable('show ip ssh')
        absent = (ssh_capture is not None and ssh_capture.qualified_completeness == 'complete'
                  and ssh_capture.result.value('rsa_keys_absent') is True)
        if absent:
            if rows:
                return RSAState.SOURCE_CONFLICT, None
            if self.provided(command) and c is None:
                return RSAState.CAPTURE_UNUSABLE, None
            return RSAState.PREREQUISITE_MISSING, None
        if not self.provided(command):
            return RSAState.CAPTURE_MISSING, None
        if c is None or rows is None:
            return RSAState.CAPTURE_UNUSABLE, None
        name = self.configuration.get('rsa_keypair_name')
        if not name:
            return RSAState.SELECTION_UNKNOWN, None
        complete = c.qualified_completeness == 'complete'
        matches = [key for key in rows if key.key_name == name]
        if not matches:
            if not complete:
                return RSAState.INVENTORY_INCOMPLETE, None
            if self.ssh_value('enabled') is True:
                return RSAState.SOURCE_CONFLICT, None
            return RSAState.SELECTED_KEY_MISSING, None
        if len(matches) != 1:
            return RSAState.SELECTION_AMBIGUOUS, None
        key = matches[0]
        if key.usage == 'unknown':
            return RSAState.USAGE_UNKNOWN, None
        if key.usage != 'general_purpose':
            return RSAState.USAGE_UNSUITABLE, None
        if key.size_consistency == 'conflict':
            return RSAState.SIZE_CONFLICT, None
        if key.decode_state != 'VALID_DER' or key.decoded_bits is None:
            return RSAState.SIZE_UNKNOWN, None
        if key.decoded_bits >= 2048 and not complete:
            return RSAState.INVENTORY_INCOMPLETE, None
        return RSAState.QUALIFIED, key.decoded_bits


def resolve_rsa_ssh(document, captures, platform_family, platform):
    ok = platform_family == 'ios' and not (platform and (platform.conflict or
         platform.family == 'iosxe' or platform.version and not platform.version.startswith('15.')))
    return RSASSHContext(captures, document['system']['management']['ssh'], ok)
