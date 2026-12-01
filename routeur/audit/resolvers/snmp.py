"""SNMP correlation over sealed typed observations, without parsing CLI."""
from dataclasses import dataclass

from schemas.operational_evidence_v1 import SecurityContext
from show_parsers.snmp import privacy, pseudonym


@dataclass(frozen=True)
class SNMPInventory:
    captures: tuple
    context: SecurityContext
    platform_ok: bool
    configuration: dict

    def capture(self, command):
        matches = [c for c in self.captures if c.target.command == command]
        if len(matches) == 1:
            return matches[0]
        return None

    def rows(self, command, field):
        c = self.capture(command)
        if not self.platform_ok or not c or c.diagnostics:
            return ()
        return c.result.value(field) or ()

    def complete(self, command):
        c = self.capture(command)
        return bool(self.platform_ok and c and not c.diagnostics and c.qualified_completeness == 'complete')

    def sources(self, *commands):
        return tuple(c.capture_id for c in self.captures if c.target.command in commands)

    def agent(self):
        c = self.capture('show snmp')
        if not self.platform_ok or not c or c.diagnostics:
            return None
        return c.result.value('snmp_agent_enabled')

    def agent_conflict(self):
        observed = self.agent()
        configured = self.configuration.get('enabled')
        if configured is None and self.configuration.get('communities'):
            configured = True  # A configured community enables agent access (Cisco 7282).
        # Configured groups/users may persist while the agent is stopped.
        return observed is not None and configured is not None and observed != configured

    def group_conflicts(self):
        observed = self.rows('show snmp group', 'groups')
        conflicts = set()
        for item in self.configuration.get('groups') or ():
            matches = [g for g in observed if g.group_id == pseudonym(item['name']) and
                       g.security_model == item.get('version')]
            level = item.get('security_level')
            if level and any(g.security_level not in ('unknown', level) for g in matches):
                conflicts.add(pseudonym(item['name']))
        return conflicts

    def user_conflicts(self):
        """Keep remote identities; never merge homonyms across engines."""
        observed = self.rows('show snmp user', 'users')
        engines = self.rows('show snmp engineid', 'remote_engines')
        engine_capture = self.capture('show snmp engineid')
        local = (engine_capture.result.value('local_engine') if engine_capture and
                 not engine_capture.diagnostics else None) or self.configuration.get('engine_id')
        conflicts = set()
        for item in self.configuration.get('users') or ():
            if item.get('version') != '3':
                continue
            matches = [u for u in observed if u.user_id == pseudonym(item['username'])]
            remote = item.get('remote_ip')
            if remote:
                ids = {e.engine_id for e in engines if e.address == remote}
                if not ids:
                    conflicts.update((u.user_id, u.engine_id) for u in matches)
                matches = [u for u in matches if u.engine_id in ids] if ids else []
            elif local:
                matches = [u for u in matches if u.engine_id == str(local).upper()]
            elif len(matches) != 1:
                # An unqualified config/show identity relation blocks a positive claim.
                conflicts.update((u.user_id, u.engine_id) for u in matches)
                continue
            algorithm = privacy(item.get('privacy_algorithm')) if item.get('privacy_algorithm') else 'NONE'
            for user in matches:
                if (algorithm != 'UNKNOWN' and user.privacy_protocol != 'UNKNOWN' and
                        algorithm != user.privacy_protocol or item.get('group_reference') and user.group_id and
                        pseudonym(item['group_reference']) != user.group_id):
                    conflicts.add((user.user_id, user.engine_id))
        return conflicts


def resolve_snmp(document, bundle, platform_family, platform):
    ok = platform_family == 'ios' and not (platform and (platform.conflict or
         platform.family == 'iosxe' or platform.version and not platform.version.startswith('15.')))
    return SNMPInventory(bundle.captures, bundle.security_context, ok,
                         (document.get('system') or {}).get('snmp') or {})
