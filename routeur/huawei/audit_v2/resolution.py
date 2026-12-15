"""Static Huawei states and consumer-specific relationships. No CLI input."""
from dataclasses import dataclass
from ipaddress import ip_address
import re

from ..normalize import interface_identity
from ..v1_facts import FactIndex
from .catalogue import defaults
from .acl import consume, selector as acl_selector, AmbiguousACL


def scope(fact):
    return (*fact.scope, fact.lines[0])


def lines(facts):
    return sorted({line for fact in facts for line in (*fact.scope, *fact.lines)})


@dataclass
class State:
    value: object
    facts: list
    origin: str
    default: str | None = None

    def public(self):
        return dict(value=self.value, origin=self.origin, lines=lines(self.facts), default=self.default)


class Resolution(FactIndex):
    def __init__(self, config):
        super().__init__(config)
        self.config = config
        self.inherited = set()
        self.defaults = defaults()
        self.states = {}
        self.opaque = [s for s in config.parsed.statements
                       if s.status not in ('recognized', 'structure', 'metadata') or s.marker]
        self.associations = self.find('ntp_server ntp_server_plain v1_ntp_peer v1_ntp_vpn')
        self.collectors = self.find('syslog_host v1_loghost_tls v1_loghost_udp v1_loghost_options v1_log6 v1_log_dns')
        self.usm = self.find('snmp_v3_user snmp_v3_user_group snmp_v3_user_acl snmp_v3_auth_cipher '
                             'snmp_v3_privacy_cipher v1_usm_inline')
        self.ipv6_links = [f for f in self.find('interface') if self.find('ipv6_enable ipv6', scope(f))]
        self.resolve_services()

    def resolve(self, name, facts, explicit, default=None, fallback=None):
        if facts:
            values = [explicit(f) if f.state=='declared' else None for f in facts]
            conflict = any(v != values[0] for v in values) or any(f.state != 'declared' for f in facts)
            state = State(None if conflict else values[0], facts, 'conflict' if conflict else 'explicit')
        elif default:
            state = State(self.defaults[default], [], 'documented_default', default)
        else:
            state = State(fallback, [], 'absence')
        self.states[name] = state
        return state

    def resolve_services(self):
        self.resolve('weak_disabled', self.find('v1_weak_enable v1_weak_disable'),
                     lambda f: f.key == 'v1_weak_disable')
        self.resolve('telnet4', self.find('telnet_disable'), lambda f: f.value, 'telnet4')
        self.resolve('telnet6', self.find('telnet_v6_disable v1_telnet6_enable'),
                     lambda f: f.key == 'v1_telnet6_enable', 'telnet6')
        for family, keys, enabled in [('ftp4','ftp_enable v1_ftp_disable','ftp_enable'),
                                      ('ftp6','v1_ftp6_enable v1_ftp6_disable','v1_ftp6_enable')]:
            self.resolve(family, self.find(keys), lambda f: f.key == enabled, 'ftp')
        self.resolve_ssh()
        params = [f for f in self.children[()] if f.key.startswith(('snmp','v1_snmp','v1_usm'))
                  and not f.key.endswith('_reference') and f.key != 'v1_snmp_off']
        agent = self.resolve('snmp', self.find('v1_snmp_off snmp'), lambda f: f.key == 'snmp', 'snmp')
        if not agent.facts and params:
            self.states['snmp'] = State(True, params, 'derived', 'snmp')
        self.resolve('snmp_version', self.find('snmp_versions'), lambda f:f.value['versions'], 'snmp_version')
        self.resolve('snmp_port', self.find('v1_snmp_port'), lambda f:f.value['port'], 'snmp_port')
        ntp = self.resolve('ntp_server', self.find('ntp_server_enabled'), lambda f:f.value, 'ntp_server')
        ntp_params = [f for f in self.children[()] if f.key.startswith(('ntp_', 'v1_ntp_'))
                      and not f.key.endswith('_reference')]
        if not ntp.facts and ntp_params:
            self.states['ntp_server'] = State(False, ntp_params, 'derived', 'ntp_server')
        self.resolve('ntp_listener', self.find('ntp_source_interface v1_ntp_listen_all v1_ntp_all_off'),
                     lambda f:f.key != 'v1_ntp_all_off', 'ntp_listener')
        self.resolve('dad_recovery', self.find('v1_dad_off'), lambda f:False, 'dad_recovery')
        self.resolve('dad_rate', self.find('v1_dad_rate'), lambda f:f.value['count'], 'dad_rate')
        self.resolve('usm_block', self.find('v1_usm_block_off v1_usm_block_on'),
                     lambda f:f.key == 'v1_usm_block_on', 'usm_block')
        for key, command, field in [('usm_count','v1_usm_failures','count'), ('usm_window','v1_usm_failures','window'),
                                    ('usm_duration','v1_usm_lock','count'), ('reassembly','v1_ipv4_reassembly','count'),
                                    ('vty_max','vty_max','count')]:
            self.resolve(key, self.find(command), lambda f:f.value[field], key)

    def terminals(self, kind):
        maximum = self.states['vty_max']
        for n in range(1 if kind == 'console' else (maximum.value or 0)):
            views = [f for f in self.find(kind) if kind == 'console' or f.value['first'] <= n <= f.value['last']]
            view = scope(views[0]) if views else (-1,)
            switches = self.find('v1_console_off v1_console_on v1_vty_off v1_vty_on', view)
            state = self.resolve(f'{kind}.{n}.enabled', switches, lambda f:not f.key.endswith('_off'),
                                 'vty_shell' if kind == 'vty' else 'console_enabled')
            yield n, view, views + switches, state

    def local_addresses(self, vpn=None):
        return [a for a in self.find('ipv4 ipv4_secondary ipv6')
                if ([v.value for v in self.find('vpn_binding', a.scope)] or [None]) == [vpn]]

    def destination(self, fact):
        args = fact.value
        vpn = args.get('vpn_instance')
        definitions = self.find('vpn_instance', (), name=vpn) if vpn else []
        proofs = [fact, *definitions]
        if vpn and not definitions:
            return False, 'VRF absente', proofs
        if 'domain' in args:
            domain = args['domain']
            ok = (len(domain) <= 253 and not domain.replace('.', '').isdigit()
                  and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s)
                          for s in domain.split('.')))
            return bool(ok), domain, proofs
        ip = ip_address(args['address'])
        same = [a for a in self.local_addresses(vpn) if a.value['address'] == str(ip)]
        if definitions:
            family = self.find('vpn_family', scope(definitions[0]), family=f'ipv{ip.version}-family')
            proofs.extend(family)
            if not family:
                return False, 'Famille VPN absente', proofs
        valid = not (ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified
                     or (ip.version == 4 and (ip.is_reserved or ip.packed[0] == 0)) or same)
        return valid, str(ip), proofs + same

    def resolve_ssh(self):
        """Group declarations by service, address family and configured path."""
        paths = {}
        toggles = {'stelnet':('stelnet',True), 'stelnet_undo':('stelnet',False),
                   'sftp_enable':('sftp',True), 'v1_sftp_off':('sftp',False),
                   'snetconf':('snetconf',True), 'v1_snetconf_off':('snetconf',False),
                   'v1_netconf_ssh':('snetconf',True), 'v1_netconf_port':('netconf',True),
                   'v1_netconf_custom':('netconf',True), 'v1_netconf_off':('netconf',False)}
        for f in self.find(' '.join(toggles)+' v1_ssh_family v1_ssh_family_off'):
            args = f.value if isinstance(f.value,dict) else {}
            service,enabled = toggles.get(f.key,(args.get('service'),f.key=='v1_ssh_family'))
            key = service,args.get('family','ipv4'),args.get('port',830 if service=='netconf' else 22)
            paths.setdefault(key,[]).append((f,enabled))
        for service in ('stelnet','sftp','snetconf'):
            paths.setdefault((service,'ipv4',22),[])
        self.admin_paths = {}
        self.netconf = []
        for key,entries in paths.items():
            service,family,port = key
            name = service if (family,port)==('ipv4',22) else f'{service}.{family}.{port}'
            facts = [f for f,_ in entries]
            values = {f.lines:enabled for f,enabled in entries}
            state = self.resolve(name,facts,lambda f:values[f.lines],
                                 service if service in self.defaults else None,fallback=False)
            self.admin_paths[key] = state
            if service in ('netconf','snetconf') and state.value:
                self.netconf.extend(facts)
        for kind in ('ssh','netconf'):
            relevant = [s for (service,_,_),s in self.admin_paths.items()
                        if kind=='ssh' or service in ('netconf','snetconf')]
            conflict = any(s.origin=='conflict' for s in relevant)
            self.states[kind+'_active'] = State(None if conflict else any(s.value for s in relevant),
                [f for s in relevant for f in s.facts], 'conflict' if conflict else 'derived')
        self.states['ssh'] = self.states.pop('ssh_active')
        for field in ('ssh_cipher','ssh_hmac','ssh_kex','ssh_publickey'):
            self.resolve(field,self.find(field),lambda f:f.value['algorithms'])

    def ssh_families(self):
        return sorted({family for (_,family,_),state in self.admin_paths.items() if state.value})

    def listener(self, service, family='ipv4'):
        named, broad = {
            'ssh': (('v1_ssh6_source', 'v1_ssh6_all ssh_source_all_v6') if family=='ipv6'
                    else ('ssh_source_interface', 'ssh_source_all')),
            'snmp': ('snmp_source_interface', 'v1_snmp_listen_all snmp_source_all'),
            'ntp': ('ntp_source_interface', 'v1_ntp_listen_all'),
        }[service]
        bindings = self.find(named)
        switches = self.find(broad)
        exposed = [f for f in switches if f.value is not False]
        if exposed and len(exposed) != len(switches):
            raise ValueError('CONFLICTING_LISTENER_STATES')
        proofs = bindings + switches
        observed = []
        valid = not exposed and (bool(bindings) or service == 'ntp')
        for binding in bindings:
            name = interface_identity(binding.value['name'])
            matches = self.interfaces[name]
            observed.append(name)
            proofs.extend(matches)
            valid = valid and len(matches) == 1
        return valid, dict(interfaces=observed, all_interfaces=bool(exposed)), proofs

    def acl_path(self, binding, family='ipv4', consumer='filter'):
        """Separate selection for classification from a direct access decision."""
        if not binding:
            return False, 'Liaison absente', []
        args = binding.value
        selector = {'id':args['id']} if 'id' in args else {'name':args['name']}
        definitions = self.find('v1_acl6' if family == 'ipv6' else 'acl', (), **selector)
        evidence = [binding, *definitions]
        if len(definitions) != 1:
            return False, 'Définition absente ou multiple', evidence
        definition = definitions[0]
        number = definition.value['id']
        if not (3000 <= number <= 3999 if family == 'advanced' else 2000 <= number <= 2999):
            return False, 'Famille ACL incompatible', evidence
        rules = self.find('acl_rule acl_any acl_bare v1_acl6_rule v1_acl_advanced_pair '
                          'v1_acl_advanced_any v1_acl_advanced_source', scope(definition))
        evidence.extend(rules)
        if not rules:
            return False, 'ACL vide', evidence
        if any('id' not in rule.value for rule in rules):
            rules.sort(key=lambda rule:rule.lines[0])
            numbered = [rule.value['id'] for rule in rules if 'id' in rule.value]
            if numbered != sorted(numbered):
                raise AmbiguousACL('ACL_MIXED_ORDER')
        else:
            rules.sort(key=lambda rule:rule.value['id'])
        selected = denied = targeted_deny = False
        remaining = [(0,0)]
        for rule in rules:
            value = rule.value
            remaining, hit = consume(remaining, value)
            any_source = not acl_selector(value)[0]
            if value.get('action', 'permit') == 'permit':
                if any_source or (not remaining and not targeted_deny):
                    return False, 'Autorisation générale', evidence
                selected |= hit
            elif any_source:
                denied = True
            else:
                targeted_deny |= hit
            if not remaining:
                break
        if consumer == 'blacklist':
            selective = targeted_deny and (bool(remaining) or selected)
            return selective, dict(acl=number, selective_deny=selective), evidence
        ok = selected and (denied or consumer != 'access')
        return ok, dict(acl=number, selective_permit=selected, terminal_deny=denied), evidence
