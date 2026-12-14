"""Configuration-only decisions over the normalized Huawei model."""
from ipaddress import IPv4Address
from itertools import groupby

from ..normalize import interface_identity
from ..v1_facts import Unresolved


def remote_unicast(address):
    ip = IPv4Address(address)
    return not (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved
                or ip.is_link_local or ip.packed[0] == 0)


def scope_object(index, scope):
    result = {'view_lines': list(scope)} if scope else {}
    for line in scope:
        fact = index.anchors.get(line)
        if fact is None or not isinstance(fact.value, dict):
            continue
        if fact.key == 'interface':
            result['interface'] = interface_identity(fact.value['name'])
        elif fact.key in ('bgp', 'ospf', 'v1_cpu_policy', 'vpn_instance', 'v1_vsi_static'):
            result['process' if fact.key in ('bgp', 'ospf') else fact.key] = fact.value.get(
                'name', fact.value.get('id', fact.value.get('asn')))
    return result


class Assessment:
    def __init__(self, index, control, spec, qualification, result_type):
        self.index = index
        self.control = control
        self.spec = spec
        self.qualification = qualification
        self.result_type = result_type

    def result(self, target, status, reason, observed=None, expected=None, compared=False, *, inventory=False,
               required_facts=()):
        reasons, lines = self.qualification.for_control(
            self.control, evidence=self.index.lines, inventory=inventory, revision=self.spec)
        # A known independent failure persists even if the overall inventory is incomplete.
        if reasons and status != 'NOT_VERIFIABLE':
            status, reason, compared = 'NOT_VERIFIABLE', reasons[0], False
        return self.result_type(object=target, status=status, reason=reason, observed=observed,
                                expected=expected, qualification_reasons=reasons,
                                required_facts=required_facts,
                                lines=tuple(sorted(self.index.lines.union(lines))),
                                comparison_executed=compared)

    def compare(self, target, observed, matches, reason=None, *, absence=False):
        return self.result(target, 'PASS' if matches else 'FAIL',
                           'EXPECTED_VALUE_MET' if matches else reason or 'EXPECTED_VALUE_NOT_MET',
                           observed, self.spec.get('expected', True), True, inventory=absence)

    def empty(self):
        self.index.lines.clear()
        return self.result({}, 'NOT_APPLICABLE', 'QUALIFIED_INVENTORY_EMPTY', inventory=True)

    def objects(self, rows, inspect, *, extra_inventory=True):
        results = []
        for target, facts in rows:
            self.index.lines.clear()
            try:
                self.index.note(facts)
                results.append(inspect(target, facts))
            except Unresolved as error:
                results.append(self.result(target, 'NOT_VERIFIABLE', str(error), required_facts=error.fields))
        if not results:
            return [self.empty()]
        if extra_inventory:
            self.index.lines.clear()
            reasons, _ = self.qualification.for_control(self.control, inventory=True, revision=self.spec)
            if reasons and not any(result.reason in reasons for result in results):
                results.append(self.result({}, 'NOT_VERIFIABLE', reasons[0], inventory=True))
        return results

    def context(self):
        """Export safe source pointers even when an approval value is unknowable."""
        rows = []
        if self.control['control_id'] == 'DP-19':
            def disabled(target, facts):
                self.index.one(facts)
                if self.index.find('v1_dad_rate', ()):
                    self.index.note(self.index.find('v1_dad_rate', ()))
                    raise Unresolved('DAD_RECOVERY_CONFLICT')
                return self.result(target, 'NOT_APPLICABLE', 'DAD_RECOVERY_EXPLICITLY_DISABLED')
            off = self.index.find('v1_dad_off', ())
            if off:
                return self.objects([({}, off)], disabled, extra_inventory=False)
        grouped = sorted(self.index.find(' '.join(self.spec['facts'])), key=lambda fact: fact.scope)
        for scope, facts in groupby(grouped, key=lambda fact: fact.scope):
            self.index.lines.clear()
            observations = []
            for fact in facts:
                self.index.lines.update((*fact.scope, *fact.lines))
                # The normalized payload already has credential redaction. References
                # avoid copying it and distinguish unresolved facts from usable values.
                observations.append({'fact': fact.key, 'lines': list(fact.lines), 'state': fact.state})
            rows.append(self.result(scope_object(self.index, scope), 'NOT_VERIFIABLE',
                                    'CONTEXTUAL_REQUIREMENT', observations))
        if not rows:
            self.index.lines.clear()
            rows.append(self.result({}, 'NOT_VERIFIABLE', 'CONTEXTUAL_REQUIREMENT', inventory=True))
        return rows

    def lines(self):
        kind = self.spec.get('line_type', 'vty')
        for fact in self.index.find('console' if kind == 'con' else 'vty', ()):
            args = fact.value
            numbers = (args['index'],) if kind == 'con' else range(args['first'], args['last'] + 1)
            for number in numbers:
                yield {'type_ligne': kind, 'index_ligne': number}, [fact]

    def line_inventory(self):
        rows = dict((tuple(target.items()), (target, facts)) for target, facts in self.lines())
        inspect = {'aaa': self.aaa, 'protocol': self.protocol, 'acl': self.acl_vty}[self.spec['mode']]
        results = self.objects(rows.values(), inspect)
        if self.spec.get('line_type', 'vty') == 'vty':
            self.index.lines.clear()
            max_vty = self.index.find('vty_max', ())
            if max_vty:
                try:
                    count = self.index.one(max_vty).value['count']
                    actual = {target['index_ligne'] for target, _ in rows.values()}
                    if actual != set(range(count)):
                        raise Unresolved('VTY_INVENTORY_UNRESOLVED')
                except Unresolved as error:
                    if not rows:
                        results = []
                    results.append(self.result({}, 'NOT_VERIFIABLE', str(error), inventory=True))
        return results

    def aaa(self, target, facts):
        scope = self.index.line(target['type_ligne'], target['index_ligne'])
        if target['type_ligne'] == 'con':
            states = self.index.find('v1_console_off v1_console_on', scope)
            if states and self.index.one(states).key == 'v1_console_off':
                return self.result(target, 'NOT_APPLICABLE', 'CONSOLE_EXPLICITLY_DISABLED')
        key = 'v1_console_auth' if target['type_ligne'] == 'con' else 'authentication'
        declarations = self.index.find(key, scope)
        if not declarations:
            return self.result(target, 'NOT_VERIFIABLE', 'AUTHENTICATION_MODE_NOT_EXPLICIT', required_facts=(key,))
        value = self.index.one(declarations).value
        mode = value['mode'] if isinstance(value, dict) else value
        return self.compare(target, mode, mode == self.spec['expected'])

    def protocol(self, target, facts):
        scope = self.index.line('vty', target['index_ligne'])
        value = self.index.get('protocol', scope)
        return self.compare(target, value, value == self.spec['expected'])

    def acl_vty(self, target, facts):
        scope = self.index.line('vty', target['index_ligne'])
        protocol = self.index.get('protocol', scope)
        bindings = self.index.find(self.spec['key'], scope)
        if not bindings:
            return self.compare(target, {'protocol': protocol, 'binding': None}, False,
                                'REQUIRED_ACL_BINDING_ABSENT')
        return self.acl(target, bindings)

    def acl(self, target, facts):
        fact = self.index.one(facts)
        acl_id = fact.value['id']
        family = self.spec['family']
        if family == 'ipv4':
            family = 'advanced' if 3000 <= acl_id <= 3999 else 'basic'
        if family == 'advanced':
            matching_range = 3000 <= acl_id <= 3999
        else:
            matching_range = 2000 <= acl_id <= 2999
        observed = {'acl_id': acl_id, 'family': family}
        if not matching_range:
            raise Unresolved('ACL_FAMILY_NOT_QUALIFIED')
        definitions = self.index.find('v1_acl6' if family == 'ipv6' else 'acl', (), id=acl_id)
        if not definitions:
            return self.compare(target, observed, False, 'ACL_DEFINITION_ABSENT', absence=True)
        scope = self.index.scope('v1_acl6' if family == 'ipv6' else 'acl', id=acl_id)
        self.index.require_known_children(scope)
        # Descriptions and other metadata are not a filtering rule.
        rules = self.index.children[scope]
        if not rules:
            return self.compare(target, observed, False, 'ACL_RULES_ABSENT', absence=True)
        self.index.acl(acl_id, family)
        return self.compare(target, observed, True)

    def links(self, key, field):
        buckets = {}
        for fact in self.index.find(key):
            target = scope_object(self.index, fact.scope)
            for selector in ('address', 'flow'):
                if isinstance(fact.value, dict) and selector in fact.value:
                    target[selector] = fact.value[selector]
            identity = (fact.scope, target.get('address'), target.get('flow'))
            buckets.setdefault(identity, (target, []))[1].append(fact)
        return self.objects(buckets.values(), field)

    def vrf(self, target, facts):
        name = self.index.one(facts).value
        if not self.index.find('vpn_instance', (), name=name):
            return self.compare(target, name, False, 'VRF_DEFINITION_ABSENT', absence=True)
        self.index.scope('vpn_instance', name=name)
        return self.compare(target, name, True)

    def traffic_policy(self, target, facts):
        name = self.index.one(facts).value['name']
        definitions = self.index.find('traffic_policy v1_traffic_shared', (), name=name)
        if not definitions:
            return self.compare(target, {'policy_name': name}, False, 'TRAFFIC_POLICY_ABSENT', absence=True)
        scope = self.index.scope('traffic_policy v1_traffic_shared', name=name)
        self.index.require_known_children(scope)
        pairs = self.index.find('traffic_classifier_binding v1_traffic_pair', scope)
        self.index.note(pairs)
        if not pairs:
            return self.compare(target, {'policy_name': name}, False, 'TRAFFIC_POLICY_EMPTY')
        seen = set()
        for pair in pairs:
            binding = pair.value
            classifier = binding['classifier']
            if classifier in seen:
                raise Unresolved('TRAFFIC_CLASSIFIER_BINDING_AMBIGUOUS')
            seen.add(classifier)
            for keys, identity in (('v1_traffic_class', classifier), ('traffic_behavior', binding['name'])):
                if not self.index.find(keys, (), name=identity):
                    return self.compare(target, {'policy_name': name, 'missing': identity}, False,
                                        'TRAFFIC_POLICY_COMPONENT_ABSENT', absence=True)
                component_scope = self.index.scope(keys, name=identity)
                if keys == 'v1_traffic_class':
                    self.index.require_known_children(component_scope)
                    for acl in self.index.find('v1_traffic_class_acl', component_scope):
                        acl_id = self.index.one([acl]).value['id']
                        if not self.index.find('acl', (), id=acl_id):
                            return self.compare(target, {'policy_name': name, 'acl_id': acl_id},
                                                False, 'ACL_DEFINITION_ABSENT', absence=True)
                        self.index.acl(acl_id, 'advanced' if acl_id >= 3000 else 'basic')
        return self.compare(target, {'policy_name': name, 'classifiers': sorted(seen)}, True)

    def tcp_mss(self):
        def inspect(target, facts):
            minimum = self.index.get('v1_tcp_min', (), 'count')
            maximum = self.index.get('v1_tcp_max', (), 'count')
            return self.compare(target, {'minimum': minimum, 'maximum': maximum}, minimum <= maximum)
        return self.objects([({}, self.index.find('v1_tcp_min v1_tcp_max', ()))], inspect,
                            extra_inventory=False)

    def usm_block(self):
        users = self.index.find('snmp_v3_user snmp_v3_user_group snmp_v3_auth_cipher '
                                'snmp_v3_privacy_cipher v1_usm_inline')
        if not users:
            return [self.empty()]

        def inspect(target, facts):
            state = self.index.one(self.index.find('v1_usm_block_on v1_usm_block_off', ())).key
            enabled = state == 'v1_usm_block_on'
            return self.compare(target, enabled, enabled)
        return self.objects([({}, users)], inspect)

    def routing_header(self):
        rows = {}
        for fact in self.index.find('ipv6 ipv6_enable'):
            rows.setdefault(fact.scope, []).append(fact)

        def inspect(target, facts):
            scope = facts[0].scope
            if self.index.find('ipv6_enable', scope) and not self.index.get('ipv6_enable', scope):
                raise Unresolved('IPV6_INTERFACE_STATE_CONFLICT')
            value = self.index.ipv6_header_action('v1_route_header', scope, 0)
            return self.compare(target, value, value == self.spec['expected'])
        return self.objects([(scope_object(self.index, scope), facts) for scope, facts in rows.items()], inspect)

    def listener(self):
        named, all_interfaces = self.spec['facts']
        facts = [fact for fact in self.index.find(f'{named} {all_interfaces}', ())
                 if fact.key == named or fact.value is not False]
        if not facts:
            self.index.lines.clear()
            return [self.result({}, 'NOT_VERIFIABLE', 'LISTENER_SCOPE_NOT_EXPLICIT', inventory=True,
                                required_facts=(named, all_interfaces))]
        return self.objects([({}, facts)], self.listener_binding, extra_inventory=False)

    def listener_binding(self, target, facts):
        fact = self.index.one(facts)
        if fact.key == self.spec['facts'][1]:
            return self.compare(target, 'ALL', False, 'LISTENER_ALL_INTERFACES')
        name = interface_identity(fact.value['name'])
        if not self.index.interfaces.get(name):
            return self.compare(target, name, False, 'LISTENER_INTERFACE_ABSENT', absence=True)
        self.index.interface(name)
        return self.compare(target, name, True)

    def crypto(self):
        key, = self.spec['facts']
        def inspect(target, facts):
            algorithms = self.index.one(facts).value['algorithms']
            allowed = self.spec['expected']
            if set(algorithms).intersection(self.spec['weak']):
                return self.compare(target, algorithms, False)
            if not algorithms or not set(algorithms) <= set(allowed):
                raise Unresolved('OBSERVED_ALGORITHM_OUTSIDE_DOMAIN')
            return self.compare(target, algorithms, set(algorithms) <= set(allowed))
        return self.objects([({}, self.index.find(key, ()))], inspect, extra_inventory=False)

    def destinations(self):
        mode = self.spec['mode']
        if mode == 'ntp_key':
            keys = 'ntp_server ntp_server_plain'
        elif mode == 'syslog_tls':
            keys = 'syslog_host v1_loghost_tls v1_loghost_udp v1_loghost_options'
        else:
            keys = ' '.join(self.spec['facts'])
        buckets = {}
        for fact in self.index.find(keys, ()):
            if 'vpn_instance' in fact.value and not self.spec.get('include_vpn'):
                continue
            data = fact.value
            selector = (data['address'], data.get('port'), data.get('channel'), data.get('vpn_instance'))
            target = {'address': selector[0], 'instance': selector[3] or 'public',
                      'routing_scope': 'vpn' if selector[3] is not None else 'public'}
            if selector[1] is not None:
                target['port'] = selector[1]
            if selector[2] is not None:
                target['channel'] = selector[2]
            buckets.setdefault(selector, (target, []))[1].append(fact)
        if not buckets and self.spec.get('required'):
            self.index.lines.clear()
            return [self.compare({}, [], False, 'REMOTE_COLLECTOR_ABSENT', absence=True)]
        return self.objects(buckets.values(), getattr(self, mode))

    def remote_address(self, target, facts):
        self.index.one(facts)
        address = target['address']
        if not remote_unicast(address):
            return self.compare(target, address, False, 'REMOTE_ADDRESS_NOT_UNICAST')
        instance = target['instance'] if target['routing_scope'] == 'vpn' else None
        if instance is not None:
            if not self.index.find('vpn_instance', (), name=instance):
                return self.compare(target, address, False, 'VRF_DEFINITION_ABSENT', absence=True)
            self.index.scope('vpn_instance', name=instance)
        local = []
        for candidate in self.index.find('ipv4 ipv4_secondary', address=address):
            bindings = self.index.find('vpn_binding', candidate.scope)
            self.index.note([candidate, *bindings])
            if (self.index.one(bindings).value if bindings else None) == instance:
                local.append(candidate)
        if local:
            self.index.note(local)
            return self.compare(target, address, False, 'REMOTE_ADDRESS_IS_LOCAL')
        # A missed interface address could invalidate an otherwise positive result.
        return self.compare(target, address, True, absence=True)

    def ntp_key(self, target, facts):
        server = self.index.one(facts)
        key = server.value.get('id')
        authentication = self.index.find('ntp_auth v1_ntp_auth_off', ())
        observed = {'key_id': key}
        if authentication:
            state = self.index.one(authentication)
            if state.key == 'v1_ntp_auth_off':
                return self.compare(target, observed, False, 'NTP_AUTH_DISABLED')
        if key is None:
            return self.compare(target, observed, False, 'NTP_SERVER_WITHOUT_KEY')
        definitions = self.index.find('ntp_key v1_ntp_key_extra', (), id=key)
        if not definitions:
            return self.compare(target, observed, False, 'NTP_KEY_ABSENT', absence=True)
        self.index.one(definitions)
        trusted = self.index.find('ntp_trusted ntp_trust', (), id=key)
        if not trusted:
            return self.compare(target, observed, False, 'NTP_KEY_NOT_TRUSTED', absence=True)
        self.index.note(trusted)
        if not authentication:
            return self.result(target, 'NOT_VERIFIABLE', 'NTP_AUTH_STATE_NOT_EXPLICIT', observed)
        return self.compare(target, observed, True)

    def syslog_tls(self, target, facts):
        fact = self.index.one(facts)
        transport = fact.value.get('transport')
        if fact.key == 'v1_loghost_udp' or transport == 'udp':
            return self.compare(target, 'udp', False)
        ssl = fact.value.get('name') if fact.key == 'v1_loghost_tls' else fact.value.get('ssl_policy')
        if not ssl:
            if transport == 'tcp':
                return self.compare(target, 'tcp_without_ssl', False)
            return self.result(target, 'NOT_VERIFIABLE', 'SYSLOG_TRANSPORT_NOT_EXPLICIT')
        definitions = self.index.find('v1_ssl_policy', (), name=ssl)
        if not definitions:
            return self.compare(target, {'ssl_policy': ssl}, False, 'SYSLOG_SSL_POLICY_ABSENT', absence=True)
        self.index.one(definitions)
        return self.compare(target, 'tcp_ssl_bound', True)


def evaluate_static(index, control, spec, qualification, result_type):
    assessment = Assessment(index, control, spec, qualification, result_type)
    mode = spec['mode']
    if mode in ('aaa', 'protocol') or spec.get('required_vty'):
        return assessment.line_inventory()
    if mode == 'acl':
        return assessment.links(spec['key'], assessment.acl)
    if mode == 'vrf':
        return assessment.links('vpn_binding', assessment.vrf)
    if mode == 'traffic_policy':
        return assessment.links('v1_traffic_in', assessment.traffic_policy)
    if mode in ('remote_address', 'ntp_key', 'syslog_tls'):
        return assessment.destinations()
    return {'contextual': assessment.context, 'listener': assessment.listener, 'crypto': assessment.crypto,
            'tcp_mss': assessment.tcp_mss, 'usm_block': assessment.usm_block,
            'routing_header': assessment.routing_header}[mode]()
