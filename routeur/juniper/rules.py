"""Configuration predicates for CIS Juniper OS Benchmark v2.1.0.

Paths refer to effective Junos facts. A predicate never examines raw capture text.
"""

from functools import partial
from ipaddress import ip_address, ip_interface, ip_network
import re

from .evaluation import Decision, result, universal


def _review(reason, *missing, applicability="APPLICABLE"):
    return Decision("NEEDS_REVIEW", reason, applicability, missing)


def _na(reason):
    return Decision("NOT_APPLICABLE", reason, "NOT_APPLICABLE")


def _all(*conditions):
    if False in conditions:
        return False
    if None in conditions:
        return None
    return True


def _any(*conditions):
    if True in conditions:
        return True
    if None in conditions:
        return None
    return False


def _negate(value):
    return None if value is None else not value


def _configured(view, path, reason=None):
    return result(view.has(*path), reason or "Required effective setting", missing=("/".join(path),))


def _prohibited(view, path, reason=None):
    return result(_negate(view.has(*path)), reason or "Prohibited effective setting", missing=("/".join(path),))


def _scalar_condition(view, path, predicate, *, missing_value=False):
    exists = view.has(*path)
    if exists is False:
        return missing_value
    value = view.scalar(*path)
    return None if value is None else predicate(value)


def _scalar_is(view, path, expected):
    return _scalar_condition(view, path, lambda value: value == expected)


def _scalar_rule(view, path, expected):
    return result(_scalar_is(view, path, expected), f"Effective value must be {expected}", missing=("/".join(path),))


def _choices(view, path):
    """Flatten the repeated list members used by both set and hierarchy exporters."""
    return {item for row in view.values(*path) for item in row}


def _list_rule(view, path, predicate, reason):
    choices = _choices(view, path)
    state = view.has(*path)
    if state is None:
        return _review(reason, "/".join(path))
    if any(not predicate(value) for value in choices):
        return result(False, reason)
    if not view.covered(*path):
        return _review(reason, "/".join(path))
    return result(bool(choices), reason)


def _number_rule(view, path, *, minimum=1, maximum=None, default=None, default_varies=False):
    def within_bounds(value):
        try:
            number = int(value)
        except ValueError:
            return None
        return (minimum is None or number >= minimum) and (maximum is None or number <= maximum)

    if default is not None and _historical_mx(view):
        implicit = within_bounds(default)
    else:
        implicit = None if default is not None or default_varies else False
    value = _scalar_condition(view, path, within_bounds, missing_value=implicit)
    return result(value, "Effective numeric value within the benchmark bound", missing=("/".join(path),))


def _historical_mx(view):
    return view.qualified_platform() in {
        ("mx240", "15.1R7"),
        ("vmx", "18.3R1.9"),
    }


def _minimum_count(view, path, count, reason):
    objects = view.children(*path)
    effective = [item for item in objects if view.has(*path, item) is True]
    if len(effective) >= count:
        return result(True, reason)
    return result(False if view.covered(*path) else None, reason, missing=("/".join(path),))


def _local_static_witness(view, path, *, suffix_length=None):
    """Select a direct configuration witness without a possible local override."""
    if view.document.source_kind == "candidate" or view.has(*path) is not True:
        return False
    start = len(view.base)
    end = start + len(path)
    return all(f.source.source_kind == "configuration"
               and not any(start <= i < end for i in f.literal_positions)
               and (suffix_length is None or len(f.path) == end + suffix_length)
               for f in view.facts(*path))


def _service(view, service, check, *, static_witness=None, witness_length=1):
    default = None if service in {SSH, JWEB} or service == JWEB_TLS and view.has(*JWEB) is not True else False
    active = _listener_state(view, service, default=default)
    if active is False:
        return _na("The optional service is disabled")
    if active is None:
        if (static_witness is not None and view.has(*service) is True
                and _local_static_witness(view, static_witness, suffix_length=witness_length)):
            decision = check()
            if decision.status == "FAIL":
                return result(False, "CIS static configuration: " + decision.reason
                              + ". Runtime service state is unverified.")
            if decision.status == "NEEDS_REVIEW":
                return _review(decision.reason, *decision.missing, applicability="APPLICABILITY_UNKNOWN")
        return _review("The optional service state is unresolved", "effective listener or qualified platform default",
                       applicability="APPLICABILITY_UNKNOWN")
    return check()


def _listener_state(view, path, *, default=None):
    configured = view.has(*path)
    if configured is True:
        disabled = _any(view.has(*path, "disable"), view.has(*path, "disabled"))
        if disabled is True:
            return False
        return True if disabled is False or view.covered(*path) else None
    return default if configured is False else None


def _listener_prohibited(view, path, *, default=None, static_witness=False, static_parent=None):
    active = _listener_state(view, path, default=default)
    if active is not False and static_parent is not None and _listener_state(view, static_parent) is False:
        return _review("The parent management service is disabled and the child directive's state is unresolved",
                       "effective management configuration")
    if active is None and static_witness and _local_static_witness(view, path):
        if static_parent is None or view.has(*static_parent) is True:
            return result(False, "CIS static configuration: the prohibited management directive is declared. Runtime service state is unverified.")
    return result(_negate(active),
                  "The prohibited management listener must be effectively disabled",
                  missing=("effective listener or qualified service default",))


def _static_service_prohibited(view, path):
    return result(_negate(view.has(*path)),
                  "CIS static configuration procedure: no active service directive in the resolved committed snapshot; runtime listener state is not established",
                  missing=("complete committed configuration and resolved inheritance",))


def _on_service(view, service, check, *args, static_witness=None, witness_length=1, **kwargs):
    return _service(view, service, lambda: check(view, *args, **kwargs),
                    static_witness=static_witness, witness_length=witness_length)


def _objects(view, path, evaluator, reason):
    objects = view.children(*path)
    return universal(
        (result(evaluator(path + (obj,)), reason) for obj in objects),
        complete=view.covered(*path),
        reason=reason,
    )


def _scopes(view, *prefix):
    return view.configuration_scopes(*prefix)


def _namespace(view, scope):
    """Find shared objects local to the routing instance's logical system."""
    return view.in_scope(*scope.base[:2]) if scope.base[:1] == ("logical-systems",) else view


def _scan_scopes(view, prefix, check, reason, *, absence=None):
    scopes = _scopes(view, *prefix)
    decisions = [check(scope) for scope in scopes]
    complete = view.covered(*prefix) and view.covered("logical-systems") and view.covered("routing-instances")
    if not decisions and complete and absence is not None:
        return result(absence, reason)
    return universal(decisions, complete=complete, reason=reason)


def _first_effective(view, paths):
    for path in paths:
        state = view.has(*path)
        if state is not False:
            return view.scalar(*path), state
    return None, False


def _effective_presence(view, paths):
    for path in paths:
        state = view.has(*path)
        if state is not False:
            return state
    return False


def _effective_secret(view, paths):
    for path in paths:
        state = view.has(*path)
        if state is not False:
            return view.has(*path, "[configured]") if state is True else None
    return False


def _required_string(view, path):
    return _scalar_condition(view, path, lambda value: bool(value.strip()))


def _vrrp(view, check_key):
    def check(scope):
        group = ("interfaces", "*", "unit", "*", "family", "inet", "address", "*", "vrrp-group")
        paths = {fact.path[len(scope.base):len(scope.base) + len(group) + 1] for fact in scope.facts(*group, "*")}
        decisions = []
        for path in paths:
            if scope.has(*path, "disable") is True:
                continue
            version = scope.scalar(*path, "version")
            if version == "3":
                continue
            reason = "VRRP IPv4 group requires an effective authentication key" if check_key else "VRRP authentication type must be MD5"
            key = scope.has(*path, "authentication-key", "[configured]")
            if check_key:
                alternative = view.context.non_auth_vrrp_protected
                if key is False and alternative is True:
                    continue
                value = key
                if key is False and alternative is None:
                    value = None
            else:
                if key is False and scope.has(*path, "authentication-type") is False:
                    continue
                value = _scalar_is(scope, (*path, "authentication-type"), "md5")
            decisions.append(result(value, reason))
        return universal(decisions, complete=scope.covered("interfaces"), reason="Per-group IPv4 VRRP authentication")

    return _scan_scopes(view, ("interfaces",), check, "Evaluate effective VRRP IPv4 groups")


def _dialer_paths(scope):
    return {fact.path[len(scope.base):len(scope.base) + 4] for fact in scope.facts("interfaces", "*", "unit", "*")
            if re.fullmatch(r"dl\d+", fact.path[len(scope.base) + 1])}


def _dial_in(view, mode):
    def check(scope):
        decisions = []
        for path in _dialer_paths(scope):
            if scope.has(*path[:2], "disable") is True or scope.has(*path, "disable") is True:
                continue
            incoming = scope.has(*path, "dialer-options", "incoming-map")
            if incoming is False:
                if mode == "deny" and scope.has(*path, "dialer-options") is True:
                    decisions.append(_review("Dialer direction is unclear", "dial-in direction"))
                continue
            if mode == "deny":
                decisions.append(result(_negate(incoming), "Incoming dial access is prohibited"))
            elif mode == "caller":
                state = scope.has(*path, "dialer-options", "incoming-map", "caller")
                callers = scope.children(*path, "dialer-options", "incoming-map", "caller")
                restricted = True if callers else False if scope.covered(*path) else None
                decisions.append(result(_all(incoming, state, restricted), "Incoming dialer caller allowlist"))
            else:
                profile_path = (*path, "ppp-options", "chap", "access-profile")
                profile = scope.scalar(*profile_path)
                if profile is None:
                    value = False if scope.has(*profile_path) is False else None
                else:
                    value = _namespace(view, scope).has("access", "profile", profile, "client", "*", "chap-secret", "[configured]")
                decisions.append(result(_all(incoming, value), "Incoming dialer uses a defined CHAP profile"))
        if mode == "deny" and not decisions and scope.covered("interfaces"):
            return result(True, "No effective incoming dial access")
        return universal(decisions, complete=scope.covered("interfaces"))

    return _scan_scopes(view, ("interfaces",), check, "Evaluate incoming dial access", absence=True if mode == "deny" else None)


def _interface_descriptions(view):
    def check(scope):
        units = {fact.path[len(scope.base):len(scope.base) + 4] for fact in scope.facts("interfaces", "*", "unit", "*")}
        return universal(
            (result(_required_string(scope, (*unit, "description")), "Interface unit description") for unit in units),
            complete=scope.covered("interfaces"),
        )

    return _scan_scopes(view, ("interfaces",), check, "Every configured interface unit has a description")


def _proxy_arp(view):
    def check(scope):
        return result(_all(
            _negate(scope.has("interfaces", "*", "proxy-arp")),
            _negate(scope.has("interfaces", "*", "unit", "*", "proxy-arp")),
            _negate(scope.has("interfaces", "*", "unit", "*", "family", "inet", "proxy-arp")),
        ), "Proxy ARP is disabled on interface scopes")

    return _scan_scopes(view, ("interfaces",), check, "Proxy ARP is disabled", absence=True)


def _loopback_address(view):
    path = ("interfaces", "lo0", "unit", "0", "family", "inet", "address")
    return _minimum_count(view, path, 1, "lo0.0 has an IPv4 address")


def _loopback(view, *, filter_input=False):
    def check(scope):
        units = ("0",) if filter_input else scope.children("interfaces", "lo0", "unit")
        decisions = []
        bindings = {}
        if not filter_input:
            for fact in scope.facts("routing-instances", "*", "interface", "*"):
                _, instance, _, interface, *_ = fact.path[len(scope.base):]
                if interface.startswith("lo0."):
                    bindings.setdefault(interface.split(".", 1)[1], set()).add(instance)
        families = {}
        for unit in units:
            unit_path = ("interfaces", "lo0", "unit", unit, "family")
            for family in scope.children(*unit_path):
                if family not in ("inet", "inet6"):
                    continue
                prefix = (*unit_path, family)
                if filter_input:
                    if scope.has(*prefix, 'filter') is None:
                        decisions.append(_review('Loopback filter reference shape or inheritance is unresolved', 'canonical filter reference'))
                        continue
                    names = _choices(scope, (*prefix, "filter", "input")) | _choices(scope, (*prefix, "filter", "input-list"))
                    if not names:
                        state = False if scope.covered(*prefix) else None
                    else:
                        definitions = _namespace(view, scope)
                        state = _all(*(definitions.has("firewall", "family", family, "filter", name) for name in names))
                    decisions.append(result(state, "Loopback family has a resolved inbound filter"))
                    continue
                instances = bindings.get(unit, {None})
                if len(instances) != 1:
                    decisions.append(_review("Loopback unit links to more than one routing instance", "loopback instance binding"))
                    continue
                instance = next(iter(instances))
                families.setdefault((instance, family), []).append(prefix)
        for prefixes in families.values():
            count = sum(len(scope.children(*prefix, "address")) for prefix in prefixes)
            complete = scope.covered("routing-instances") and all(scope.covered(*prefix) for prefix in prefixes)
            decisions.append(result(False if count > 1 and complete else count == 1 if complete else None,
                                    "One loopback address per family and routing context"))
        return universal(decisions, complete=scope.covered("interfaces", "lo0"))

    return _scan_scopes(view, ("interfaces", "lo0"), check, "Loopback addresses or inbound filtering")


def _bgp(view, *, ttl=False):
    protocol = ("protocols", "bgp")

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na("BGP is disabled")
        decisions = []
        from .semantics import bgp_peers
        for peer in bgp_peers(scope):
            if peer['disabled'] is True:
                continue
            if peer['disabled'] is None:
                decisions.append(_review('BGP peer activation is unresolved', 'complete peer scope'))
                continue
            if not ttl:
                key=peer['authentication_key_present']
                if key is False and peer['ipsec_sa_present'] is not False:
                    decisions.append(_review('BGP IPsec SA is a documented alternative requiring manual assessment',
                                             'effective peer SA and matching remote parameters'))
                else:
                    decisions.append(result(key, 'BGP neighbor has an effective MD5 key'))
                continue
            kind=peer['type']
            if kind=='internal':continue
            if kind!='external':
                decisions.append(_review('Cannot determine eBGP applicability', 'effective BGP type or AS numbers'))
                continue
            multi=peer['multihop']
            if multi is False:
                decisions.append(result(True, 'Single-hop eBGP uses Junos TTL 1'))
                continue
            if multi is None:
                decisions.append(_review('Effective eBGP multihop setting is unresolved', 'multihop scope'))
                continue
            value=peer['ttl']; limit=view.context.bgp_peer_hop_limits.get(peer['address'])
            if value=='1':
                decisions.append(result(True, 'eBGP multihop TTL is constrained to one'))
            elif value and value.isdecimal() and limit is not None:
                decisions.append(result(1<=int(value)<=limit, 'eBGP TTL is limited to the approved hop bound'))
            else:
                decisions.append(_review('Multihop eBGP TTL requires a qualified peer hop bound', 'per-peer topology'))
        return universal(decisions, complete=scope.covered(*protocol))

    return _scan_scopes(view, protocol, check, "Evaluate all effective BGP neighbors")


def _key_chain(scope, name, *, algorithm=None):
    chain = ("security", "authentication-key-chains", "key-chain", name, "key")
    keys = scope.children(*chain)
    if not keys:
        return False if scope.covered(*chain) else None
    value = _all(*(scope.has(*chain, key, "secret", "[configured]") for key in keys))
    if algorithm:
        value = _all(value, *(_scalar_is(scope, (*chain, key, "algorithm"), algorithm) for key in keys))
    return value if value is False or scope.covered(*chain) else None


def _isis(view, requirement):
    protocol = ("protocols", "isis")

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na("IS-IS is disabled")
        if requirement.startswith(("no-", "loose-")):
            values = (
                scope.has(*protocol, requirement),
                scope.has(*protocol, "level", "*", requirement),
                scope.has(*protocol, "interface", "*", requirement),
                scope.has(*protocol, "interface", "*", "level", "*", requirement),
            )
            return result(_negate(_any(*values)), "IS-IS authentication checking is not suppressed")
        interfaces = scope.children(*protocol, "interface")
        targets = {(*protocol, "level", level) for level in scope.children(*protocol, "level")}
        targets.update((*protocol, "interface", interface, "level", level)
                       for interface in interfaces for level in scope.children(*protocol, "interface", interface, "level"))
        if not targets:
            targets = {protocol}
        decisions = []
        for path in targets:
            if scope.has(*path, "disable") is True:
                continue
            levels = [path, protocol] if path != protocol else [protocol]
            if len(path) > 5:
                levels.insert(1, (*protocol, "level", path[-1]))
            if requirement == "md5":
                algorithm, state = _first_effective(scope, ((*level, "authentication-type") for level in levels))
                key = _effective_secret(scope, ((*level, "authentication-key") for level in levels))
                valid = _all(state, key, algorithm == "md5" if algorithm else None)
            else:
                name, state = _first_effective(scope, ((*level, "authentication-key-chain") for level in levels))
                valid = _all(state, _key_chain(_namespace(view, scope), name, algorithm="hmac-sha-1") if name else None)
            decisions.append(result(valid, "Effective IS-IS level or interface authentication"))
        return universal(decisions, complete=scope.covered(*protocol))

    return _scan_scopes(view, protocol, check, "IS-IS authentication per effective scope")


def _ospf_ipsec(scope, definitions, prefix):
    ref_path = (*prefix, "ipsec-sa")
    found = scope.has(*ref_path)
    if found is not True:
        return found
    name = scope.scalar(*ref_path)
    if name is None:
        return None
    association = ("security", "ipsec", "security-association", name)
    algorithm_paths = (
        (*association, "manual", "direction", "bidirectional", "authentication", "algorithm"),
        (*association, "manual", "direction", "bidirectional", "algorithm"),
    )
    algorithm, found = _first_effective(definitions, algorithm_paths)
    accepted = re.fullmatch(
        r"(?:hmac-)?sha(?:1|2(?:-(?:256|384|512))?|256|384|512)(?:-(?:96|128|192|256))?", algorithm
    ) if algorithm else None
    key = definitions.has(*association, "manual", "direction", "bidirectional", "authentication", "key", "[configured]")
    mode = _scalar_is(definitions, (*association, "mode"), "transport")
    protocol_path = (*association, "manual", "direction", "bidirectional", "protocol")
    packet_protocol = _scalar_condition(definitions, protocol_path, lambda value: value in {"ah", "esp"})
    return _all(found, bool(accepted) if algorithm else None, key, mode, packet_protocol)


def _ospf(view, version, *, sa=False):
    protocol = ("protocols", "ospf" if version == 2 else "ospf3")

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na("OSPF is disabled")
        decisions = []
        for area in scope.children(*protocol, "area"):
            for interface in scope.children(*protocol, "area", area, "interface"):
                prefix = (*protocol, "area", area, "interface", interface)
                if scope.has(*prefix, "disable") is True or scope.has(*prefix, "passive") is True:
                    continue
                ipsec = _ospf_ipsec(scope, _namespace(view, scope), prefix)
                if sa:
                    decisions.append(result(ipsec, "OSPF interface has a resolved authenticating IPsec SA with SHA"))
                else:
                    md5 = scope.has(*prefix, "authentication", "md5", "*", "key", "[configured]")
                    decisions.append(result(_any(md5, ipsec), "OSPF interface uses MD5 or the documented SHA IPsec alternative"))
        return universal(decisions, complete=scope.covered(*protocol))

    return _scan_scopes(view, protocol, check, "Evaluate each non-passive OSPF interface")


def _rip(view, *, reserved=False):
    protocol = ("protocols", "rip")

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na("RIP is disabled")
        if reserved:
            disabled = scope.has(*protocol, "no-check-zero")
            enabled = scope.has(*protocol, "check-zero")
            valid = False if disabled is True else True if enabled is True or disabled is False and _historical_mx(view) else None
            return result(valid, "RIP checks the zero-valued reserved fields")
        decisions = []
        for group in scope.children(*protocol, "group"):
            group_path = (*protocol, "group", group)
            for neighbor in scope.children(*group_path, "neighbor"):
                levels = ((*group_path, "neighbor", neighbor), group_path, protocol)
                algorithm, state = _first_effective(scope, ((*path, "authentication-type") for path in levels))
                key = _effective_secret(scope, ((*path, "authentication-key") for path in levels))
                decisions.append(result(_all(state, key, algorithm == "md5" if algorithm else None), "RIP neighbor uses MD5 authentication"))
        return universal(decisions, complete=scope.covered(*protocol))

    return _scan_scopes(view, protocol, check, "RIP security settings")


def _bfd(view, *, no_loose=False):
    scopes = {scope.base: scope for domain in ("protocols", "routing-options") for scope in _scopes(view, domain)}
    decisions = []
    for scope in scopes.values():
        sessions = set()
        for domain in ("protocols", "routing-options"):
            for fact in scope.facts(domain):
                path = fact.path[len(scope.base):]
                if "bfd-liveness-detection" in path:
                    protocol = path[:2]
                    if domain == "protocols" and scope.has(*protocol, "disable") is True:
                        continue
                    sessions.add(path[:path.index("bfd-liveness-detection") + 1])
        for session in sessions:
            prefix = (*session, "authentication")
            if no_loose:
                valid = _negate(scope.has(*prefix, "loose-check"))
            else:
                name_path = (*prefix, "key-chain")
                name = scope.scalar(*name_path)
                valid = _all(scope.has(*prefix, "algorithm"), scope.has(*name_path),
                             _key_chain(_namespace(view, scope), name) if name else None)
            decisions.append(result(valid, "Evaluate BFD authentication per configured session"))
    complete = _all(*(view.covered(domain) for domain in ("protocols", "routing-options", "logical-systems", "routing-instances")))
    return universal(decisions, complete=complete)


def _ldp(view, *, aes=False):
    protocol = ("protocols", "ldp")

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na("LDP is disabled")
        targets = [(*protocol, field, key) for field in ("session", "session-group") for key in scope.children(*protocol, field)]
        decisions = []
        for target in targets:
            algorithm, state = _first_effective(scope, ((*target, "authentication-algorithm"), (*protocol, "authentication-algorithm")))
            if aes:
                name, chain_state = _first_effective(scope, ((*target, "authentication-key-chain"), (*protocol, "authentication-key-chain")))
                chain = _key_chain(_namespace(view, scope), name) if name else None
                if algorithm == "hmac-sha-1-96" and chain is True:
                    decisions.append(_review("HMAC-SHA-1 is a documented fallback when AES-CMAC is unsupported",
                                             "peer algorithm capability and authorized fallback"))
                    continue
                valid = _all(state, algorithm == "aes-128-cmac-96" if algorithm else None, chain_state, chain)
            else:
                key = _effective_secret(scope, ((*target, "authentication-key"), (*protocol, "authentication-key")))
                valid = _all(key, True if state is False else algorithm == "md5" if algorithm else None)
            decisions.append(result(valid, "LDP authentication mode and effective key per configured session"))
        if not targets and scope.has(*protocol, "interface") is True:
            return _review("LDP enabled without an enumerated session scope", "effective LDP session inventory")
        return universal(decisions, complete=scope.covered(*protocol))

    return _scan_scopes(view, protocol, check, "LDP session authentication")


def _protocol_key(view, protocol_name, object_type):
    protocol = ("protocols", protocol_name)

    def check(scope):
        if scope.has(*protocol, "disable") is True:
            return _na(f"{protocol_name} is disabled")
        return _objects(scope, (*protocol, object_type), lambda path: scope.has(*path, "authentication-key", "[configured]"),
                        f"{protocol_name} effective authentication key")

    return _scan_scopes(view, protocol, check, f"{protocol_name} per-object MD5 authentication")


def _ipv6(view):
    scopes = _scopes(view, "interfaces")
    states = [scope.has("interfaces", "*", "unit", "*", "family", "inet6") for scope in scopes]
    if True in states:
        return True
    if None in states or not all(view.covered(domain) for domain in ("interfaces", "routing-instances", "logical-systems")):
        return None
    return False


def _when_ipv6(view, check):
    state = _ipv6(view)
    if state is False:
        return _na("No IPv6 interfaces in the qualified configuration")
    if state is None:
        return _review("IPv6 applicability unresolved", "complete effective IPv6 interface inventory", applicability="APPLICABILITY_UNKNOWN")
    return check()


def _send(view):
    path = ("protocols", "neighbor-discovery", "secure", "cryptographic-address")
    return _when_ipv6(view, lambda: result(
        _all(view.has(*path, "key-pair"), view.has(*path, "key-length")),
        "SEND requires an explicit cryptographic address key pair and key length",
    ))


def _router_discovery(view):
    path = ("protocols", "router-discovery")
    return _scan_scopes(view, path, lambda scope: _configured(scope, (*path, "disable")),
                        "ICMP router discovery disabled", absence=True)


def _snmp_communities(view, *, common=False):
    root = ("snmp", "community")
    if not common:
        return _prohibited(view, (*root, "*", "authorization", "read-write"), "SNMPv1/v2 community writes are prohibited")
    seen = view.facts(*root, "*")
    state = view.has(*root)
    if state is True and any(f.annotations.get("common_name_match") is True for f in seen):
        return result(False, "A common SNMP community name is configured")
    if not view.covered(*root) or any("common_name_match" not in f.annotations for f in seen):
        return _review("Cannot rule out common SNMP community names", "qualified SNMP community classifications")
    return result(True, "No prohibited common SNMP community name")


def _snmp_client_lists(view):
    def linked(path):
        references = _choices(view, (*path, "client-list-name"))
        state = view.has(*path, "client-list-name")
        if state is not True:
            return state
        if not references:
            return None
        return _all(*(view.has("snmp", "client-list", name) for name in references))

    return _objects(view, ("snmp", "community"), linked, "Every community references an existing client list")


def _snmp_write(view):
    legacy = view.has("snmp", "community", "*", "authorization", "read-write")
    # VACM access subhierarchies differ across supported community/security models.
    vacm_path = ("snmp", "v3", "vacm", "access")
    forbidden = any("write-view" in fact.path[len(vacm_path):] for fact in view.facts(*vacm_path))
    vacm = True if forbidden and view.has(*vacm_path) is True else False if view.covered(*vacm_path) else None
    return result(_negate(_any(legacy, vacm)), "SNMP write authorization and VACM write views are prohibited")


def _snmp_usm(view, mode):
    root = ("snmp", "v3", "usm", "local-engine", "user")
    password = "privacy-password" if mode == "privacy-aes128" else "authentication-password"
    key = "privacy-key" if mode == "privacy-aes128" else "authentication-key"
    return _objects(view, root,
                    lambda path: _any(view.has(*path, mode, password, "[configured]"), view.has(*path, mode, key, "[configured]")),
                    f"All local USM users use {mode} with configured key material")


def _interface_names(view, path):
    return _choices(view, (*path, "interface")) | _choices(view, (*path, "interfaces"))


def _interface_addresses(view):
    mapping = {}
    for scope in _scopes(view, "interfaces"):
        pattern = ("interfaces", "*", "unit", "*", "family", "*", "address", "*")
        for fact in scope.facts(*pattern):
            tokens = fact.path[len(scope.base):]
            if scope.has(*tokens[:8]) is not True:
                continue
            try:
                address = ip_interface(tokens[7]).ip
            except ValueError:
                continue
            mapping.setdefault(address, set()).add((tokens[1], f"{tokens[1]}.{tokens[3]}"))
    return mapping


def _oob_match(view, values, *, addresses=False):
    allowed = view.context.oob_management_interfaces
    if allowed is None:
        return None
    if not addresses:
        return all(value in allowed or value.split(".")[0] in allowed for value in values)
    mapping = _interface_addresses(view)
    statuses = []
    for value in values:
        try:
            interfaces = mapping.get(ip_address(value), set())
        except ValueError:
            return None
        configured = {physical in allowed or name in allowed for physical, name in interfaces}
        statuses.append(next(iter(configured)) if configured and len(configured) == 1 else None)
    if not all(view.covered(domain) for domain in ("interfaces", "routing-instances", "logical-systems")):
        statuses.append(None)
    return _all(*statuses)


def _interface_binding(view, path, *, oob=False):
    names = _interface_names(view, path)
    if not names:
        return result(False if view.covered(*path) else None, "An explicit interface binding is required")
    if not view.covered(*path):
        return _review("Interface binding inventory is incomplete", "effective bound interfaces")
    if oob:
        return result(_oob_match(view, names), "Every bound interface is qualified OOB management",
                      missing=("OOB interface roles",))
    return result("all" not in names, "An explicit interface binding restricts the listener")


AAA = ("system", "authentication-order")
LOGIN = ("system", "login")
ROOT = ("system", "root-authentication")
ARCHIVE = ("system", "archival", "configuration")
NTP = ("system", "ntp")
SYSTEM = ("system",)
SERVICES = ("system", "services")


def _ext_aaa(view):
    methods = _choices(view, AAA)
    state = view.has(*AAA)
    if state is not True:
        return state
    if methods & {"radius", "tacplus"}:
        return True
    return False if view.covered(*AAA) else None


def _aaa_policy(view, *, fallback=False):
    external = _ext_aaa(view)
    if not fallback:
        return result(external, "At least one external AAA authentication method must be configured")
    methods = _choices(view, AAA)
    local = True if "password" in methods and view.has(*AAA) is True else False if view.covered(*AAA) else None
    return result(_all(external, _negate(local)), "Explicit password fallback is forbidden; external AAA is required")


def _accounting(view, event=None):
    external = _ext_aaa(view)
    if external is False:
        return _na("Qualified authentication order excludes external AAA")
    if external is None:
        return _review("External AAA applicability unresolved", "effective authentication order", applicability="APPLICABILITY_UNKNOWN")
    path = ("system", "accounting")
    destination = _any(*(view.has(*path, "destination", proto, "server", "*") for proto in ("radius", "tacplus")))
    if event is None:
        return result(destination, "External AAA accounting has a server destination")
    events = _choices(view, (*path, "events"))
    enabled = True if event in events and view.has(*path, "events") is True else False if view.covered(*path, "events") else None
    return result(_all(destination, enabled), f"External AAA accounting sends {event}")


def _archives(view, *, scp=False):
    records = tuple(
        f for keyword in ("archive-site", "archive-sites")
        for f in view.facts(*ARCHIVE, keyword, "*")
        if view.has(*ARCHIVE, keyword, f.path[len(view.base) + len(ARCHIVE) + 1]) is True
    )
    schemes = {fact.annotations.get("uri_scheme") for fact in records}
    if scp and "scp" in schemes:
        return result(True, "SCP archive destination configured")
    if not scp and schemes.intersection({"ftp", "tftp", "file", "http"}):
        return result(False, "Plaintext archive destination configured")
    understood = {"scp", "sftp", "https", "ftp", "tftp", "file", "http"}
    if not view.covered(*ARCHIVE) or schemes.difference(understood):
        return _review("Archive transport schemes are not fully established", "complete archive-site scheme inventory")
    return result(not scp, "Archive sites must comply with transport restrictions")


BUILTIN_CLASSES = frozenset({"super-user", "superuser", "read-only", "operator", "unauthorized"})
SSH_USER_KEY_TYPES = ("ssh-dsa", "ssh-ed25519", "ssh-rsa", "ssh-ecdsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521")


def _login_classes(view, requirement):
    def class_check(path):
        if requirement == "idle-timeout":
            return _number_rule(view, (*path, "idle-timeout"), maximum=15).status
        if requirement == "permissions":
            return _configured(view, (*path, "permissions")).status
        patterns = _choices(view, (*path, "deny-commands")) | _choices(view, (*path, "deny-commands-regex"))
        if not view.covered(*path):
            return "NEEDS_REVIEW"
        if any(f.path[-2] in ("allow-commands", "allow-commands-regex") for f in view.facts(*path) if len(f.path) >= 2):
            return "NEEDS_REVIEW"
        if patterns & {"start shell", "start shell.*", "^start shell", "^start shell.*"}:
            return "PASS"
        return "NEEDS_REVIEW" if patterns else "FAIL"

    root = (*LOGIN, "class")
    return universal(
        (Decision(class_check((*root, name)), f"Login class {requirement}") for name in view.children(*root)),
        complete=view.covered(*root),
        reason=f"All custom classes satisfy {requirement}",
    )


def _login_users(view, mode):
    root = (*LOGIN, "user")
    users = view.children(*root)
    if mode == "remote":
        aaa = _ext_aaa(view)
        if aaa is False:
            return _na("No external AAA method configured")
        if aaa is None:
            return _review("External AAA applicability unresolved", "effective authentication order", applicability="APPLICABILITY_UNKNOWN")
    decisions = []
    builtin_users = 0
    for user in users:
        path = (*root, user)
        if mode == "keys":
            has_key = _any(*(view.has(*path, "authentication", key) for key in SSH_USER_KEY_TYPES))
            allowed = view.context.automation_accounts
            valid = True if has_key is False or allowed is not None and user in allowed else False if has_key is True and allowed is not None else None
            decisions.append(result(valid, "SSH user keys forbidden except for approved automation accounts"))
            continue
        class_path = (*path, "class")
        name = view.scalar(*class_path)
        if mode == "present":
            value = False if view.has(*class_path) is False else None
            if name:
                value = True if name in BUILTIN_CLASSES else view.has(*LOGIN, "class", name)
        else:
            builtin_users += name in BUILTIN_CLASSES
            value = None if name is None else name not in BUILTIN_CLASSES or user == view.context.emergency_account
            if value is False and view.context.emergency_account is None:
                value = None
        decisions.append(result(value, "Required user class and emergency-account exception"))
    if mode in {"custom", "remote"} and builtin_users > 1:
        return result(False, "More than one account uses a predefined login class")
    if mode == "remote":
        templates = {
            f.path[len(root)] for f in view.facts(*root, "*")
            if f.annotations.get("reserved_remote_template") is True
        }
        if len(templates) == 1:
            template = (*root, next(iter(templates)))
            decisions.append(result(_all(view.has(*template, "class"), view.has(*template, "uid")),
                                    "Remote login template has a class and UID"))
        else:
            decisions.append(result(False if not templates and view.covered(*root) else None, "A unique remote login template is configured"))
    if mode in {"keys", "custom"} and not users and view.covered(*root):
        return result(True, "No prohibited user authentication or class in the complete inventory")
    return universal(decisions, complete=view.covered(*root))


def _ntp_version(view):
    def version(path):
        return _scalar_condition(view, (*path, "version"), lambda item: item == "4",
                                 missing_value=True if _historical_mx(view) else None)

    return _objects(view, (*NTP, "server"), version, "Every NTP server uses protocol version four")


def _ntp_auth(view, *, distinct=False):
    server = (*NTP, "server")
    servers = view.children(*server)
    seen = set()
    decisions = []
    for name in servers:
        path = (*server, name, "key")
        key = view.scalar(*path)
        if key is None:
            decisions.append(result(False if view.has(*path) is False else None, "NTP server requires a key reference"))
            continue
        duplicate = key in seen and distinct
        seen.add(key)
        key_path = (*NTP, "authentication-key", key)
        value = _all(not duplicate, view.has(*key_path, "type"), view.has(*key_path, "value", "[configured]"))
        trust = view.has(*NTP, "trusted-key")
        authorized = True if key in _choices(view, (*NTP, "trusted-key")) and trust is True else False if view.covered(*NTP, "trusted-key") else None
        decisions.append(result(_all(value, authorized), "NTP key is defined, trusted and distinct when required"))
    return universal(decisions, complete=view.covered(*server))


def _ntp_algorithms(view):
    root = (*NTP, "authentication-key")

    return _objects(view, root, lambda path: _scalar_condition(view, (*path, "type"),
                    lambda value: value.lower() == "sha2-256"), "NTP authentication keys use SHA2-256")


def _ntp_boot(view):
    boot = view.has(*NTP, "boot-server")
    if boot is not True:
        return result(boot, "NTP boot-server must be configured")
    return _review("Boot-server is configured; boot-time connectivity is unproven", "boot-time routing, OOB reachability and DNS resolution")


def _external_ntp(view, count):
    path = (*NTP, "server")
    local_addresses = set(_interface_addresses(view))
    address_scope_complete = all(view.covered(domain) for domain in ("interfaces", "routing-instances", "logical-systems"))
    external = set()
    unresolved = False
    hostname = (view.scalar("system", "host-name") or "").rstrip(".").lower()
    for name in view.children(*path):
        if view.has(*path, name) is not True:
            unresolved = True
            continue
        if name.rstrip(".").lower() in {"localhost", hostname}:
            continue
        try:
            address = ip_address(name)
        except ValueError:
            unresolved = True
            continue
        mapped = getattr(address, "ipv4_mapped", None)
        if address.is_loopback or address.is_unspecified or address in local_addresses or (
            mapped is not None and (mapped.is_loopback or mapped.is_unspecified or mapped in local_addresses)
        ):
            continue
        if not address_scope_complete:
            unresolved = True
            continue
        external.add(address)
    if len(external) >= count:
        return result(True, f"At least {count} distinct external NTP servers")
    return result(False if view.covered(*path) and not unresolved else None,
                  f"At least {count} distinct external NTP servers",
                  missing=("effective server identities and complete local interface addresses",))


def _aaa_servers(view, setting=None):
    paths = tuple(("system", service) for service in ("radius-server", "tacplus-server"))
    if setting is None:
        return result(_any(*(view.has(*path, "*") for path in paths)), "At least one external AAA server is configured")
    suffix = (setting, "[configured]") if setting == "secret" else (setting,)
    decisions = [
        _configured(view, (*path, server, *suffix), f"AAA server requires {setting}")
        for path in paths for server in view.children(*path)
    ]
    return universal(decisions, complete=all(view.covered(*path) for path in paths))


def _root_keys(view):
    values = tuple(view.has(*ROOT, key) for key in SSH_USER_KEY_TYPES)
    return result(_negate(_any(*values)), "Root SSH keys are prohibited")


SSH = (*SERVICES, "ssh")
JWEB = (*SERVICES, "web-management")
JWEB_TLS = (*JWEB, "https")
REST = (*SERVICES, "rest")
REST_TLS = (*REST, "https")
NETCONF = (*SERVICES, "netconf", "ssh")
XNM = (*SERVICES, "xnm-ssl")
AUX = (*SYSTEM, "ports", "auxiliary")
CONSOLE = (*SYSTEM, "ports", "console")

SSH_AES_GCM = frozenset({"aes128-gcm@openssh.com", "aes256-gcm@openssh.com"})
SSH_CIPHERS = SSH_AES_GCM | {
    "3des-cbc", "aes128-cbc", "aes128-ctr", "aes192-cbc", "aes192-ctr", "aes256-cbc", "aes256-ctr",
}
SSH_SUITE_B_KEX = frozenset({"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"})
SSH_KEX = SSH_SUITE_B_KEX | {"curve25519-sha256", "curve25519-sha256@libssh.org", "group-exchange-sha2"}
SSH_MAC = frozenset({"hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"})
REST_SUITE_B = frozenset({"ecdhe-rsa-with-aes-128-gcm-sha256", "ecdhe-rsa-with-aes-256-gcm-sha384"})


def _qualified_classic_release(view):
    model, version = view.qualified_platform()
    if model is None or not re.fullmatch(r"(?:mx\d+|vmx)", model, re.I) or not version:
        return None, None
    release = re.fullmatch(r"(\d+)\.(\d+)R(\d+)(?:[.\-][A-Za-z0-9.\-]+)?", version)
    return (model, tuple(map(int, release.groups()))) if release else (None, None)


def _ssh_version(view):
    path = (*SSH, "protocol-version")
    if view.has(*path) is False:
        _, version = _qualified_classic_release(view)
        if version and version >= (11, 4, 1):
            return result(True, "SSH version 2 is the documented default from Junos 11.4")
        return _review("Absent SSH protocol-version requires a qualified Junos default", "model and release for the effective SSH protocol")
    return _list_rule(view, path, lambda value: value == "v2",
                      "The effective SSH protocol inventory must contain only version 2")


def _ssh_root_login(view):
    path = (*SSH, "root-login")
    if view.document.source_kind == "candidate":
        return _review("Candidate SSH configuration does not establish the active root login policy",
                       "non-candidate SSH configuration", applicability="APPLICABILITY_UNKNOWN")
    service = _listener_state(view, SSH)
    if service is False:
        return _na("SSH is explicitly disabled")

    if view.has(*SSH) is True and view.has(*path) is True:
        facts = view.facts(*path)
        prefix_length = len(view.base) + len(path)
        values = {f.path[prefix_length:] for f in facts}
        if len(values) != 1:
            return _review("Conflicting SSH root login directives", "one effective root-login value")
        value = next(iter(values))
        if value in {("allow",), ("deny-password",)}:
            # A local statement cannot be superseded by ordinary inheritance.
            # An inherited value in an incomplete export may have a local override.
            if service is True or _local_static_witness(view, path, suffix_length=1):
                return result(False, "CIS static configuration: the SSH root-login directive does not deny all root logins. Runtime access is unverified.")
        elif value == ("deny",) and service is True:
            return result(True, "CIS static configuration: SSH root-login denies root access")
        if value not in {("allow",), ("deny-password",), ("deny",)}:
            return _review("Unrecognized SSH root login directive", "one supported root-login value")
        return _review("The declared SSH root login policy lacks sufficient scope qualification",
                       "effective SSH configuration and local overrides")

    if service is not True or view.has(*path) is not False:
        return _review("SSH root login applicability or effective configuration is unresolved",
                       "effective SSH configuration and root-login policy", applicability="APPLICABILITY_UNKNOWN")
    model, version = _qualified_classic_release(view)
    if model and model.startswith("mx") and version >= (17, 4, 1):
        return result(True, "SSH root-login deny is documented on MX from Junos 17.4R1")
    if model in {"mx240", "mx480", "mx960", "mx2010", "mx2020"} and version:
        return result(False, "SSH root-login allow is the documented default for this older MX release")
    return _review("Absent SSH root-login requires a qualified MX default", "model and release for the effective SSH root-login policy")


def _ssh_hostkey(view, *, suite_b=False):
    path = (*SSH, "hostkey-algorithm")
    disabled = ("ssh-dss", "ssh-rsa", "ssh-ed25519") if suite_b else ("ssh-dss",)
    values = _choices(view, path)
    state = view.has(*path)
    if state is None:
        return _review("SSH hostkey configuration unresolved", "/".join(path))
    conflicts = {item for item in disabled if item in values and f"no-{item}" in values}
    if conflicts:
        return _review("Contradictory SSH hostkey settings", "effective server hostkey algorithms")
    valid = all(f"no-{item}" in values for item in disabled)
    if suite_b and "no-ssh-ecdsa" in values:
        valid = False
    return result(valid, "SSH hostkey restrictions for the selected requirement")


def _tls(view, path):
    http = _listener_state(view, (*path, "http"), default=False)
    tls = _listener_state(view, (*path, "https"), default=False)
    return result(_all(_negate(http), tls), "The configured management service only uses HTTPS")


def _pki(view, kind):
    if kind == "jweb":
        path = (*JWEB_TLS, "pki-local-certificate")
    elif kind == "rest":
        path = (*REST_TLS, "server-certificate")
    else:
        path = (*REST_TLS, "mutual-authentication")
    configured = view.has(*path)
    if configured is not True:
        return result(configured, "An effective PKI reference must be configured")
    if kind == "mutual":
        profile = view.scalar(*path)
        if profile is None:
            profile = view.scalar(*path, "ca-profile")
        if profile is None:
            return _review("Mutual TLS CA reference is ambiguous", "effective CA profile identifier")
        if view.has("security", "pki", "ca-profile", profile) is False:
            return result(False, "Mutual TLS references a missing CA profile")
        status = view.ca_profile_proof(profile)
        return result(status, "The configured mutual TLS profile uses an installed and approved CA",
                      missing=("installed CA certificate and approved CA",) if status is None else ())
    certificate = view.scalar(*path)
    if certificate is None:
        return _review("TLS certificate reference is ambiguous", "effective certificate identifier")
    if kind == "jweb":
        if view.has(*JWEB_TLS, "system-generated-certificate") is True:
            return _review("Conflicting J-Web certificate selections", "effective certificate selection")
        return result(True, "J-Web HTTPS has an explicit PKI certificate reference")

    binding = view.qualified_pki_binding(certificate)
    if binding is not True:
        return _review("REST TLS certificate lacks a qualified device-store binding", "matching certificate-store and public-chain observations")
    status = view.certificate_proof(certificate)
    return result(status, "The installed REST certificate chains to an approved external CA at capture time",
                  missing=("installed certificate chain and approved CA",) if status is None else ())


def _jweb_binding(view, *, oob=False):
    return _interface_binding(view, JWEB_TLS, oob=oob)


def _xnm_v3(view):
    support = view.has(*XNM, "sslv3-support")
    if support is True:
        return result(False, "SSLv3 must be disabled for XNM-SSL")
    if support is False:
        _, qualified = view.qualified_platform()
        version = qualified or ""
        release = re.match(r"^(\d+)\.(\d+)", version)
        if release and tuple(map(int, release.groups())) >= (15, 1):
            return result(True, "SSLv3 support option removed in this Junos release")
    return _review("Effective SSLv3 default varies by Junos release", "supported protocol set and release")


def _rest_ciphers(view, *, suite_b=False):
    def acceptable(value):
        lower = value.lower()
        if suite_b:
            return lower in REST_SUITE_B
        components = lower.split("-")
        return not any(part in {"rc4", "3des", "md5", "sha", "sha1"} for part in components)

    suites = _choices(view, (*REST_TLS, "cipher-list")) | _choices(view, (*REST_TLS, "cipher-suites"))
    if any(not acceptable(value) for value in suites) and view.has(*REST_TLS) is True:
        return result(False, "REST HTTPS uses a prohibited cipher suite")
    if not view.covered(*REST_TLS):
        return _review("REST cipher inventory is incomplete", "effective TLS cipher list")
    if not suite_b and any(re.fullmatch(r"(?:[a-z0-9]+-)+with-aes-(?:128|192|256)-(?:cbc|gcm)(?:-sha(?:256|384|512))?", suite.lower()) is None
                           for suite in suites):
        return _review("REST cipher identifier is outside the recognized approved AES suites", "qualified TLS cipher identifiers")
    return result(bool(suites), "REST HTTPS cipher suite list satisfies the selected benchmark profile")


def _rest_sources(view):
    def restricted(value):
        try:
            return ip_network(value, strict=False).prefixlen > 0
        except ValueError:
            return False

    return _list_rule(view, (*REST, "control", "allowed-sources"), restricted, "REST source list is configured and bounded")


def _rest_addresses(view, *, oob=False):
    path = (*REST_TLS, "addresses")
    addresses = _choices(view, path)
    if not addresses:
        return result(False if view.covered(*path) else None, "REST listener has explicit listen addresses")
    if not view.covered(*path):
        return _review("REST address list incomplete", "effective HTTPS listen addresses")
    if oob:
        return result(_oob_match(view, addresses, addresses=True), "REST listens only on addresses of OOB interfaces",
                      missing=("effective address to OOB interface mapping",))
    try:
        parsed = {ip_address(value) for value in addresses}
    except ValueError:
        return _review("Unable to qualify REST listen address", "effective HTTPS addresses")
    if any(address.is_unspecified for address in parsed):
        return result(False, "REST HTTPS must not listen on a wildcard address")
    if not all(view.covered(domain) for domain in ("interfaces", "routing-instances", "logical-systems")):
        return _review("REST addresses require a complete interface mapping", "effective interface addresses")
    return result(parsed.issubset(_interface_addresses(view)), "REST HTTPS listen addresses are configured on interfaces")


def _jweb_http(view):
    default = False if view.has(*JWEB) is True else None
    return _listener_prohibited(view, (*JWEB, "http"), default=default, static_witness=True,
                                static_parent=JWEB)


def _dhcp(view):
    paths = tuple((*SERVICES, service) for service in ("dhcp", "dhcp-local-server"))
    states = tuple(view.has(*path) for path in paths)
    if all(state is False for state in states):
        if _historical_mx(view):
            return result(True, "No DHCP server in the qualified MX configuration")
        return _review("Unconfigured DHCP service has a platform-dependent default", "DHCP service default")
    required = view.context.required_dhcp_service
    if True not in states:
        return _review("Effective DHCP service is unresolved", "DHCP service inventory")
    if required is False:
        return result(False, "An unused DHCP server is enabled")
    pools = (view.has(*paths[0], "pool", "*"), view.has("access", "address-assignment", "pool", "*"))
    checks = [_all(state, pool) for state, pool in zip(states, pools) if state is True]
    value = _all(*checks)
    if value is True and required is None:
        return _review("DHCP server has a pool, but its business need is unverified", "required DHCP pools")
    return result(value, "Each configured DHCP server has pools and a justified need")


def _port_policy(view, port, mode):
    disabled = _any(view.has(*port, "disable"), view.has(*port, "disabled"))
    if mode == "disable":
        if disabled is False and port == AUX and view.has(*port) is False:
            if _historical_mx(view):
                return result(True, "Auxiliary port default is qualified for this platform and release")
            return _review("Auxiliary port default requires model and release qualification", "effective auxiliary port state")
        return result(disabled, "The physical port is disabled")
    if disabled is True:
        return _na("The physical port is disabled")
    if port == AUX and disabled is False and view.has(*port) is False:
        return _na("The auxiliary port is unconfigured and disabled") if _historical_mx(view) else _review(
            "Auxiliary port applicability unresolved", "effective auxiliary port state", applicability="APPLICABILITY_UNKNOWN")
    return _configured(view, (*port, mode), "Required protection on the enabled physical port")


def _syslog_hosts(view, count):
    prefix = ("system", "syslog", "host")
    qualified=set(); possible=set()
    local={str(address) for address in _interface_addresses(view)}
    hostname=(view.scalar('system','host-name') or '').rstrip('.').lower()
    addresses_complete=all(view.covered(domain) for domain in ('interfaces','logical-systems','routing-instances'))
    for host in view.children(*prefix):
        if host.lower().rstrip('.') in {'other-routing-engine','scc','sfc0','scc-master','sfc0-master','localhost',hostname}:
            continue
        try:
            address=ip_address(host)
            identity=str(address)
            if identity in local or address.is_loopback or address.is_unspecified or address.is_multicast:
                continue
        except ValueError:
            identity=host.rstrip('.').lower()
        state=_syslog_selector(view,(*prefix,host),'any',{'info','any'},all_facilities=True)
        if state is not False:possible.add(identity)
        if state is True and addresses_complete:qualified.add(identity)
    reason=f'At least {count} distinct external syslog host(s) cover every facility through info without selective filters; reception is not measured'
    if len(qualified)>=count:return result(True,reason)
    if view.covered(*prefix) and len(possible)<count:return result(False,reason)
    return _review(reason,'resolved selectors, external destinations and complete interface inventory',applicability='APPLICABILITY_UNKNOWN')


def _syslog_selector(view, path, facility, severities, *, all_facilities=False):
    if view.has(*path) is None:return None
    # CIS explicitly excludes restricted destinations from the required quorum.
    if _any(view.has(*path,'match'),view.has(*path,'match-strings')) is True:
        return False
    values={row[0] for row in view.values(*path,facility) if len(row)==1}
    if not values or not values.intersection(severities):
        return False if view.covered(*path) else None
    if len(values)!=1:return None
    if all_facilities:
        from .projection import FACILITIES
        for other in view.children(*path):
            if other not in FACILITIES or other=='any':continue
            rows={row[0] for row in view.values(*path,other) if len(row)==1}
            if 'none' in rows:return False
            # Specific positive thresholds may change the effective coverage.
            # Do not choose a release-dependent precedence without evidence.
            if rows-{'any','info'}:return None
    return True if view.covered(*path) else None


def _syslog_files(view, facility=None):
    prefix = ("system", "syslog", "file")
    if facility:
        states=[_syslog_selector(view,(*prefix,name),facility,{'any'}) for name in view.children(*prefix)]
        return result(True if True in states else None if None in states or not view.covered(*prefix) else False,
                      f'An unfiltered local file captures all {facility} events')
    path=(*prefix,'messages')
    states=(_syslog_selector(view,path,'any',{'critical'}),
            _syslog_selector(view,path,'authorization',{'info'}))
    return result(_all(*states), 'CIS static messages procedure requires active any/critical and authorization/info selectors without selective filters; factory defaults alone are not evidence')


def _autoinstallation(view):
    path = (*SYSTEM, "autoinstallation")
    state = view.has(*path)
    if state is True:
        return result(view.has(*path, "disable"), "Production autoinstallation must be disabled")
    if state is False and _historical_mx(view):
        return result(True, "Autoinstallation absent for historical MX scope")
    return _review("Autoinstallation release or factory configuration is unresolved", "effective autoinstallation state")


def _time_zone(view):
    path = (*SYSTEM, "time-zone")
    state = _scalar_condition(view, path, lambda value: value in {"UTC", "GMT"}, missing_value=True)
    return result(state, "Effective time zone is UTC or GMT with zero offset")


def _hostname(view):
    path = (*SYSTEM, "host-name")
    hostname = view.scalar(*path)
    if hostname is None:
        return _review("Effective hostname is unresolved", "configured or observed hostname")
    if re.search(r"juniper|junos|jun-os", hostname, re.I):
        return result(False, "Hostname identifies the manufacturer or operating system")
    if re.search(r"(?<![a-z])(?:acx|ex|mx|nfx|ptx|qfx|srx)\d+(?!\d)", hostname, re.I):
        return result(False, "Hostname identifies a Juniper platform model")
    if re.search(r"(?<![a-z0-9])(?:jun|acx|ex|mx|nfx|ptx|qfx|srx)(?![a-z0-9])", hostname, re.I):
        return _review("Hostname token may be either a platform family or a naming convention", "approved hostname convention")
    return result(True, "Hostname does not identify the Juniper manufacturer or platform model")


def _source_selection(view):
    enabled = view.has(*SYSTEM, "default-address-selection")
    if enabled is not True:
        return result(enabled, "Default address selection must be enabled")
    has_loopback = _any(*(view.has("interfaces", "lo0", "unit", "*", "family", family, "address", "*") for family in ("inet", "inet6")))
    return result(has_loopback, "Default source address selection uses a configured loopback")


def _hardware_password(view, feature):
    model, _ = view.qualified_platform()
    if model == "vmx":
        return _na("The qualified vMX platform does not have physical Junos control-board ports or PIC consoles")
    if model != "mx240":
        capability = "control-board diagnostic port capability" if feature == "diag-port-authentication" else "physical PIC-console support or chassis modularity"
        return _review("Hardware applicability is unresolved", capability, applicability="APPLICABILITY_UNKNOWN")

    # The MX240 has a required SCB and can accept physical PICs through its FPC.
    path = (*SYSTEM, feature)
    password = _any(view.has(*path, "encrypted-password", "[configured]"), view.has(*path, "plain-text-password", "[configured]"))
    return result(password, "Hardware access is protected by a configured password")


def _login_password_change_type(view):
    path = (*LOGIN, "password", "change-type")
    return _list_rule(view, path, lambda value: value in {"character-set", "character-sets"},
                      "Local passwords require characters from multiple sets")


def _interface_restriction(view, *, oob=False):
    return _on_service(view, ("snmp",), _interface_binding, ("snmp",), oob=oob)


def _radius_protocol(view):
    return _on_service(view, ("system", "radius-server"), _scalar_rule,
                       ("system", "radius-options", "password-protocol"), "mschap-v2")


def _root_password(view):
    return result(_any(view.has(*ROOT, "encrypted-password", "[configured]"), view.has(*ROOT, "plain-text-password", "[configured]")),
                  "Root password is configured; complexity requires separate attestation")


def _ssh_algorithms(view, field, allowed):
    return _list_rule(view, (*SSH, field), allowed.__contains__, f"SSH {field} is an explicit nonempty permitted list")


AUTOMATED_RULES = {
    "3.1.1": partial(_dial_in, mode="caller"),
    "3.1.2": partial(_dial_in, mode="chap"),
    "3.1.3": partial(_dial_in, mode="deny"),
    "3.2.1": partial(_vrrp, check_key=True),
    "3.2.2": partial(_vrrp, check_key=False),
    "3.4": _interface_descriptions,
    "3.5": _proxy_arp,
    "3.8": _loopback_address,
    "3.9": _loopback,
    "3.10": partial(_loopback, filter_input=True),
    "4.1.1": _bgp,
    "4.1.3": partial(_bgp, ttl=True),
    "4.2.1": partial(_isis, requirement="md5"),
    "4.2.2": partial(_isis, requirement="hmac-sha-1"),
    "4.2.3": partial(_isis, requirement="no-authentication-check"),
    "4.2.4": partial(_isis, requirement="loose-authentication-check"),
    "4.2.5": partial(_isis, requirement="no-hello-authentication"),
    "4.2.6": partial(_isis, requirement="no-psnp-authentication"),
    "4.2.7": partial(_isis, requirement="no-csnp-authentication"),
    "4.3.1": partial(_ospf, version=2),
    "4.3.2": partial(_ospf, version=2, sa=True),
    "4.4.1": partial(_ospf, version=3, sa=True),
    "4.5.1": _rip,
    "4.5.2": partial(_rip, reserved=True),
    "4.6.1": _bfd,
    "4.6.2": partial(_bfd, no_loose=True),
    "4.7.1": _ldp,
    "4.7.2": partial(_ldp, aes=True),
    "4.8.1": lambda v: _protocol_key(v, "msdp", "peer"),
    "4.9.1": _send,
    "4.10.1": _router_discovery,
    "4.11.1": lambda v: _protocol_key(v, "rsvp", "interface"),
    "5.1": partial(_snmp_communities, common=True),
    "5.2": _snmp_communities,
    "5.3": _snmp_client_lists,
    "5.4": lambda v: _objects(v, ("snmp", "client-list"), lambda p: v.has(*p, "default", "restrict"),
                               "Default restrict is configured in each SNMP client list"),
    "5.5": _snmp_write,
    "5.6": partial(_snmp_usm, mode="privacy-aes128"),
    "5.7": partial(_snmp_usm, mode="authentication-sha"),
    "5.8": _interface_restriction,
    "5.9": partial(_interface_restriction, oob=True),
    "6.1.1": _accounting,
    "6.1.2": partial(_accounting, event="login"),
    "6.1.3": partial(_accounting, event="change-log"),
    "6.1.4": partial(_accounting, event="interactive-commands"),
    "6.2.1": lambda v: _configured(v, (*ARCHIVE, "transfer-on-commit")),
    "6.2.2": partial(_archives, scp=True),
    "6.2.3": _archives,
    "6.3.1": _aaa_policy,
    "6.3.2": partial(_aaa_policy, fallback=True),
    "6.4.1": partial(_hardware_password, feature="diag-port-authentication"),
    "6.5.1": lambda v: _configured(v, (*SYSTEM, "internet-options", "icmpv4-rate-limit")),
    "6.5.2": lambda v: _when_ipv6(v, lambda: _configured(v, (*SYSTEM, "internet-options", "icmpv6-rate-limit"))),
    "6.5.3": lambda v: _configured(v, (*SYSTEM, "internet-options", "no-source-quench")),
    "6.5.4": lambda v: _configured(v, (*SYSTEM, "internet-options", "tcp-drop-synfin-set")),
    "6.5.5": lambda v: _configured(v, (*SYSTEM, "internet-options", "no-tcp-reset", "drop-all-tcp")),
    "6.6.1.1": lambda v: _number_rule(v, (*LOGIN, "retry-options", "tries-before-disconnect"), maximum=3, default=10),
    "6.6.1.2": lambda v: _number_rule(v, (*LOGIN, "retry-options", "backoff-threshold"), maximum=2, default=2),
    "6.6.1.3": lambda v: _number_rule(v, (*LOGIN, "retry-options", "backoff-factor"), minimum=5, default=5),
    "6.6.1.4": lambda v: _number_rule(v, (*LOGIN, "retry-options", "minimum-time"), minimum=20, default=20),
    "6.6.1.5": lambda v: _number_rule(v, (*LOGIN, "retry-options", "lockout-period"), minimum=30),
    "6.6.2": partial(_login_users, mode="present"),
    "6.6.3": partial(_login_classes, requirement="idle-timeout"),
    "6.6.4": partial(_login_classes, requirement="permissions"),
    "6.6.5": partial(_login_classes, requirement="start shell"),
    "6.6.6": partial(_login_users, mode="custom"),
    "6.6.7": partial(_login_users, mode="remote"),
    "6.6.8": lambda v: _configured(v, (*LOGIN, "message", "[present]")),
    "6.6.9": _login_password_change_type,
    "6.6.10": lambda v: _number_rule(v, (*LOGIN, "password", "minimum-changes"), minimum=4),
    "6.6.11": lambda v: _number_rule(v, (*LOGIN, "password", "minimum-length"), minimum=10, default_varies=True),
    "6.6.12": lambda v: _scalar_rule(v, (*LOGIN, "password", "format"), "sha512"),
    "6.6.13": partial(_login_users, mode="keys"),
    "6.7.1": partial(_external_ntp, count=1),
    "6.7.2": partial(_external_ntp, count=3),
    "6.7.3": _ntp_boot,
    "6.7.4": _ntp_version,
    "6.7.5": _ntp_auth,
    "6.7.6": partial(_ntp_auth, distinct=True),
    "6.7.7": _ntp_algorithms,
    "6.8.1": _aaa_servers,
    "6.8.2": partial(_aaa_servers, setting="secret"),
    "6.8.4": _radius_protocol,
    "6.8.5": partial(_aaa_servers, setting="source-address"),
    "6.9.1": _root_password,
    "6.9.3": _root_keys,
    "6.10.1.2": lambda v: _on_service(v, SSH, _ssh_version, static_witness=(*SSH, "protocol-version")),
    "6.10.1.3": lambda v: _on_service(v, SSH, _number_rule, (*SSH, "connection-limit"),
                                     maximum=10, default=75, static_witness=(*SSH, "connection-limit")),
    "6.10.1.4": lambda v: _on_service(v, SSH, _number_rule, (*SSH, "rate-limit"),
                                     maximum=4, default=150, static_witness=(*SSH, "rate-limit")),
    "6.10.1.5": _ssh_root_login,
    "6.10.1.6": lambda v: _on_service(v, SSH, _ssh_algorithms, "ciphers", SSH_CIPHERS,
                                     static_witness=(*SSH, "ciphers")),
    "6.10.1.7": lambda v: _on_service(v, SSH, _ssh_algorithms, "ciphers", SSH_AES_GCM),
    "6.10.1.8": lambda v: _on_service(v, SSH, _ssh_algorithms, "macs", SSH_MAC),
    "6.10.1.9": lambda v: _on_service(v, SSH, _ssh_algorithms, "key-exchange", SSH_KEX),
    "6.10.1.10": lambda v: _on_service(v, SSH, _ssh_algorithms, "key-exchange", SSH_SUITE_B_KEX),
    "6.10.1.11": lambda v: _on_service(v, SSH, _ssh_hostkey),
    "6.10.1.12": lambda v: _on_service(v, SSH, _ssh_hostkey, suite_b=True),
    "6.10.2.1": _jweb_http,
    "6.10.2.2": lambda v: _on_service(v, JWEB, _tls, JWEB),
    "6.10.2.3": lambda v: _on_service(v, JWEB_TLS, _pki, "jweb"),
    "6.10.2.4": lambda v: _on_service(v, JWEB, _number_rule, (*JWEB, "session", "idle-timeout"),
                                     maximum=15, static_witness=(*JWEB, "session", "idle-timeout")),
    "6.10.2.5": lambda v: _on_service(v, JWEB, _number_rule, (*JWEB, "session", "session-limit"),
                                     maximum=5, default_varies=True, static_witness=(*JWEB, "session", "session-limit")),
    "6.10.2.6": lambda v: _on_service(v, JWEB_TLS, _jweb_binding),
    "6.10.2.7": lambda v: _on_service(v, JWEB_TLS, _jweb_binding, oob=True),
    "6.10.3.1": lambda v: _listener_prohibited(v, (*SERVICES, "xnm-clear-text"), default=False, static_witness=True),
    "6.10.3.2": lambda v: _on_service(v, XNM, _number_rule, (*XNM, "connection-limit")),
    "6.10.3.3": lambda v: _on_service(v, XNM, _number_rule, (*XNM, "rate-limit")),
    "6.10.3.4": lambda v: _on_service(v, XNM, _xnm_v3),
    "6.10.4.1": lambda v: _on_service(v, NETCONF, _number_rule, (*NETCONF, "rate-limit")),
    "6.10.4.2": lambda v: _on_service(v, NETCONF, _number_rule, (*NETCONF, "connection-limit")),
    "6.10.5.1": lambda v: _listener_prohibited(v, (*REST, "http"), default=False,
                                              static_witness=True, static_parent=REST),
    "6.10.5.2": lambda v: _on_service(v, REST, _tls, REST),
    "6.10.5.3": lambda v: _on_service(v, REST_TLS, _pki, "rest"),
    "6.10.5.4": lambda v: _on_service(v, REST_TLS, _pki, "mutual"),
    "6.10.5.5": lambda v: _on_service(v, REST_TLS, _rest_ciphers),
    "6.10.5.6": lambda v: _on_service(v, REST_TLS, _rest_ciphers, suite_b=True),
    "6.10.5.7": lambda v: _on_service(v, REST, _prohibited, (*REST, "enable-explorer"),
                                     static_witness=(*REST, "enable-explorer"), witness_length=0),
    "6.10.5.8": lambda v: _on_service(v, REST, _rest_sources),
    "6.10.5.9": lambda v: _on_service(v, REST, _number_rule, (*REST, "control", "connection-limit")),
    "6.10.5.10": lambda v: _on_service(v, REST_TLS, _rest_addresses),
    "6.10.5.11": lambda v: _on_service(v, REST_TLS, _rest_addresses, oob=True),
    "6.10.6": lambda v: _static_service_prohibited(v, (*SERVICES, "telnet")),
    "6.10.7": lambda v: _listener_prohibited(v, (*SERVICES, "reverse", "telnet"), default=False),
    "6.10.8": lambda v: _static_service_prohibited(v, (*SERVICES, "ftp")),
    "6.10.9": lambda v: _static_service_prohibited(v, (*SERVICES, "finger")),
    "6.10.10": _dhcp,
    "6.11.1": partial(_port_policy, port=AUX, mode="disable"),
    "6.11.2": partial(_port_policy, port=AUX, mode="insecure"),
    "6.11.3": partial(_port_policy, port=CONSOLE, mode="disable"),
    "6.11.4": partial(_port_policy, port=CONSOLE, mode="insecure"),
    "6.11.5": partial(_port_policy, port=CONSOLE, mode="log-out-on-disconnect"),
    "6.12.1": partial(_syslog_hosts, count=1),
    "6.12.2": partial(_syslog_hosts, count=2),
    "6.12.3": partial(_syslog_files, facility="firewall"),
    "6.12.4": partial(_syslog_files, facility="authorization"),
    "6.12.5": partial(_syslog_files, facility="interactive-commands"),
    "6.12.6": _syslog_files,
    "6.13": _autoinstallation,
    "6.14": lambda v: _configured(v, (*SYSTEM, "encrypt-configuration-files")),
    "6.15": lambda v: _configured(v, (*SYSTEM, "no-multicast-echo")),
    "6.16": lambda v: _configured(v, (*SYSTEM, "no-ping-record-route")),
    "6.17": lambda v: _configured(v, (*SYSTEM, "no-ping-time-stamp")),
    "6.18": _time_zone,
    "6.19": _hostname,
    "6.20": _source_selection,
    "6.21": lambda v: _configured(v, (*SYSTEM, "no-redirects")),
    "6.22": lambda v: _when_ipv6(v, lambda: _configured(v, (*SYSTEM, "no-redirects-ipv6"))),
    "6.23": partial(_hardware_password, feature="pic-console-authentication"),
}
