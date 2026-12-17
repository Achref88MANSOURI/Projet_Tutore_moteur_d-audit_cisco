"""IOS IPv4 configuration scope. No inference from names or topology clues."""


def ipv4_candidate(interface):
    ip = interface.get('ipv4') or {}
    return interface.get('kind') != 'loopback' and bool(
        ip.get('addresses') or ip.get('unnumbered_interface') or ip.get('assignment_method') == 'dhcp')


def ambiguous_address(interface):
    ip = interface.get('ipv4') or {}
    return (interface.get('kind') != 'loopback' and not ipv4_candidate(interface)
            and ip.get('assignment_method') is not None)
