"""Resolve explicit configuration references without choosing IKE policy or peer."""
from collections import defaultdict
from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class VPNRelation:
    kind: str
    path: tuple[str, ...]
    status: Literal['RESOLVED', 'REFERENCE_ABSENT', 'UNRESOLVED_REFERENCE',
                    'CONTRADICTORY_REFERENCE', 'DYNAMIC_SELECTION', 'COVERAGE_UNKNOWN']
    targets: tuple[tuple[str, ...], ...] = ()


CRYPTO = ('vpn', 'crypto')
TUNNELS = ('vpn', 'tunnels')


def resolve_vpn(facts):
    if not facts.trusted:
        return ()
    relations = []

    def inventory(path, *, kind=None):
        result = defaultdict(list)
        for index, row in enumerate(facts.value(path) or ()):
            if kind is None or row.get('kind') == kind:
                result[row['name']].append(path + (str(index), 'name'))
        return result

    def reference(kind, path, value, inventory, *families):
        targets = tuple(inventory.get(value, ()))
        if not facts.no_gap(*families):
            status = 'COVERAGE_UNKNOWN'
        elif len(targets) > 1:
            status = 'CONTRADICTORY_REFERENCE'
        elif targets:
            status = 'RESOLVED'
        elif not facts.complete:
            status = 'COVERAGE_UNKNOWN'
        else:
            status = 'UNRESOLVED_REFERENCE' if value is not None else 'REFERENCE_ABSENT'
        relations.append(VPNRelation(kind, path, status, targets))

    ike, ipsec, tunnel = 'xe17_vpn_ikev2', 'xe17_vpn_ipsec', 'xe17_vpn_tunnel'
    profiles = inventory(CRYPTO + ('ipsec_profiles',))
    ike_profiles = inventory(CRYPTO + ('ikev2_profiles',))
    keyrings = inventory(CRYPTO + ('ikev2_keyrings',))
    proposals = inventory(CRYPTO + ('proposals',), kind='ikev2_proposal')
    transforms = inventory(CRYPTO + ('proposals',), kind='ipsec_transform_set')

    for i, row in enumerate(facts.value(TUNNELS) or ()):
        target = row.get('ipsec_profile_reference')
        if row['technology'] == 'ipsec' or target:
            reference('tunnel_ipsec_profile', TUNNELS + (str(i), 'ipsec_profile_reference'),
                      target, profiles, tunnel, ipsec)
    for i, row in enumerate(facts.value(CRYPTO + ('ipsec_profiles',)) or ()):
        path = CRYPTO + ('ipsec_profiles', str(i))
        names = row.get('proposal_references') or ()
        if not names:
            reference('ipsec_transform_set', path + ('proposal_references',), None, transforms, ipsec)
        for j, name in enumerate(names):
            reference('ipsec_transform_set', path + ('proposal_references', str(j)), name, transforms, ipsec)
        name = row.get('ike_profile_reference')
        if row.get('ike_profile_version') == 2:
            reference('ipsec_ikev2_profile', path + ('ike_profile_reference',), name, ike_profiles, ipsec, ike)
        elif row.get('ike_profile_version') is None:
            status = 'COVERAGE_UNKNOWN' if name or not facts.no_gap(ipsec) else 'DYNAMIC_SELECTION'
            relations.append(VPNRelation('ipsec_ikev2_profile', path + ('ike_profile_reference',), status))
    for i, row in enumerate(facts.value(CRYPTO + ('ikev2_profiles',)) or ()):
        path = CRYPTO + ('ikev2_profiles', str(i))
        name = row.get('keyring_reference')
        if row.get('keyring_kind') == 'aaa':
            relations.append(VPNRelation('ikev2_keyring', path + ('keyring_reference',), 'DYNAMIC_SELECTION'))
        elif name or any(auth.get('method') == 'pre-share' and not auth.get('credential_configured')
                         for auth in ((row.get('local_authentication') or {}),
                                      *(row.get('remote_authentication') or ()))):
            reference('ikev2_keyring', path + ('keyring_reference',), name, keyrings, ike)
        relations.append(VPNRelation('ikev2_policy_selection', path + ('name',), 'DYNAMIC_SELECTION'))
    for i, row in enumerate(facts.value(CRYPTO + ('ikev2_keyrings',)) or ()):
        path = CRYPTO + ('ikev2_keyrings', str(i), 'peers')
        peers = tuple(path + (str(j), 'name') for j, _ in enumerate(row.get('peers') or ()))
        status = ('COVERAGE_UNKNOWN' if not facts.no_gap(ike) else 'RESOLVED' if peers else
                  'REFERENCE_ABSENT' if facts.complete else 'COVERAGE_UNKNOWN')
        relations.append(VPNRelation('ikev2_keyring_peers', path, status, peers))
    for i, row in enumerate(facts.value(CRYPTO + ('ikev2_policies',)) or ()):
        path = CRYPTO + ('ikev2_policies', str(i), 'proposal_references')
        names = row.get('proposal_references') or ()
        if not names:
            status = 'DYNAMIC_SELECTION' if facts.no_gap(ike) else 'COVERAGE_UNKNOWN'
            relations.append(VPNRelation('ikev2_proposal', path, status))
        for j, name in enumerate(names):
            if name == 'default' and not proposals.get(name) and facts.no_gap(ike):
                relations.append(VPNRelation('ikev2_proposal', path + (str(j),), 'DYNAMIC_SELECTION'))
            else:
                reference('ikev2_proposal', path + (str(j),), name, proposals, ike)
    return tuple(relations)


def ikev2_authentication_coverage(facts, relations):
    """Describe configured PSK material without predicting the selected peer."""
    if not facts.trusted:
        return ()
    ring_links = {r.path: r for r in relations if r.kind == 'ikev2_keyring'}
    peer_inventory = {}
    checks = []
    for i, profile in enumerate(facts.value(CRYPTO + ('ikev2_profiles',)) or ()):
        local = profile.get('local_authentication') or {}
        remote = profile.get('remote_authentication') or ()
        psk = [(direction, auth) for direction, methods in (('local', (local,)), ('remote', remote))
               for auth in methods if auth.get('method') == 'pre-share']
        if not psk:
            continue
        if not facts.no_gap('xe17_vpn_ikev2'):
            checks.append('IKEv2 command coverage incomplete')
            continue
        directions = frozenset(direction for direction, auth in psk if not auth.get('credential_configured'))
        if not directions:
            checks.append('inline PSK material represented')
            continue
        if profile.get('keyring_kind') == 'aaa':
            checks.append('AAA supplies PSK dynamically')
            continue
        path = CRYPTO + ('ikev2_profiles', str(i), 'keyring_reference')
        link = ring_links[path]
        if link.status != 'RESOLVED':
            checks.append('PSK keyring ' + link.status.lower().replace('_', ' '))
            continue
        ring_path = link.targets[0][:-1]
        if ring_path not in peer_inventory:
            peers = facts.value(ring_path + ('peers',)) or ()
            peer_inventory[ring_path] = {
                (any(peer.get(field) for field in ('address', 'hostname', 'identity')),
                 frozenset(key['direction'] for key in peer.get('credentials') or () if key.get('configured')))
                for peer in peers
            }
        candidates = peer_inventory[ring_path]
        usable = {keys for selected, keys in candidates if selected}
        matched = {keys for keys in usable if 'symmetric' in keys or directions <= keys}
        if not facts.complete:
            checks.append('PSK peer inventory not qualified as complete')
        elif not usable:
            checks.append('no represented PSK peer with a lookup selector')
        elif not matched:
            checks.append('no represented lookup candidate with every required PSK direction')
        elif matched != usable or any(not selected for selected, _ in candidates):
            checks.append('PSK directions or selectors incomplete for some peer declarations')
        else:
            checks.append('PSK directions represented for every declared lookup candidate')
    return tuple(checks)
