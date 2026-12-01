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
