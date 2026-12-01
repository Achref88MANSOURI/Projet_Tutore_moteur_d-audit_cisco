"""Apply validated XE IKEv2 configuration commands in source order."""
from normalizer.common.collections import collection, owned_entries, publish_entries
from parser.ikev2_commands import PREFIX, decode
from schemas.router_contract_v1 import (
    Crypto, IKEv2Authentication, IKEv2Credential, IKEv2Keyring, IKEv2Peer,
    IKEv2Policy, IKEv2Profile, IKEv2Selector,
)


OBJECTS = {
    'policy': ('ikev2_policies', IKEv2Policy),
    'profile': ('ikev2_profiles', IKEv2Profile),
    'keyring': ('ikev2_keyrings', IKEv2Keyring),
}


def _find(owner, field, path, name):
    return next(((item, f'{path}/{field}/{i}') for i, item in enumerate(getattr(owner, field) or ())
                 if item.name == name), (None, None))


def _declare(state, owner, field, path, model, name, line, *, remove=False):
    if remove:
        entries = owned_entries(state, owner, field, path + '/' + field)
        publish_entries(state, owner, field, path + '/' + field,
                        [(item, sources) for item, sources in entries if item.name != name])
        return
    item, pointer = _find(owner, field, path, name)
    if item is None:
        items = collection(owner, field)
        pointer = f'{path}/{field}/{len(items)}'
        items.append(model(name=name))
    state.bind(pointer + '/name', line)


def _scalar(state, owner, path, field, value, line, *, remove=False, reset=False):
    if not remove:
        state.unbind(path + '/' + field)
        state.assign(owner, field, value, path, line)
        if hasattr(value, 'model_dump'):
            from normalizer.common.configured import leaves
            for relative, _ in leaves(value):
                state.bind(path + '/' + field + relative, line)
    elif reset or getattr(owner, field) == value:
        setattr(owner, field, None)
        state.unbind(path + '/' + field)


def _entry(state, owner, path, field, value, line, *, remove=False, identity=None, matches=None):
    path += '/' + field
    entries = owned_entries(state, owner, field, path)
    identity = identity or (lambda item: item)
    entries = [(item, sources) for item, sources in entries
               if not (matches(item) if matches else identity(item) == identity(value))]
    if not remove:
        from normalizer.common.configured import leaves
        entries.append((value, {key.lstrip('/'): line for key, _ in leaves(value)}))
    publish_entries(state, owner, field, path, entries)


def _peer_field(state, peer, path, rule, values, decoded, line):
    remove = rule.endswith(('_remove', '_reset', '_no', '_default'))
    if rule.startswith('peer_key'):
        direction = values['direction']
        if remove and direction != 'symmetric' and any(
                key.direction == 'symmetric' for key in peer.credentials or ()):
            # Cisco documents directed removal for an asymmetric key pair.
            # A direction-specific reset on symmetric material needs qualification.
            state.uncertain.add(line)
            return
        value = IKEv2Credential(direction=direction, configured=True, format=values.get('credential_format'))
        _entry(state, peer, path, 'credentials', value, line, remove=remove,
               matches=lambda item: item.direction == direction or (not remove and
                       (direction == 'symmetric' or item.direction == 'symmetric')))
    elif rule.startswith(('peer_address', 'peer_identity', 'peer_hostname')):
        field = rule.split('_')[1]
        value = IKEv2Selector.model_validate(decoded) if isinstance(decoded, dict) else values.get('name', decoded)
        _scalar(state, peer, path, field, value, line, remove=remove, reset=rule.endswith('_reset'))


def _profile_field(state, profile, path, rule, values, decoded, line):
    remove = rule.endswith(('_remove', '_remove_kind', '_reset'))
    if rule.startswith('profile_keyring'):
        name, kind = values['name'], values['keyring_kind']
        if not remove or (profile.keyring_reference, profile.keyring_kind) == (name, kind):
            _scalar(state, profile, path, 'keyring_reference', name, line, remove=remove)
            _scalar(state, profile, path, 'keyring_kind', kind, line, remove=remove)
    elif rule.startswith('profile_auth'):
        auth = IKEv2Authentication.model_validate(decoded)
        if values['direction'] == 'local':
            if not remove or (profile.local_authentication and profile.local_authentication.method == auth.method):
                _scalar(state, profile, path, 'local_authentication', auth, line, remove=remove, reset=True)
        else:
            _entry(state, profile, path, 'remote_authentication', auth, line, remove=remove,
                   identity=lambda item: item.method)
    elif rule.startswith('profile_identity'):
        selector = IKEv2Selector.model_validate(decoded) if decoded else None
        if rule.startswith('profile_identity_remote'):
            _entry(state, profile, path, 'remote_identities', selector, line, remove=remove)
        else:
            _scalar(state, profile, path, 'local_identity', selector, line, remove=remove,
                    reset=rule.endswith('_reset'))
    elif rule.startswith('profile_ivrf'):
        _scalar(state, profile, path, 'ivrf', values['name'], line, remove=remove)


def apply(state, record):
    cli_rule, values, line = record['rule'], record['values'], record['source_line']
    rule = cli_rule.removeprefix(PREFIX)
    root = state.records.get(record['root_line'])
    if not root or not state.validation.get(record['root_line'], {}).get('valid'):
        return
    root_rule = root['rule'].removeprefix(PREFIX)
    kind = root_rule.removesuffix('_remove')
    vpn = state.c.vpn
    path = 'vpn/crypto'
    if rule.startswith('prf'):
        if vpn.crypto is None:
            return
        for i, proposal in enumerate(vpn.crypto.proposals or ()):
            if proposal.kind == 'ikev2_proposal' and proposal.name == root['values']['name']:
                from .vpn import replace_crypto_field
                replace_crypto_field(state, proposal, 'prf_algorithms', decode(cli_rule, values),
                                     f'{path}/proposals/{i}', line)
                state.consumed[line].update(values)
                return
        return
    if kind not in OBJECTS:
        return
    field, model = OBJECTS[kind]
    if vpn.crypto is None:
        vpn.crypto = Crypto()
    name = root['values']['name']
    if line == record['root_line']:
        _declare(state, vpn.crypto, field, path, model, name, line, remove=root_rule != kind)
    else:
        item, item_path = _find(vpn.crypto, field, path, name)
        if item is None:
            return
        decoded = decode(cli_rule, values)
        remove = rule.endswith('_remove')
        if rule.startswith('match_fvrf'):
            _scalar(state, item, item_path, 'match_fvrf', values['name'], line, remove=remove)
        elif kind == 'policy':
            output = 'proposal_references' if rule.startswith('policy_proposal') else 'match_local_addresses'
            _entry(state, item, item_path, output, values.get('name', decoded), line, remove=remove)
        elif kind == 'profile':
            _profile_field(state, item, item_path, rule, values, decoded, line)
        elif rule in ('peer', 'peer_remove'):
            _declare(state, item, 'peers', item_path, IKEv2Peer, values['name'], line, remove=remove)
        else:
            parent_line = record['context_lines'][-1]
            parent = state.records.get(parent_line)
            if not parent or not state.validation.get(parent_line, {}).get('valid'):
                return
            peer, peer_path = _find(item, 'peers', item_path, parent['values']['name'])
            if peer is None:
                return
            _peer_field(state, peer, peer_path, rule, values, decoded, line)
    state.consumed[line].update(values)
