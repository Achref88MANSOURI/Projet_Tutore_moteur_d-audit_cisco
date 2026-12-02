"""Cisco IOS SNMP name/value displays; raw credentials never leave this module.

Formats: Cisco IOS SNMP Support Command Reference, show snmp* examples.
Unknown lines/fields prevent exhaustive inventory claims. Empty CLI is not absence.
"""
import hashlib
from ipaddress import ip_address
import re

from schemas.operational_evidence_v1 import (
    ObservedField, ParserResult, SNMPACL, SNMPCommunity, SNMPGroup, SNMPHost,
    SNMPRemoteEngine, SNMPUser,
)

AGENT_DISABLED = '%snmp agent not enabled'


def pseudonym(value):
    return 'snmp-' + hashlib.sha256(value.encode('utf-8')).hexdigest()


def privacy(value):
    token = re.sub(r'[\s-]', '', value or '').upper()
    return token if token in {'AES128', 'AES192', 'AES256', 'DES', '3DES', 'NONE'} else 'UNKNOWN'


def _engine(value):
    token = value.upper()
    return token if re.fullmatch(r'(?:[0-9A-F]{2}){5,32}', token) else None


def _state(values):
    states = []
    for key in ('storage-type', 'rowstatus', 'row status'):
        value = values.get(key, '')
        match = re.search(r'\b(active|inactive|notInService|notReady)\s*$', value, re.I)
        if match:
            states.append('active' if match[1].lower() == 'active' else 'inactive')
    if len(set(states)) > 1:
        raise ValueError('Conflicting row state')
    return states[0] if states else 'unknown'


def _acl(values):
    value = values.get('access-list')
    if value is None:
        return SNMPACL()
    if value.lower() in ('none', '<none>', '<no access-list specified>'):
        return SNMPACL(state='absent')
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_./:-]{0,79}', value):
        return SNMPACL()
    return SNMPACL(state='present', name=value)


_LABELS = ('User name', 'Engine ID', 'storage-type', 'Authentication Protocol', 'Privacy Protocol',
           'Group-name', 'Group name', 'Rowstatus', 'row status', 'access-list', 'Community name',
           'Community Index', 'Community SecurityName', 'groupname', 'security model',
           'contextname', 'readview', 'writeview', 'notifyview', 'Notification host', 'udp-port',
           'type', 'user', 'traps')
_LABEL = re.compile(r'(?<!\S)(' + '|'.join(_LABELS) + r')\s*:\s*', re.I)


def _blocks(text, start):
    blocks, current, complete = [], None, True
    for line in text.splitlines():
        if not line.strip():
            continue
        labels = list(_LABEL.finditer(line))
        if not labels or line[:labels[0].start()].strip():
            complete = False
            continue
        for index, match in enumerate(labels):
            key = match[1].lower()
            value = line[match.end():labels[index + 1].start() if index + 1 < len(labels) else len(line)].strip()
            if key == start:
                current = {}
                blocks.append(current)
            if current is None:
                complete = False
                continue
            if key in current:
                raise ValueError('Duplicate SNMP label')
            current[key] = value
    return blocks, complete


def _result(name, rows, complete):
    if not rows:
        return ParserResult(status='PARTIAL')
    return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete,
                        fields=(ObservedField(name=name, coverage='OBSERVED', value=tuple(rows)),))


def _users(text):
    blocks, complete = _blocks(text, 'user name')
    rows, identities = [], set()
    allowed = {'user name', 'engine id', 'storage-type', 'rowstatus', 'row status',
               'authentication protocol', 'privacy protocol', 'group-name', 'group name', 'access-list'}
    for b in blocks:
        if not b['user name']:
            complete = False
            continue
        if 'group-name' in b and 'group name' in b:
            raise ValueError('Duplicate group label')
        group = b.get('group-name', b.get('group name'))
        auth = re.sub(r'[\s-]', '', b.get('authentication protocol', '')).upper()
        if auth not in ('MD5', 'SHA', 'SHA224', 'SHA256', 'SHA384', 'SHA512', 'NONE'):
            auth = 'UNKNOWN'
        row = SNMPUser(user_id=pseudonym(b['user name']), engine_id=_engine(b.get('engine id', '')),
                       group_id=pseudonym(group) if group else None, auth_protocol=auth,
                       privacy_protocol=privacy(b.get('privacy protocol')), state=_state(b), acl=_acl(b))
        identity = row.user_id, row.engine_id
        if identity in identities:
            raise ValueError('Duplicate user/engine identity')
        identities.add(identity)
        complete &= bool(b['user name'] and row.engine_id and row.group_id and
                         row.state != 'unknown' and row.auth_protocol != 'UNKNOWN' and
                         row.privacy_protocol != 'UNKNOWN' and set(b) <= allowed)
        rows.append(row)
    return _result('users', rows, complete)


def _communities(text):
    # CIS XE 1.5.1 documents this reply to show snmp community. It reports
    # the agent state and supplies no information about persistent rows.
    if text.strip().casefold() == AGENT_DISABLED:
        return _agent(text, exhaustive=False)
    blocks, complete = _blocks(text, 'community name')
    rows = []
    allowed = {'community name', 'community index', 'community securityname', 'storage-type',
               'rowstatus', 'row status', 'access-list'}
    for b in blocks:
        if not b['community name']:
            complete = False
            continue
        category = b['community name'] if b['community name'] in ('public', 'private') else 'other'
        # Storage-type read-only describes persistence, never RO/RW permission.
        row = SNMPCommunity(category=category, state=_state(b), acl=_acl(b))
        complete &= bool(row.state != 'unknown' and
                         all(b.get(key) for key in ('community index', 'community securityname', 'storage-type'))
                         and set(b) <= allowed)
        rows.append(row)
    return _result('communities', rows, complete)


def _view(value):
    return pseudonym(value) if value and not value.startswith('<no ') else None


def _groups(text):
    blocks, complete = _blocks(text, 'groupname')
    rows, identities = [], set()
    allowed = {'groupname', 'security model', 'contextname', 'storage-type', 'readview',
               'writeview', 'notifyview', 'row status', 'rowstatus', 'access-list'}
    for b in blocks:
        if not b['groupname']:
            complete = False
            continue
        model = re.fullmatch(r'(v1|v2c|v3)(?:\s+(priv|auth|noauth))?', b.get('security model', ''), re.I)
        context = b.get('contextname')
        default_context = bool(context and context.casefold() == '<no context specified>')
        named_context = context if context and not context.startswith('<') else None
        row = SNMPGroup(group_id=pseudonym(b['groupname']),
                        security_model=model[1].lower() if model else 'unknown',
                        security_level=(model[2] or 'unknown').lower() if model else 'unknown',
                        context_id=pseudonym(named_context) if named_context else None,
                        context_known=default_context or named_context is not None,
                        read_view=_view(b.get('readview')), write_view=_view(b.get('writeview')),
                        notify_view=_view(b.get('notifyview')), state=_state(b), acl=_acl(b))
        identity = row.group_id, row.security_model, row.context_id
        if identity in identities:
            raise ValueError('Duplicate group/model/context identity')
        identities.add(identity)
        complete &= bool(b['groupname'] and row.security_model != 'unknown' and row.state != 'unknown'
                         and (row.security_model != 'v3' or row.security_level != 'unknown')
                         and {'readview', 'writeview', 'notifyview'} <= b.keys() and set(b) <= allowed)
        rows.append(row)
    return _result('groups', rows, complete)


def _hosts(text):
    blocks, complete = _blocks(text, 'notification host')
    rows = []
    for b in blocks:
        model = re.fullmatch(r'(v1|v2c|v3)(?:\s+(priv|auth|noauth))?', b.get('security model', ''), re.I)
        mode = {'trap': 'traps', 'inform': 'informs', 'traps': 'traps', 'informs': 'informs'}.get(b.get('type', '').lower())
        if not mode or not b.get('udp-port', '').isdigit():
            complete = False
            continue
        row = SNMPHost(destination=str(ip_address(b['notification host'])), port=int(b['udp-port']),
                       version={'v1': '1', 'v2c': '2c', 'v3': '3'}.get(model[1].lower() if model else '', 'unknown'),
                       notification_mode=mode, security_level=(model[2] or 'unknown').lower() if model else 'unknown',
                       user_id=pseudonym(b['user']) if model and model[1].lower() == 'v3' and b.get('user') else None,
                       identity_present=bool(b.get('user')))
        complete &= bool(row.version != 'unknown' and row.identity_present and 'traps' in b and
                         set(b) <= {'notification host', 'udp-port', 'type', 'user', 'security model', 'traps'})
        rows.append(row)
    return _result('hosts', rows, complete)


def _engines(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    local = re.fullmatch(r'Local SNMP engineID:\s*(\S+)', lines[0], re.I) if lines else None
    if not local or not _engine(local[1]):
        return ParserResult(status='PARTIAL')
    rows, complete = [], len(lines) > 1 and bool(re.fullmatch(r'Remote Engine ID\s+IP-addr\s+Port', lines[1], re.I))
    for line in lines[2:] if complete else lines[1:]:
        parts = line.split()
        if len(parts) != 3 or not _engine(parts[0]) or not parts[2].isdigit():
            complete = False
            continue
        rows.append(SNMPRemoteEngine(engine_id=_engine(parts[0]), address=str(ip_address(parts[1])), port=int(parts[2])))
    return ParserResult(status='SUCCESS' if complete else 'PARTIAL', exhaustive=complete, fields=(
        ObservedField(name='local_engine', coverage='OBSERVED', value=_engine(local[1])),
        ObservedField(name='remote_engines', coverage='OBSERVED', value=tuple(rows))))


def _agent(text, *, exhaustive=True):
    disabled = text.strip().casefold() == AGENT_DISABLED
    # The documented status display, not a counter value or "logging" alone.
    active = (re.search(r'^Chassis:\s*\S+', text, re.M) and
              re.search(r'^\d+ SNMP packets input\s*$', text, re.M) and
              re.search(r'^\d+ SNMP packets output\s*$', text, re.M) and
              re.search(r'^SNMP logging:\s*(?:enabled|disabled)\s*$', text, re.M))
    if not disabled and not active:
        return ParserResult(status='PARTIAL')
    return ParserResult(status='SUCCESS', exhaustive=exhaustive, fields=(
        ObservedField(name='snmp_agent_enabled', coverage='OBSERVED', value=not disabled),))


def parse_snmp(target, text):
    try:
        return {'show snmp user': _users, 'show snmp community': _communities,
                'show snmp group': _groups, 'show snmp host': _hosts,
                'show snmp engineid': _engines, 'show snmp': _agent}[target.command](text)
    except (ValueError, TypeError, KeyError):
        return ParserResult(status='INVALID')
