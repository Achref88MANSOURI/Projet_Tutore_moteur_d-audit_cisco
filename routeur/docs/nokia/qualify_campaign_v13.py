"""Independent, guarded oracle for the supplied 13 Nokia configurations.

Expected outcomes use raw inputs and inspected clauses. Neither the audit
engine nor its normalized representation is imported by the oracle.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
from collections import Counter
from pathlib import Path

from compare_campaigns import read_results

ROOT = 'nokia-conf:configure'
FAIL = 'FAIL'
PASS = 'PASS'
NA = 'NOT_APPLICABLE'
REVIEW = 'NEEDS_REVIEW'
MISSING = 'MANDATORY_CONFIGURATION_MISSING'
DEFAULT_FAIL = 'NONCOMPLIANT_EFFECTIVE_DEFAULT'
DEFAULT_PASS = 'COMPLIANT_EFFECTIVE_DEFAULT'
EXPLICIT = 'EXPLICIT_VALUE_AVAILABLE'
INHERITED = 'INHERITED_VALUE_AVAILABLE'
EXTERNAL = 'EXTERNAL_EVIDENCE_REQUIRED'
ROUTER = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/router-router_0.html'
SYSTEM = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/system-system_0.html'
SERVICES = 'https://documentation.nokia.com/sr/25-7/7750-sr/books/services-overview/service-entities.html'


def oracle(config):
    """Fail if the corpus contains states outside the reviewed fixture classes."""
    system, service, log = (config.get(key,{}) for key in ('system','service','log'))
    scopes = config.get('router',[])
    assert not config.get('apply-groups') and not config.get('groups')
    assert not system.get('security') and not system.get('login-control')
    assert not log.get('log-id') and not config.get('filter')
    assert not service.get('vprn')
    assert not any(scope.get(key) for scope in scopes for key in ('msdp','igmp','mld','pim'))
    assert len(scopes) <= 1
    base = scopes[0] if scopes else {}
    assert not scopes or base.get('router-name') == 'Base'
    rules = {}

    def add(key,status,category,why,source=''):
        rules[f'CFG-{key}'] = dict(expected=status, category=category, justification=why, source=source)

    def conditional(key, applies, verdict, category, claim, absent, source=''):
        if applies:
            add(key,verdict,category,claim,source)
        else:
            add(key,NA,NA,absent,source)

    for key,why in {
        760:'Plafonds SSH effectifs 5/5, supérieurs à 3.',
        763:'Trois tentatives mais verrouillage à 10 minutes au lieu de 15.',
        770:'Longueur minimale effective de 6 au lieu de 15.',
        772:'Distance effective de 5 au lieu de 8.',
        773:'Hachage bcrypt par défaut, absent des deux algorithmes prescrits.',
        775:'Inactivité effective de 30 minutes au lieu de 5 au maximum.',
    }.items():
        add(key,FAIL,DEFAULT_FAIL,why,SYSTEM)
    for key,why in {
        764:'Bannière préalable obligatoire absente.',
        765:'Aucune politique de collecte des événements main, security et change.',
        769:'Aucun compte local explicite pouvant remplir le rôle de secours.',
        771:'Aucune exigence configurée pour les quatre classes de caractères.',
        784:'Aucune politique active ne lie un Syslog distant.',
        785:'Aucune paire de serveurs AAA configurée pour l’authentification primaire.',
        788:'Zéro destinataire Syslog qualifié et associé à une politique, seuil de deux.',
        841:'Aucune protection CPM de réception configurée.',
        891:'Aucun filtre CPM rejetant les fragments ICMP IPv4.',
    }.items():
        add(key,FAIL,MISSING,why)
    add(768,PASS,DEFAULT_PASS,'Telnet IPv4, Telnet IPv6 et FTP désactivés par défaut.',SYSTEM)
    add(778,NA,NA,'Aucune politique de journalisation dans le sous-critère de format horaire.')
    assert all('timestamp-format' not in target for target in log.get('syslog',[]))
    conditional(779,bool(log.get('syslog')),FAIL,MISSING,'Format explicite millisecond absent.',
                'Aucune destination Syslog définie.','https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/log-log_0.html')
    add(780,NA,NA,'Aucun compte SNMP dans l’inventaire local.')
    ntp = system.get('time',{}).get('ntp',{})
    assert not ntp or (ntp['admin-state']=='enable' and ntp['server'] and
                       all(ipaddress.ip_address(server['ip-address']) for server in ntp['server'])
                       and not ntp.get('authentication-check') and not any(
                           server.get('key-id') or server.get('authentication-keychain') for server in ntp['server']))
    add(781,FAIL,MISSING,'Aucun mécanisme d’authentification NTP configuré.')
    add(782,REVIEW,EXTERNAL,'Listes MAC effectives et mode FIPS non établis par le JSON natif.',SYSTEM)
    add(791,NA,NA,'Aucun profil CA configuré dans le périmètre OCSP statique.')
    add(794,PASS if ntp else FAIL,EXPLICIT if ntp else MISSING,
        'NTP activé et serveur IP explicite.' if ntp else 'NTP obligatoire absent.')

    vpls = service.get('vpls',[])
    assert all('fdb' not in entry and 'igmp-snooping' not in entry and 'mld-snooping' not in entry for entry in vpls)
    conditional(825,bool(vpls),FAIL,MISSING,'Limite FDB explicite absente.', 'Aucun VPLS.')
    conditional(882,bool(vpls),FAIL,MISSING,'Configuration de snooping des familles absente.', 'Aucun VPLS.')

    interfaces = base.get('interface',[])
    system_iface = next((iface for iface in interfaces if iface['interface-name']=='system'),{})
    sources = {ipaddress.ip_address(value) for value in
               [system_iface.get('ipv4',{}).get('primary',{}).get('address')] +
               [item['ipv6-address'] for item in system_iface.get('ipv6',{}).get('address',[])] if value}
    bgp = base.get('bgp',{})
    groups = {group['group-name']:group for group in bgp.get('group',[])}
    internal, external = [], []
    for peer in bgp.get('neighbor',[]):
        group = groups[peer['group']]
        assert not any(item.get('admin-state')=='disable' for item in (peer,group,bgp))
        assert not peer.get('local-as') and not group.get('local-as') and not bgp.get('local-as')
        remote_as = peer.get('peer-as', group.get('peer-as', bgp.get('peer-as')))
        assert type(remote_as) is int and type(base.get('autonomous-system')) is int
        (internal if remote_as==base['autonomous-system'] else external).append((peer,group))
    for peer, group in external:
        assert not any('ttl-security' in item or 'prefix-limit' in item or 'enforce-first-as' in item
                       for item in (peer,group,bgp))
        families = peer.get('family') or group.get('family') or bgp.get('family') or {'ipv4':True}
        assert any(families.get(family) is True for family in ('ipv4','ipv6'))
    conditional(827,bool(external),FAIL,DEFAULT_FAIL,'First AS faux sans surcharge eBGP.', 'Aucun eBGP.',ROUTER)
    conditional(856,bool(external),FAIL,MISSING,'Limite par famille eBGP absente.', 'Aucun eBGP.',ROUTER)
    conditional(890,bool(external),FAIL,MISSING,'GTSM absent des voisins eBGP.', 'Aucun eBGP.',ROUTER)
    for peer,group in internal:
        assert ipaddress.ip_address(peer.get('local-address') or group['local-address']) in sources
    conditional(830,bool(internal),PASS,INHERITED,'Source de groupe iBGP présente sur system dans Base.',
                'Aucun iBGP.',ROUTER)
    add(831,NA,NA,'Aucun pair MSDP.')
    add(834,NA,NA,'Aucun pair MSDP.')
    add(874,NA,NA,'Aucun pair MSDP.')
    ldp = base.get('ldp',{})
    links = ldp.get('interface-parameters',{}).get('interface',[])
    assert not ldp or (ldp.get('admin-state')=='enable' and links)
    for link in links:
        for version in (4,6):
            af = link.get(f'ipv{version}')
            if af is not None and af.get('admin-state') != 'disable':
                assert not af.get('local-lsr-id') and not af.get('transport-address')
                assert not ldp['interface-parameters'].get(f'ipv{version}',{}).get('transport-address')
                assert any(addr.version == version for addr in sources)
    sdp_by_id = {item['sdp-id']:item for item in service.get('sdp',[])}
    bindings = [int(item['sdp-bind-id'].split(':')[0]) for item in vpls
                for kind in ('spoke-sdp','mesh-sdp') for item in item.get(kind,[])]
    targeted = any(sdp_by_id.get(key,{}).get('ldp') is True and
                   sdp_by_id[key].get('admin-state')=='enable' for key in bindings)
    assert not (targeted and ldp)
    if targeted:
        add(832,FAIL,MISSING,'SDP LDP utilisé par VPLS, sans configuration Base de source LDP.',SERVICES)
        add(878,FAIL,MISSING,'SDP LDP utilisé par VPLS, sans authentification TCP ciblée.',SERVICES)
    else:
        conditional(832,bool(links),PASS,DEFAULT_PASS,'Transport LDP system par défaut, adresses présentes pour les familles actives.',
                    'Aucun lien LDP ni SDP ciblé.',ROUTER)
        add(878,NA,NA,'Aucun périmètre VPLS/SDP LDP ciblé dans la configuration.')
    assert not base.get('ipv6',{}).get('router-advertisement')
    add(849,NA,NA,'Aucune interface d’annonce de routeur IPv6 dans Base.')
    for protocol in (ldp,base.get('mpls',{})):
        assert 'shortcut-local-ttl-propagate' not in protocol and 'shortcut-transit-ttl-propagate' not in protocol
    conditional(854,bool(ldp.get('ldp-shortcut') or base.get('mpls')),FAIL,DEFAULT_FAIL,
                'Propagation TTL locale et transit actives par défaut dans le périmètre raccourcis.',
                'Aucun contexte MPLS ou raccourci LDP.',ROUTER)
    for key,feature in ((857,'IGMP/MLD'),(858,'PIM')):
        add(key,NA,NA,f'Aucun périmètre configuré {feature}.')
    rsvp=base.get('rsvp',{})
    assert not rsvp or ('msg-pacing' not in rsvp and all('refresh-reduction' not in link for link in rsvp['interface']))
    conditional(860,bool(rsvp),FAIL,MISSING,'Ni pacing ni réduction de rafraîchissement dans le périmètre RSVP.',
                'Aucun RSVP configuré.',ROUTER)
    add(898,NA,NA,'Aucune règle explicite de rejet ni attachement aux interfaces ou SAP dans le périmètre.')
    assert all(not iface.get(direction,{}).get('filter') for iface in interfaces for direction in ('ingress','egress'))
    v6 = [ipaddress.ip_address(entry['ipv6-address']) for i in interfaces for entry in i.get('ipv6',{}).get('address',[])]
    assert all(addr not in ipaddress.ip_network('fec0::/10') for addr in v6)
    conditional(899,bool(v6),PASS,EXPLICIT,'Adresses IPv6 hors fec0::/10.', 'Aucune adresse IPv6 dans le périmètre.')
    assert all(i.get('ipv4',{}).get('allow-directed-broadcasts',False) is False for i in interfaces)
    conditional(902,bool(interfaces),PASS,DEFAULT_PASS,'Diffusion dirigée IPv4 désactivée par défaut.',
                'Aucune interface applicable.',ROUTER)
    assert len(rules)==42
    return rules


def write_csv(path, records):
    with path.open('x',encoding='utf-8',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=list(records[0]))
        writer.writeheader()
        writer.writerows(records)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for arg in ('inputs','before','after','output'):
        parser.add_argument(arg,type=Path)
    options=parser.parse_args()
    before, after = read_results(options.before), read_results(options.after)
    assert before.keys()==after.keys()
    catalogue = Path(__file__).with_name('CONTROL_QUALIFICATION.csv')
    with catalogue.open(encoding='utf-8', newline='') as stream:
        normative_ids = {row['cfg_id']: (row['stig_id'], row['rule_id']) for row in csv.DictReader(stream)}
    rows, review, differences = [], [], []
    for path in sorted(options.inputs.glob('*.json')):
        raw=path.read_bytes()
        digest=hashlib.sha256(raw).hexdigest()
        for key, expectation in sorted(oracle(json.loads(raw.decode('utf-8-sig'))[ROOT]).items()):
            old, old_digest=before[path.name,key]
            new, new_digest=after[path.name,key]
            assert digest==old_digest==new_digest
            stig_id, rule_id = normative_ids[key]
            assert stig_id == new['stig_id']
            qualified=dict(configuration=path.name,control=key,baseline=old['status'],
                           **expectation,stig=stig_id,normative_rule=rule_id)
            if old['status']==REVIEW:
                review.append(qualified)
            match = new['status']==expectation['expected']
            if not match:
                differences.append((path.name,key,expectation['expected'],new['status']))
            resolved=[item for item in new['checks'] if 'resolution' in item]
            rows.append(dict(qualified,actual=new['status'],qualified=match,
                             transition=old['status']+' → '+new['status'],
                             technical_issue=new['technical_issue'],
                             reasons=json.dumps([item.get('reason') for item in new['checks'] if item.get('reason')],
                                                ensure_ascii=False),
                             values=json.dumps([item.get('observed') for item in resolved],ensure_ascii=False),
                             origins=json.dumps([item['resolution']['origin'] for item in resolved]),
                             normative_references=json.dumps([item['resolution']['normative_reference']
                                                               for item in resolved]),
                             evidence=json.dumps(list(dict.fromkeys(p for item in new['checks']
                                                                     for p in item['evidence'])),ensure_ascii=False)))
    assert len(rows)==len(before)==546 and len(review)==526
    write_csv(options.output/'REVIEW_QUALIFICATION_V1_2.csv',review)
    write_csv(options.output/'BEFORE_AFTER_V1_3.csv',rows)
    print('Transitions',Counter((row['baseline'],row['actual']) for row in rows))
    print('Oracle disagreements',differences)
    return bool(differences)


if __name__=='__main__':
    raise SystemExit(main())
