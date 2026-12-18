"""Join the authored decision records to versioned TTP forms and executed tests."""
from collections import defaultdict
import csv
import json
from pathlib import Path
import re
import sys

OUT = Path(__file__).resolve().parent
ROOT = OUT.parent
sys.path.insert(0, str(ROOT/'routeur'))
from huawei import v1_syntax, v2_syntax
from huawei.audit_v2.catalogue import catalogue, DIRECTORY
from huawei.normalize import SCALAR_ALIASES

# ID | applicable unit | PASS | FAIL | NOT_APPLICABLE | optional UNKNOWN trigger
DECISIONS = """
MP-01|Équipement|Interdiction explicite|Autorisation ou interdiction explicite absente|—
MP-02|Serveur Telnet IPv4|Éteint|Actif, y compris par défaut logiciel|—
MP-03|Serveur Telnet IPv6|Éteint, y compris par défaut logiciel|Actif|—
MP-04|Console 0 accessible|Authentification AAA|Autre mode ou AAA absent|Console fermée
MP-05|Chaque index VTY ouvert|SSH seul|Telnet ou all, y compris implicite|Aucun shell accessible
MP-06|Chaque index VTY ouvert|Authentification AAA|Autre mode ou AAA absent|Aucun shell accessible
MP-07|Console et index VTY ouverts|Timeout résolu strictement positif et au plus 300 s console ou 600 s VTY|Nul ou hors plafond|Aucune ligne accessible
MP-08|Serveur FTP IPv4|Éteint|Actif|—
MP-09|Serveur FTP IPv6|Éteint|Actif|—
MP-10|Compte local avec service de gestion ou niveau ≥3|Services déclarés non vides inclus dans ssh et terminal|Compte retenu sans service ou avec autre service|Aucun compte identifié
MP-12|Nom USM prioritaire, sinon local AAA SNMP|Identité et SHA2 256, 384 ou 512|Identité ou algorithme absent, autre algorithme|v3 inactif ou aucun utilisateur
MP-13|Nom USM prioritaire, sinon local AAA SNMP|Identité et AES 128, 192 ou 256|Confidentialité absente, identité absente ou autre algorithme|v3 inactif ou aucun utilisateur
MP-14|Chaque groupe v3|privacy|authentication ou noauthentication|v3 inactif ou aucun groupe
MP-17|Chaque clé temporelle définie|HMAC SHA256 ou CMAC AES 128 ou 256|Algorithme hors liste|Aucune clé
MP-18|Serveur distant ou pair par VPN, rôle et adresse|Authentification active et identifiant associé à une clé définie et fiable|Maillon absent|Aucune association
MP-19|Destinations déclarées|Au moins un unicast distant non local ou DNS syntaxiquement valide en contexte existant, centre non coupé|Aucune destination admissible ou centre coupé|—
MP-20|Chaque collecteur|TCP, politique SSL résolue et nom de vérification compatible si destination DNS|Transport implicite, autre transport, SSL manquant ou nom incohérent|Aucun collecteur
MP-21|Service SSH actif|Liste explicite non vide incluse dans expected|Liste absente ou au moins un élément interdit|SSH inactif
MP-22|Service SSH actif|Liste explicite non vide incluse dans expected|Liste absente ou au moins un élément interdit|SSH inactif
MP-23|Service SSH actif|Liste explicite non vide incluse dans expected|Liste absente ou au moins un élément interdit|SSH inactif
MP-24|Service SSH actif|Liste explicite non vide incluse dans expected|Liste absente ou au moins un élément interdit|SSH inactif
MP-25|Chaque famille SSH active identifiée|ACL d’accès sélective et refus final|Absence, famille erronée ou restriction insuffisante|SSH inactif
MP-26|Chaque index VTY ouvert|ACL IPv4 entrante sélective et refus final|Absence, famille erronée ou restriction insuffisante|Aucun shell accessible
MP-27|Chaque famille SSH active identifiée|Interface dédiée résolue sans exposition générale|Absence, référence inexistante ou exposition générale|SSH inactif
MP-28|Agent SNMP actif même implicitement|Interface dédiée résolue sans exposition générale|Absence, référence inexistante ou exposition générale|Agent inactif
MP-29|Serveur NTP actif|Absence d’écoute documentée ou interface dédiée résolue|Exposition générale ou interface manquante|Serveur inactif
MP-30|Associations unicast|Au moins une destination distante non locale dans une famille existante|Aucune destination admissible|—
MP-31|Rôle client avec associations et rôle serveur en écoute|ACL d’accès peer ou server selon le rôle|ACL absente ou insuffisante, limited seul insuffisant|Aucun de ces rôles
MP-32|Blocage USM v3|Actif, 1 à 5 échecs sur au moins 5 minutes|Inactif ou seuil ou fenêtre hors profil|v3 inactif ou sans USM
MP-33|Verrouillage USM v3|Actif et durée au moins 5 minutes|Désactivé ou durée insuffisante|v3 inactif ou sans USM
MP-34|Minimum configuré de SNMPv3|Minimum déclaré ≥8|Absent ou inférieur à 8|v3 inactif
MP-35|Chaque compte SSH|RSA, ECC ou combinaison avec mot de passe|Méthode absente, DSA ou all|Aucun compte SSH|Mot de passe seul
MP-38|Chemin NETCONF par famille et port|SSH, interface dédiée et ACL d’accès de la famille|Protection manquante ou non résolue, y compris mauvaise famille|Aucun chemin
CP-03|Processus et pair activé IPv4 multicast|—|Limite absente, nulle ou alerte seule|Aucun pair concerné|Limite contraignante à calibrer
CP-04|Processus et pair activé IPv4 multicast|Filtre import sélectif par ACL, préfixe ou route-policy|Absent ou chaîne invalide|Aucun pair concerné
CP-05|Processus et pair activé IPv4 multicast|Filtre export sélectif par ACL, préfixe ou route-policy|Absent ou chaîne invalide|Aucun pair concerné
CP-06|Interface avec DCN local ou global applicable|HMAC SHA256|Absent ou autre mode|DCN coupé ou hors inventaire
CP-09|Interface PIM-SM|ACL de voisinage basique sélective|Liaison déclarée invalide|Aucune interface PIM-SM|Filtre facultatif absent
CP-11|Interface PIM-SM|ACL Join avancée sélective|Liaison déclarée invalide|Aucune interface PIM-SM|Filtre facultatif absent
CP-12|Vue PIM avec RP statique local ou filtre Register|ACL Register avancée sélective|Liaison déclarée invalide|Aucun RP local ou filtre identifié|Filtre facultatif absent
CP-14|Pair MSDP public|Interface publique et ACL SA import avancée sélective|Interface ou filtre déclaré invalide|Aucun pair|Filtre facultatif absent
CP-15|Pair MSDP public|Interface publique et ACL SA export avancée sélective|Interface ou filtre déclaré invalide|Aucun pair|Frontière non établie sans filtre
CP-16|Cache SA du pair MSDP public|—|Interface incorrecte, limite absente ou nulle|Aucun pair|Plafond positif à calibrer
CP-17|Interface IGMP activée|ACL de groupes IPv4 sélective|Filtre déclaré invalide|IGMP absent|Filtre facultatif absent
CP-20|Interface MLD activée|ACL de groupes IPv6 sélective|Filtre déclaré invalide|MLD absent|Filtre facultatif absent
CP-23|Processus OSPF et source redistribuée|ACL export ou politique d’import sélective résolue|Absence ou filtre invalide|Aucune redistribution
CP-24|Processus et pair activé IPv4 unicast|Filtre export par famille ou pair, ACL, préfixe ou route-policy|Absence ou filtre invalide|Aucun pair concerné
CP-25|Liaison whitelist par définition CPU|ACL basique avec autorisation ciblée|ACL ou sélection invalide|Aucune liaison
CP-26|Liaison blacklist par définition CPU|ACL basique avec refus ciblé atteignable et sélectif|ACL ou rejet invalide|Aucune liaison
CP-27|Identité de flux par définition CPU|ACL sélective résolue pour le flux unique|ACL ou sélection invalide|Aucun flux
DP-01|Port Ethernet physique hors sous-interface|Fermeture explicite|—|Aucun port concerné|Port potentiellement ouvert
DP-03|Port potentiellement ouvert ou liaison entrante|Chaîne liée, sélection ACL avancée et rejet démontré pour toutes les paires|Chaîne incomplète ou action non restrictive|Aucun port ni liaison concerné|Pas de liaison et rôle inconnu
DP-04|Lien IPv4 ou plafond ARP local ou global|—|Plafond effectif nul|Aucun objet associé|Minimum local et global positif ou budget absent
DP-06|Port commuté sous STP ou protégé|—|Protections contradictoires|STP coupé ou sans port concerné|Choix du rôle du port
DP-08|Chaque VSI statique|—|Maximum ou débit nul|Aucune VSI statique|Budget requis pour un plafond positif ou absent
DP-09|Lien IPv6 avec RA et autoconfiguration possible|Hop Limit annoncé positif explicite|Zéro ou absence d’annonce explicite de la valeur|RA inactif ou préfixes exclus
DP-10|Chaque liaison VRF d’interface|VRF et famille(s) requise(s) déclarées|Définition ou famille manquante|Aucune liaison
DP-11|Famille VPN avec cible, RD ou export BGP|RD typé valide|RD absent ou famille BGP manquante|Aucune famille concernée
DP-12|Chaque lien IPv6|SEND strict activé|—|Aucun lien IPv6|Mode strict désactivé ou absent
DP-14|Chaque adresse IPv6 explicite ou héritée|Hors fec0::/10|Dans fec0::/10|Aucune adresse
DP-15|Réassemblage IPv4 global|30 secondes explicites ou natives|Autre valeur valide|—
DP-16|Paire MSS si une borne est déclarée|0 < minimum ≤ maximum|Paire incomplète ou incohérente|Aucune borne
DP-17|Lien IPv6 hors ports commutés|—|Plafond nul|Aucun lien concerné|Capacité positive ou non spécifiée
DP-18|NA, NS, RA et RS par lien, Miss global|—|Plafond effectif nul|Aucun lien ni Miss|Débit positif ou non spécifié
DP-19|Reprise DAD active et IPv6 ou budget déclaré|—|Débit nul|Reprise coupée ou hors portée|Budget NS positif à calibrer
DP-20|Lien IPv6 et Routing Type 0|Refus local ou global de 0 ou all|Autorisation ou interdiction non démontrée|Aucun lien IPv6
DP-21|Lien IPv6 par code et portée|—|—|Aucun lien IPv6|Chemin et traitement requis indéductibles
DP-22|Lien IPv6 par code et portée|Autorisation générale déclarée|Rejet général déclaré|Aucun lien IPv6|Exceptions ciblées ou traitement non précisé
DP-23|Lien en SEND strict|Minimum RSA ≥1024, maximum cohérent si déclaré|Minimum absent ou insuffisant, bornes inversées|SEND strict inactif
"""


def templates():
    forms = defaultdict(list)
    aliases = dict(SCALAR_ALIASES, v1_acl_named='acl', v1_snmp_group_acl='snmp_v3_group',
                   v1_acl_terminal='acl_bare', v1_ssh_auth='ssh_user_auth')
    for file in sorted((ROOT/'routeur/templates/huawei_vrp8').glob('*.ttp')):
        for line in file.read_text(encoding='utf8').splitlines():
            if line.startswith('<group name='):
                group = line.split('"')[1].rstrip('*')
            if line.startswith('VRPROW ') and ' }} ' in line and line.endswith(' VRPEND'):
                form = line.split(' }} ',1)[1].removesuffix(' VRPEND')
                form = re.sub(r'\{\{ (\w+).*?\}\}', r'{\1}', form)
                forms[aliases.get(group,group)].append(line.split()[1]+' / '+form)
    for raw in (v1_syntax.FORMS, v2_syntax.FORMS):
        for row in raw.strip().splitlines():
            key,view,form = row.split(' ',2)
            key = 'v1_'+key
            forms[aliases.get(key,key)].append(view+' / '+form)
    return forms


def build():
    with (OUT/'CONTROL_TEST_COVERAGE.csv').open(encoding='utf-8-sig',newline='') as stream:
        coverage = {r['control']:r for r in csv.DictReader(stream)}
    registry = (DIRECTORY/'HUAWEI_DEFAULTS_REGISTRY.json').read_bytes()
    assert registry == (OUT/'HUAWEI_DEFAULTS_REGISTRY.json').read_bytes()
    defaults = {v['id']:v for v in json.loads(registry)['behaviors']}
    forms = templates()
    historic = json.loads((ROOT/'Huawei_Audit_Control_Catalog_V1/DOCUMENTARY_EVIDENCE.json').read_text(encoding='utf8'))
    evidence = {item['control_id']:item for item in historic}
    result = []
    for row in DECISIONS.strip().splitlines():
        cid,objects,yes,no,na,*unknown = row.split('|')
        spec = dict(catalogue()[cid])
        assert bool(unknown)==bool(spec['external'])
        keys = list(spec['facts'])
        implicit = list(spec['defaults'])
        if cid in ('MP-12','MP-13','MP-14','MP-32','MP-33','MP-34'):
            implicit.extend(['snmp','snmp_version'])
            keys.extend(['v1_snmp_local_service','snmp_v3_user_acl'])
        if cid in ('MP-21','MP-22','MP-23','MP-24','MP-25','MP-27','MP-38'):
            implicit.extend(['stelnet','sftp','ssh'])
            keys.extend(['v1_sftp_off','v1_snetconf_off','v1_netconf_view'])
        if cid in ('MP-25','MP-27','MP-38'):
            keys.extend(['v1_ssh6_source','v1_ssh6_all','v1_ssh6_acl','ssh_source_all_v6',
                         'interface','v1_acl_ssh_name'])
        if cid in ('MP-19','MP-30'):
            keys.extend(['vpn_family','vpn_instance','ipv4','ipv4_secondary','ipv6','vpn_binding'])
        if cid in ('MP-07','MP-26'):
            implicit.extend(['vty_shell','vty_max'])
        if cid=='MP-07':
            implicit.append('console_enabled')
        if cid=='MP-31':
            implicit.extend(['ntp_server','ntp_listener'])
            keys.extend(['ntp_source_interface','v1_ntp_listen_all','v1_ntp_all_off'])
        if cid in ('CP-04','CP-05','CP-23','CP-24'):
            keys.extend(['route_policy','policy_prefix','v1_prefix','v1_policy_acl'])
        if cid in ('MP-28','MP-29','CP-06','CP-09','CP-11','CP-14','CP-15','CP-16','CP-17','CP-20',
                    'DP-04','DP-06','DP-10','DP-14'):
            keys.append('interface')
        if 'acl' in keys:
            keys.append('v1_acl_label')
        keys = list(dict.fromkeys(keys))
        variants = list(dict.fromkeys(form for key in keys for form in forms[key]))
        assert variants, cid
        spec.update(objective=evidence[cid]['security_justification']['objective'],
                    historical_sources=evidence[cid]['technical_proof']['primary'],
                    objects=objects, facts=keys, variants=variants,
                    implicit={k:defaults[k]['native'] for k in dict.fromkeys(implicit)},
                    PASS=yes, FAIL=no, NOT_APPLICABLE=na, UNKNOWN=next(iter(unknown),None),
                    cases=coverage[cid]['cases'].split(' | '),
                    tested={s:int(coverage[cid][s]) for s in ('PASS','FAIL','NOT_APPLICABLE','UNKNOWN')})
        result.append(spec)
    assert [d['id'] for d in result]==list(catalogue())
    (OUT/'CONTROL_DECISION_MATRIX.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    with (OUT/'CONTROL_DECISION_MATRIX.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer = csv.DictWriter(stream,fieldnames=result[0])
        writer.writeheader()
        for row in result:
            writer.writerow({key:json.dumps(value,ensure_ascii=False) if isinstance(value,(dict,list)) else value
                             for key,value in row.items()})
    print(len(result),'controls,',sum(len(r['variants']) for r in result),'syntax links')


if __name__=='__main__':
    build()
