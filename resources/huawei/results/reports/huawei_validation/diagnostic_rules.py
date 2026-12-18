"""Independent checks for the supplied snapshots and diagnosis metadata."""
import re
from ipaddress import ip_interface

# One cause can account for many lines and verdicts.
CAUSES = {
 'SRC': ('INPUT','P0','Les 15 snapshots sont partiels et reconstruits. Écho, preuve de modèle et en-tête logiciel absents.','test-huwei/*/README.md; parser.py; audit_v1/__init__.py','Collecter des exports qualifiés avec inventaire matériel et oracle indépendant.'),
 'REX': ('PARSING','P0','TTP remplace les motifs avec groupes internes générés par v1_syntax par une capture générique. Des énumérations hors domaine sont acceptées.','huawei/v1_syntax.py:117; huawei/ttp_engine.py; huawei/catalog.py:284','Définir les regex dans les variables TTP, vérifier les regex compilées et revalider les domaines après typage.'),
 'GATE': ('INTEGRATION','P1','La qualification globale bloque tous les contrôles pour une ligne inconnue ou un marqueur. Elle masque aussi la raison de source secondaire et les problèmes locaux.','huawei/audit_v1/__init__.py:117,186','Conserver les gardes source et qualifier la couverture par vue et contrôle lorsque l’indépendance est démontrable.'),
 'LOG': ('PARSING','P1','Les destinations Syslog avec channel/facility et leur interface source ne sont pas extraites.','templates/huawei_vrp8/supervision.ttp; huawei/v1_syntax.py','Qualifier les options de destination R023, puis les capturer avec identité et transport explicite.'),
 'ACL': ('REFERENCE_RESOLUTION','P1','Une règle de base nue est candidate H27 et fait rejeter toute la liaison ACL V1. Sa compatibilité avec le sous-ensemble des règles source est à arbitrer.','huawei/catalog.py:215; huawei/v1_facts.py:78','Vérifier la forme terminale en R023 et la portée exacte de CP-23/24 avant d’autoriser une résolution.'),
 'ADV': ('PARSING','P1','La règle IPv4 avancée sans paramètres de source et l’action permit du comportement ne sont pas extraites.','templates/huawei_vrp8/advanced.ttp; huawei/v1_syntax.py','Qualifier séparément corps du comportement et formes d’ACL avancées.'),
 'PATH': ('REFERENCE_RESOLUTION','P1','Le chemin DP-03 exige une déclaration share-mode. Les trois politiques du corpus sont déclarées sans ce mot-clé et leurs liaisons restent non résolues.','huawei/v1_facts.py:93; huawei/normalize.py; huawei/v1_syntax.py','Confirmer si la forme simple est admissible pour DP-03 et tester les chemins complets, dupliqués et incomplets.'),
 'VLAN': ('PARSING','P2','La déclaration de VLAN en lot manque, ce qui rend trois associations de VLAN indéterminées.','templates/huawei_vrp8/interfaces.ttp; huawei/normalize.py','Qualifier la variante VLAN batch et la normaliser par identifiant sans fausser la complétude.'),
 'RA': ('PARSING','P2','Forme positive RA halt, compte DAD initial et temporisations/préfixes RA absents. Ils ne correspondent pas tous aux fiches V1.','huawei/v1_syntax.py; templates/huawei_vrp8/interfaces.ttp','Qualifier les formes RA utiles à DP-09 et documenter le DAD initial hors DP-19.'),
 'DCN': ('APPLICABILITY','P2','Le retrait DCN présent dans le corpus reste opaque. Le chemin d’inventaire CP-06 ne possède que des déclarations positives.','huawei/v1_syntax.py; huawei/audit_v1/rules.py','Confirmer les vues et la portée du retrait en R023. Préserver la distinction entre désactivation et absence.'),
 'SSH': ('PARSING','P2','Les valeurs de service SSH all et snetconf ne sont pas reconnues.','templates/huawei_vrp8/management.ttp','Vérifier les deux variantes avant extension. Garder les identités et chemins NETCONF distincts.'),
 'CAND': ('NORMALIZATION','P2','Les signatures candidates gardent un état non résolu même quand leurs arguments et leur vue sont extraits.','huawei/catalog.py; huawei/normalize.py','Qualifier les signatures nécessaires fiche par fiche. Conserver la provenance candidate ailleurs.'),
 'LOG_AUX': ('PARSING','P3','Sélecteurs de canal et de source de logs non extraits. Pas de verdict de livraison dans V1.','templates/huawei_vrp8/supervision.ttp','Qualifier les sélecteurs si nécessaires comme contexte de preuve.'),
 'NTP_AUX': ('PARSING','P3','Les formes access limited, discard et kod ne sont pas extraites. La fiche MP-31 vise access peer.','templates/huawei_vrp8/supervision.ttp','Qualifier ces modes si le périmètre est étendu.'),
 'MIB_AUX': ('PARSING','P3','Les vues MIB nommées ne sont pas extraites. MP-14 évalue privacy et ne démontre pas l’autorisation MIB.','templates/huawei_vrp8/supervision.ttp','Qualifier et joindre les vues pour un contrôle d’autorisation distinct.'),
 'ARP_AUX': ('PARSING','P3','Entrée ARP statique, temporisation et proxy ARP non extraits. DP-04 mesure un plafond ARP global différent.','templates/huawei_vrp8/ip_services.ttp','Qualifier ces formes séparément si une fiche vise cette propriété.'),
 'OSPF_AUX': ('PARSING','P3','La redistribution import-route static en vue OSPF est ignorée. CP-23 établit une liaison ACL, sans résultat de redistribution.','templates/huawei_vrp8/routing.ttp','Conserver la distinction entre déclaration de filtre et export de routes.'),
 'PIM_AUX': ('PARSING','P2','Le RP statique présent dans deux vues PIM reste opaque. La qualification exacte est provisoire dans le corpus.','huawei/v1_syntax.py; templates/huawei_vrp8/ip_services.ttp','Vérifier la forme R023. Garder le rôle RP du profil pour CP-12.'),
 'STP_AUX': ('PARSING','P3','La commande globale stp enable est ignorée. Elle ne prouve aucune protection par interface.','huawei/v1_syntax.py; templates/huawei_vrp8/interfaces.ttp','Conserver activation et type de protection dans des champs distincts.'),
 'ANC': ('UNKNOWN','P2','Directive non extraite, cause précise à établir.','huawei/v1_syntax.py; templates/huawei_vrp8/','Qualifier la commande et isoler le point de perte.'),
 'POL': ('POLICY','P1','Les paramètres joints sont des propositions locales. Aucun des 15 oracles ne fournit un profil au format V1.','test-huwei/*/expected_results; huawei/audit_v1/policy.py','Préparer un profil approuvé par cible, avec clés exactes, unités et provenance.'),
 'ORA': ('INPUT','P1','Les prédicats locaux n’ont pas de catalog_control_id. Plusieurs examinent l’efficacité réseau ou une propriété différente de la fiche la plus proche.','test-huwei/*/expected_results; Huawei_Audit_Control_Catalog_V1','Établir des oracles V1 et conserver les scénarios hors fiche dans une matrice distincte.'),
 'VALUE': ('NORMALIZATION','P1','La valeur calculée à partir de la ligne diffère de la valeur du fait normalisé.','huawei/normalize.py; huawei/catalog.py','Revoir typage et transformation de la valeur déclarée.'),
 'SCOPE': ('PREPROCESSING','P1','La portée produite diffère de la hiérarchie indépendante des lignes.','huawei/parser.py','Vérifier les séparateurs et la pile de vues.'),
}

AFFECTED = {
 'SRC':'ALL','GATE':'ALL','POL':'CORE-B','ORA':'ALL',
 'REX':'MP-04 MP-38 CP-03 CP-06 CP-20 DP-03 DP-06 DP-18 DP-20 DP-21 DP-22',
 'LOG':'MP-19 MP-20','ACL':'MP-25 MP-26 MP-31 CP-04 CP-05 CP-09 CP-17 CP-23 CP-24 CP-25 CP-26 CP-27',
 'ADV':'CP-11 CP-12 CP-14 CP-15 DP-03','PATH':'DP-03','VLAN':'','RA':'DP-09',
 'DCN':'CP-06','SSH':'MP-38','CAND':'','ANC':'','PIM_AUX':'CP-12','VALUE':'','SCOPE':'',
}

EXPECT_CAPTURE = {
    'LOG': ('supervision.ttp / v1_syntax.py','Extraire l’adresse et les options présentes, ou le nom de l’interface source selon la forme.'),
    'LOG_AUX': ('supervision.ttp','Extraire l’identité du canal et les paramètres de sélection des messages si qualifiés.'),
    'ADV': ('acl.ttp / advanced.ttp / v1_syntax.py','Conserver une règle avancée avec identifiant et action, ou l’action du comportement dans sa propre vue.'),
    'VLAN': ('interfaces.ttp','Extraire la liste des identifiants VLAN déclarés par lot.'),
    'RA': ('interfaces.ttp / v1_syntax.py','Préserver interface, polarité RA et paramètres de temporisation, préfixe ou DAD initial.'),
    'DCN': ('v1_syntax.py','Préserver le retrait DCN en vue interface avec polarité explicite.'),
    'SSH': ('management.ttp','Conserver l’identité SSH et la valeur de service explicite.'),
    'NTP_AUX': ('supervision.ttp','Distinguer niveau d’accès, identifiant ACL éventuel et options NTP déclarées.'),
    'MIB_AUX': ('supervision.ttp','Conserver l’identité et le sélecteur de la vue MIB.'),
    'ARP_AUX': ('ip_services.ttp','Conserver adresse du voisin statique, temporisation ou état proxy ARP dans sa vue exacte.'),
    'OSPF_AUX': ('routing.ttp','Conserver le protocole redistribué dans le processus OSPF déclarant.'),
    'PIM_AUX': ('ip_services.ttp / v1_syntax.py','Conserver l’adresse RP statique et sa vue PIM si la forme est attestée.'),
    'STP_AUX': ('interfaces.ttp / v1_syntax.py','Conserver l’activation globale STP séparée des protections locales.'),
}

def unknown_cause(command, context):
    if command.startswith('info-center loghost'):
        return 'LOG'
    if context in {'acl','traffic_behavior'}:
        return 'ADV'
    if command.startswith(('ipv6 nd ra','ipv6 nd dad')):
        return 'RA'
    if command == 'undo dcn':
        return 'DCN'
    if command.startswith('ssh user'):
        return 'SSH'
    if command.startswith('vlan batch'):
        return 'VLAN'
    for prefix,key in (('info-center','LOG_AUX'),('ntp','NTP_AUX'),('snmp-agent mib-view','MIB_AUX'),
                       ('arp','ARP_AUX'),('undo arp','ARP_AUX'),('import-route static','OSPF_AUX'),
                       ('static-rp','PIM_AUX'),('stp enable','STP_AUX')):
        if command.startswith(prefix):return key
    return 'ANC'

# Safely linked counterparts. A link is not a licence to copy a local verdict.
LINKS = {
 'TEL-IPV4':'MP-02','VTY-PROTOCOL':'MP-05','VTY-IDLE':'MP-07','AAA-VTY':'MP-06',
 'SSH-SOURCE':'MP-27','FTP-SERVER':'MP-08','NTP-CLIENT-AUTH':'MP-18',
 'LOG-DEST':'MP-19','SNMP-USER-AUTHPRIV':'MP-12 MP-13','NETCONF-ROLE':'MP-38',
 'CP-OSPF-EXPORT-REF':'CP-23','CP-BGP-EXPORT-REF':'CP-24',
 'CP-IGMP-GROUP-FILTER':'CP-17','CP-CPU-REFS':'CP-25 CP-26 CP-27',
 'CP-DCN-AUTH':'CP-06','CP-MBGP-POLICY':'CP-03 CP-04 CP-05',
 'FP-TRAFFIC-REF':'DP-03','FP-BGP-FILTER-REF':'CP-24','FP-VRF-BIND':'DP-10',
 'FP-LOGHOST-REF':'MP-19 MP-20','FP-NTP-AUTH':'MP-18',
}

def grammar(source):
    """Anchored catalogue notation. Named operand slots are lexical only."""
    source=re.sub(r'<[^>]+>/<[^>]+>', '<adresse-et-longueur>', source)
    tokens = re.findall(r'<[^>]+>|[\[\]{}|*]|[^\s\[\]{}|*]+', source)
    i=0
    def seq(end=None):
        nonlocal i
        alternatives, parts = [], []
        while i<len(tokens):
            token=tokens[i]; i+=1
            if token==end:
                break
            if token=='|':
                alternatives.append(''.join(parts));parts=[]
            elif token in ('[','{'):
                group=seq(']' if token=='[' else '}')
                multiple=i<len(tokens) and tokens[i]=='*'
                if multiple:i+=1
                parts.append('(?:'+group+')'+('+' if multiple else '?' if token=='[' else ''))
            elif token.startswith('<'):
                word=token[1:-1]
                parts.append(r'\s+'+(r'.+' if 'options' in word or '…' in word else r'\S+'))
            else:
                parts.append(r'\s+'+re.escape(token))
        return '|'.join(alternatives+[''.join(parts)])
    return re.compile('^(?:'+seq()+')$')

def expected_value(raw, signature):
    """Fields independently computable for the exercised finite subset."""
    p=raw.split()
    if signature in ('telnet_enable','telnet_disable'):
        return 'telnet_disable',p[0]!='undo'
    if signature=='telnet_v6_disable':
        return signature,False
    if signature=='shutdown_undo':
        return signature,True
    if signature=='ftp_enable':
        return signature,True
    if signature=='ntp_server_disabled':
        return 'ntp_server_enabled',False
    if signature=='ssh_source_all_positive':
        return 'ssh_source_all',True
    if signature in ('hostname','vpn_binding','protocol','authentication'):
        return signature,p[-1]
    if signature in ('vty_timeout','console_timeout'):
        return signature,{'timeout_seconds':int(p[1])*60+(int(p[2]) if len(p)==3 else 0)}
    if signature=='vty':
        return signature,{'first':int(p[-2]),'last':int(p[-1])}
    if signature in ('ipv4','ipv6'):
        address=ip_interface(p[2] if '/' in p[2] else f'{p[2]}/{p[3]}')
        return signature,{'address':str(address.ip),'prefix_length':address.network.prefixlen}
    if signature in ('ssh_cipher','ssh_hmac','ssh_kex','ssh_publickey'):
        return signature,{'algorithms':list(dict.fromkeys(p[3:]))}
    if signature in ('v1_nd_rate_global','v1_nd_rate'):
        return signature,{'kind':p[2],'count':int(p[-1])}
    if signature in ('ntp_server_plain','ntp_server','bgp_peer','bgp_peer_enable'):
        return signature,{'address':p[2] if signature.startswith('ntp') else p[1]}
    if signature in ('acl','v1_bgp_export','v1_ospf_export','v1_cpu_white','v1_cpu_black','v1_cpu_flow'):
        return signature,{'id':int(p[-2] if signature.endswith('_export') else p[-1])}
    if signature in ('v1_traffic_class','v1_traffic_in','traffic_behavior','traffic_policy','vpn_instance'):
        return signature,{'name':p[1] if signature=='v1_traffic_in' else p[2]}
    if signature=='traffic_classifier_binding':
        return signature,{'classifier':p[1],'name':p[3]}
    if signature=='vpn_rd':
        return signature,{'rd':p[-1]}
    return None
