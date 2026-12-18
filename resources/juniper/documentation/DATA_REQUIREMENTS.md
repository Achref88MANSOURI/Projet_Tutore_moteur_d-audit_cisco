# Exigences de données pour l’audit Junos MX/vMX

[Matrice des 178 recommandations](CIS_CONTROL_MATRIX.json). Source locale, Center for Internet Security, *CIS Juniper OS Benchmark* v2.1.0, couverture datée du 23 novembre 2020. Les pages indiquées sont les pages physiques du PDF. Le numéro imprimé en pied de page est inférieur de un. Le périmètre d’implémentation du dépôt est MX/vMX. Le document CIS couvre plusieurs familles Junos et cite MX240 sous 15.1R7 et vMX sous 18.3R1.9 parmi les environnements testés (PDF p. 12). Cette liste donne les environnements d’essai historiques. La prise en charge d’une fonction se vérifie par modèle, version et mode du système.

| Domaine | Automatisés | Manuels |
| --- | ---: | ---: |
| 1 — Général | 0 | 8 |
| 2 — Pare-feu | 0 | 7 |
| 3 — Interfaces | 10 | 3 |
| 4 — Protocoles | 22 | 6 |
| 5 — SNMP | 9 | 0 |
| 6 — Système | 107 | 6 |
| Total | 148 | 30 |

Les 178 identifiants et types ont été rapprochés du corps (PDF p. 18–488), du sommaire (PDF p. 3–11) et de l’annexe récapitulative (PDF p. 489–495). Les pages de début du sommaire concordent avec le corps. Les titres sources se trouvent dans la matrice. Les noms de faits de la matrice décrivent les données métier, indépendamment du nommage des champs du parseur.

## Portée, complétude et provenance

| Donnée | Représentation nécessaire |
| --- | --- |
| Identité | Constructeur, modèle et famille, version Junos réellement observée si disponible, mode FIPS, portée de l’opération et référence à l’appareil. Les capacités matérielles portent sur la bonne RE, le bon PIC ou le bon port. |
| Portée de configuration | Logical system, routing instance, interface, unité et famille, selon le fait. Une portée globale ne couvre une cible que si la résolution Junos le confirme. |
| Valeur effective | Conserver le chemin local, les références et les provenances d’héritage et d’exclusion. Une valeur par défaut exige une source datée et applicable. La présence d’un groupe seul ne prouve pas l’application. |
| Inventaire | Couverture explicite par famille et par étendue. Un inventaire complet et vide démontre l’absence. Une vue filtrée ou un échec de parsing laisse l’absence indéterminée. |
| Observation | Résultat qualifié avec origine de collecte, horodatage et correspondance d’équipement. Une session absente ne suffit pas à exclure un pair configuré. |
| Secret | Présence, type et, si nécessaire, résultat de comparaison produit au point de collecte. Masquer valeurs brutes, clés, noms de communautés, chaînes URI et hashes. L’unicité de secrets salés dépend d’une attestation du coffre ou du procédé de génération. |
| Temps et quantités | Conserver valeur et unité. Dédupliquer les serveurs par identité qualifiée. Un seuil sur le nombre de sessions, un délai et une cadence demeurent des types distincts. |
| Références | Identifier l’objet source et la cible, contrôler leur résolution et leur portée. Une référence déclarée vers une liste, une SA ou une chaîne de clés ne démontre pas que sa cible existe. |
| Contexte métier et réseau | Rôles OOB/externes/non fiables, chemins d’administration, usages LLDP/DHCP et dial-in, pairs attendus, comptes d’urgence et d’automatisation. Porter le périmètre, la date et le producteur de chaque attestation. |

## Évaluation

La sélection de profil et le support de plateforme précèdent le verdict. `NOT_APPLICABLE` requiert une preuve que la portée est exclue, par exemple une famille IPv6 complètement absente pour 6.22. Les interdictions de service, telles que Telnet (6.10.6), peuvent être satisfaites par une désactivation effective démontrée. Une limitation SSH (6.10.1.3) a une portée conditionnée par l’activation SSH.

Une règle universelle raisonne sur chaque entité et lui associe ses propres preuves. Une entité applicable et non conforme suffit à établir un écart. Pour conclure `PASS`, toutes les entités applicables doivent être couvertes, évaluables et conformes. Un héritage non résolu, une origine incohérente ou une donnée métier absente entraîne `NEEDS_REVIEW` si aucun écart décisif n’est déjà établi.

| Groupe | Preuves et opérateurs déterminants |
| --- | --- |
| 2.1–2.7, 3.6–3.10 | Inventorier les familles et les instances, puis rattacher les filtres d’entrée effectifs au lo0 ou aux interfaces externes. Les filtres nécessitent les termes ordonnés, les correspondances de ports, protocoles et préfixes, les actions terminales et les policers. Les contrôles sur les flux autorisés exigent la topologie et les usages. |
| 3.1–3.5 | Séparer autorisation dial-in, restrictions d’appelant et profil CHAP. Évaluer VRRP par unité, famille, groupe et version. VRRPv3 ne fournit pas la même authentification que VRRPv2 IPv4. Une interface inactive peut rester affectée à une fonction. |
| 4.1–4.12 | Résoudre l’héritage du protocole, groupe, pair, interface, niveau, zone ou LSP. Suivre les chaînes de clés et SA IPsec jusqu’aux algorithmes et à la présence du matériel d’authentification. L’eBGP public demande le rattachement effectif des politiques d’import et un contexte de peering. |
| 5.1–5.9 | Séparer communautés, client lists, USM local-engine, VACM et écoutes d’interface. Vérifier le rôle OOB par une preuve qualifiée. Les préfixes de nom des interfaces ne suffisent pas à établir ce rôle. |
| 6.1–6.9 | L’ordre AAA est une liste ordonnée de méthodes; distinguer déclaration, utilisation et joignabilité des serveurs. Corréler classe et compte, serveur NTP et clé, et serveur AAA et adresse source. MFA et complexité des secrets reposent sur des preuves métier distinctes. |
| 6.10–6.11 | Évaluer séparément SSH, J-Web, XNM, NETCONF, REST et ports physiques. Relier certificat, CSR et profil CA aux preuves PKI pertinentes. Qualifier les interfaces et les adresses d’écoute OOB. |
| 6.12–6.23 | Représenter les sélecteurs Syslog par destination, facility et sévérité. Les qualités du réglage d’usine, de la version, du fuseau et des capacités RE/PIC ne se déduisent pas d’une absence de texte. |

## Points à arbitrer lors de l’implémentation

- 3.6 apparaît au niveau 1 dans son corps (PDF p. 91). Le renvoi dans 6.21 le qualifie de niveau 2 (PDF p. 484). Le corps et le sommaire font foi pour l’inventaire.
- 4.1.3 décrit le réglage du TTL sortant par pair eBGP. Ce réglage seul ne prouve pas que les paquets entrants sont soumis à une validation GTSM (PDF p. 108–109).
- Le PDF présente IPsec comme solution de remplacement à MD5 pour BGP et OSPFv2 (PDF p. 105 et 141). Une référence BGP IPsec déclenche la revue de l’association et de l’alignement entre pairs. Une SA OSPFv2 SHA complète satisfait l’alternative de 4.3.1.
- 4.3.2 demande une SA SHA. L’absence de la chaîne `md5` ne qualifie pas une SA incomplète ni un algorithme inconnu (PDF p. 141–144).
- 6.4.2 et 6.9.2 demandent des preuves manuelles. Pour 6.9.1, le score automatisé porte sur la présence d’un mot de passe root. L’audit du PDF explicite cette limite (PDF p. 324–325).
- 6.4.1 concerne les ports de diagnostic des cartes de contrôle (PDF p. 227–228). 6.23 s’étend aux châssis modulaires capables de recevoir un PIC avec console (PDF p. 487–488). Le MX240 dispose d’une carte de contrôle dédiée et peut recevoir des PIC. Le vMX qualifié utilise des plans de contrôle et de transfert virtualisés. Si le matériel reste indéterminé, le verdict conserve l’applicabilité en revue. [Commande Junos pour les ports de diagnostic](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/diag-port-authentication-edit-system.html) · [Architecture du MX240](https://www.juniper.net/documentation/us/en/hardware/mx240/topics/concept/mx240-description.html) · [Architecture du vMX](https://www.juniper.net/documentation/us/en/software/vmx/vmx-getting-started/topics/concept/vmx-overview.html)
- 6.6.11 exige dix caractères dans le titre, la description et l’audit. La commande de remédiation indique huit. L’évaluateur applique le seuil de dix du critère d’audit (PDF p. 278–279).
- 6.10.1.4, 6.10.3.3 et 6.10.4.1 demandent une lecture de l’unité Junos applicable. Pour SSH, Juniper précise une limite exprimée en tentatives par minute et par famille IP. L’audit 6.10.1.4 applique le seuil de 4 au champ configuré. L’évaluateur conserve ce seuil sans conversion. Le chiffre illustratif 60 n’est pas un seuil des deux autres contrôles. [Référence Juniper SSH](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/ssh-edit-system.html)
- La documentation actuelle de Juniper décrit des valeurs d’accès distant qui varient avec la configuration d’usine. Les mentions historiques de SSH ou FTP activé par défaut dans le PDF ne permettent pas de trancher une absence déclarative. Une valeur explicite ou une preuve qualifiée d’état effectif tranche ce cas. [Valeurs par défaut de sécurité Junos](https://www.juniper.net/documentation/us/en/software/junos/junos-overview/topics/concept/junos-software-security-default-settings.html)
- 6.10.2.1 doit identifier la branche HTTP précisément. Un filtre texte qui cherche `http` peut également trouver `https`.
- 6.10.5.3 contrôle la présence du certificat dans le magasin Junos et son émission par une CA externe (PDF p. 405–408). Une chaîne publique dont la signature aboutit à une ancre approuvée démontre directement l’émission externe recherchée par le CSR dans le PDF. La liaison au magasin exige un identifiant et une empreinte concordants à la même date de capture.
- 6.10.5.4 associe le profil CA configuré à l’empreinte du certificat CA dans le magasin, puis compare l’ancre vérifiée à l’empreinte approuvée (PDF p. 409–411). Une ancre approuvée peut être autosignée. Les contrôles REST utilisent les résultats structurés issus de l’opération en cours. L’origine de la capture et son horodatage restent déclarés par l’opérateur.
- 6.10.5.5 et 6.10.5.6 exigent de distinguer une liste vide d’une liste explicite et effective. En 6.12.1, 6.12.2 et 6.12.6, interpréter les sélecteurs par tuple et destination; les crochets des expressions du PDF ne sont pas des alternatives régulières.
- Les valeurs MD5, SHA-1, 3DES, MS-CHAPv2 et Suite B sont des exigences ou tolérances historiques citées par cette édition selon le contrôle. Un avis cryptographique moderne appartient à une politique datée séparément.

Chaque contrôle automatisé référence un cas synthétique individuel dans `test_juniper_rules.py`. Des cas additionnels couvrent le rejet d’une preuve incomplète, les relations NTP et IPsec, et le parcours REST avec chaînes de certificats synthétiques. Pour 6.7.3, une configuration complète sans serveur d’amorçage permet d’établir un écart. La décision favorable exige encore une preuve de résolution et de joignabilité sur le réseau de gestion à l’amorçage.

La matrice est un document de travail dérivé. Les conditions de CIS pour les PDF non membres renvoient à CC BY-NC-SA 4.0. Les références à la source figurent dans le JSON. [Conditions CIS](https://www.cisecurity.org/terms-of-use-for-non-member-cis-products) · [Licence](https://creativecommons.org/licenses/by-nc-sa/4.0/)
