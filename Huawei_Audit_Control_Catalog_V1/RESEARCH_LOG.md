# Journal de qualification

Dossier traité à partir de la copie locale de Huawei_Work_Master_Evidence_FINAL.zip. L’archive contient 515 entrées, dont 514 couvertes par le manifeste interne, vérifiées par SHA-256. Le registre conserve son empreinte. La copie locale porte le nom sans suffixe. Le fichier joint portant le suffixe (1) a la même taille annoncée. Leurs empreintes respectives n’ont pas été comparées.

## Sélection

Lecture du README, des consignes et des statistiques, puis rapprochement de 61 fiches, 34 sujets et 72 index de preuve. Utilisation de la matrice des écarts et des enregistrements des répertoires web et IP Services. La consultation historique est limitée aux rattachements des références initiales et des sévérités, avec 99 entrées NDM et 123 Router.

## Qualification technique

Consultation ciblée de M pour la gestion et DCN, de I pour IPv4, IPv6, ND, ACL, politiques et routage, de H pour la motivation des exigences. Le texte des passages H et M a été réutilisé après rapprochement des empreintes avec les sources du dossier maître. Les copies W ont été exploitées par les références existantes et par vérifications ciblées, notamment les profils SSH, le retrait FTP, IS-IS virtual-access, les limites MBGP et MSDP, STP et les limites MAC. NIST AC-4 et RFC 3879 ont été vérifiés sur leurs publications respectives. Aucun document AR n’a servi à prouver une syntaxe de la cible.

## Recherches complémentaires

Les recherches visant une preuve exacte des mécanismes GTSM, de l’authentification du routage ordinaire, d’URPF, de SSHv1 et des fonctions CPU n’ont pas suffi pour généraliser les mécanismes concernés. Les indices EV et les limites correspondantes sont indexés dans EVIDENCE_REVIEW.csv.

- "V800R023C00SPC500" "M14" "peer" "valid-ttl-hops" BGP "IP Routing" 8000 site:support.huawei.com
- "V800R023C00SPC500" "M14" "ip urpf" Security 8000 configuration guide ipv4 Huawei
- "V800R023C00SPC500" "M14" "ip routing" OSPF IS-IS authentication-mode NetEngine 8000 configuration guide 08 scribd
- "V800R023C00SPC500" "M14" "ssh server compatible-ssh1x enable" undo "Basic Configuration" Huawei
- "V800R023C00SPC500" "M14" "ospf authentication-mode" "isis authentication-mode" peer password "NetEngine" MPLS LDP
- "V800R023C00SPC500" "cpu-defend-policy" "M14" NetEngine Security Command reference "AAA"
- "V800R023C00SPC500" "M14" ipv6 nd ra halt "undo" "ip option source-route enable" NetEngine Huawei
- site:csrc.nist.gov SP 800-53 rev 5 AC-4 Information Flow Enforcement SC-7 boundary protection NIST
- site:csf.tools AC-4 Information Flow Enforcement 800-53 revision 5
- site:rfc-editor.org RFC 7454 prefix filtering BGP 6.2.2.2 outbound filters
- site:rfc-editor.org RFC 3879 site local FEC0 section 4
- site:support.huawei.com "V800R023C00SPC500" "M14" "ip option source-route enable" "undo ip verify source-address" "undo ip forward-broadcast"

## Consolidation

Séparation des valeurs de seuil, des rôles et des liaisons. Déduplication par propriété, famille, vue et unité d’évaluation. Les sources et versions, les liens entre identifiants, les partitions et les paramètres ont été contrôlés par relecture des livrables. Les contrôles de cohérence n’évaluent aucune configuration.
