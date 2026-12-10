# MISSION CODEX — J14 : validation externe du pipeline Juniper

## Objectif et contraintes

Dans `C:\Users\achre\tutoré\network-config-normalizer-ttp`, valider le moteur Juniper J13.2 sur les sept configurations originales vMX du laboratoire SR-PCE, indépendantes des LAB synthétiques J13.1. Le dossier `Junos_J14_external_vmx/` se trouve à la racine. Lire AGENTS.md, le manifest, les oracles et les rapports J13.2 pertinents. Ne pas modifier le moteur, les anciens tests, les configurations ni les oracles pendant ce diagnostic. Pas de commit/push, ni de connexion aux équipements. Maximum deux sous-agents simultanément, pas de délégation récursive ; réutiliser le harnais et les agents existants.

## A — Préflight et provenance

Vérifier les 7 SHA-256 et les SHA Git du manifest. Les fichiers sont des commandes SET sauvegardées, le build déclaré est `20190319.203446_builder.r1013243` ; les images EVE-NG portent `19.1R1.6`. Ne jamais substituer cette dernière au build, ni inventer une capture show version. Les originaux comportent des credentials de laboratoire : ne pas les afficher, journaliser ou exporter. Aucun résultat brut non masqué ne doit être écrit. La licence amont n'étant pas établie, maintenir les fichiers et résultats sensibles hors Git. Établir le snapshot Git de référence sans modifier les sources.

## B — Exécution indépendante

Pour chaque EXT-VMX-01 à 07, utiliser les interfaces publiques existantes du pipeline Juniper (parse, normalize, audit_configuration et transaction publique/CLI). Adapter les options à leur signature réelle. Employer le benchmark CIS_JUNIPER_OS_V2_1_0, profil 2 incluant niveau 1, format set, plateforme vmx déclarée. Ne jamais fournir les oracles au moteur. Réaliser deux campagnes séparées :

1. principale : source et complétude unknown (ou valeur équivalente réellement supportée), sans observations ni contexte métier inventés ;
2. sensibilité : committed/complete à titre d'hypothèse explicite, jamais présentée comme un fait de provenance. Ne pas fusionner les scores des deux campagnes. Identifier les changements de verdict dus à cette seule hypothèse.

Pour chaque campagne, contrôler les 178 findings distincts par équipement, la parité des verdicts/applicabilité entre staging et transaction publique, les pointeurs de preuve, la confidentialité du vrai DTO avant export et les exceptions. Une absence de directive observée dans un fichier n'est pas une absence effective certaine si le périmètre est incomplet.

## C — Parsing, normalisation et audit

Comparer les 141 unités déclaratives de `oracles/` aux faits réellement produits, sans reconstituer les valeurs manquantes dans le comparateur. L'oracle est lexical, non exhaustif ; vérifier sa justesse avant de le noter. Comparer les collections par identité et conserver les lignes physiques. Distinguer CORRECT, MISSING, INCORRECT, UNRESOLVED, NOT_COMPARABLE et faux positifs démontrés. Vérifier en particulier hostname, build, SSH, interfaces physiques/unités/familles, loopbacks IPv4/IPv6, AS, groupes et voisins BGP, IS-IS, MPLS, RSVP, PCEP, SR, SNMP et Syslog. Les domaines non projetés dans RouterContractV1 doivent rester natifs ou être signalés, pas inventés. Vérifier la résolution BGP et l'isolation des portées, sans déduire des sessions établies ni une topologie réelle de la configuration seule.

Établir indépendamment un oracle CIS ciblé avant de comparer les verdicts : partir des directives originales et des procédures du PDF CIS Juniper OS v2.1.0 (notamment SSH 6.10.1.2/5, Telnet/FTP, NTP, Syslog, loopback/filtrage et authentification BGP). Documenter pour chaque attente le contrôle, l'hypothèse, la référence de page, les lignes et le raisonnement ; distinguer preuve statique, opérationnelle, applicabilité et valeur par défaut qualifiée. Si une attente est incertaine, l'exclure explicitement du score et expliquer. Aucun oracle des 178 contrôles n'est fourni : ne pas présenter 1246 findings comme 1246 tests de justesse. Les sept routeurs d'une même topologie ont des configurations corrélées. Rechercher les faux PASS, faux FAIL, revues inattendues et concordances obtenues pour une mauvaise raison. Contrôler notamment l'absence de fuite de secrets dans JSON, preuves, HTML, archives, messages d'erreur, sans écrire le littéral dans un rapport.

## D — Diagnostic et résultats

Produire `Junos_J14_external_vmx_results/` (hors Git pour les données sensibles) : `VALIDATION_REPORT.md`, `summary.json`, `fact_comparison.csv`, `audit_comparison.csv`, `ROOT_CAUSE_ANALYSIS.md`, `oracle_cis.json`, et un dossier par cas avec sorties protégées et preuves. Préserver les résultats J13.2. Présenter la matrice de confusion sur attentes qualifiées seulement, les dénominateurs, les résultats par campagne, les limites de version, les problèmes de parsing/normalisation/règle/applicabilité/export et les reproductions minimales. Mesurer les durées par étape sur plusieurs répétitions raisonnables après échauffement, indiquer taille, médiane, environnement, et séparer temps d'E/S. Ne pas interpréter un benchmark ponctuel comme preuve de performance à grande échelle.

Ne corriger aucun défaut pendant J14 ; proposer la priorité et les tests de régression d'une mission distincte. Si nécessaire, comparer avec les LAB J13.2 sans modifier leurs oracles. Vérifier en fin de mission que les sept empreintes originales et les sources applicatives n'ont pas changé. Exécuter la mission maintenant sans demander d'accord intermédiaire. Rapporter les résultats mesurés et les limites, puis conclure J14_VALIDATION_COMPLETE ou J14_VALIDATION_PARTIAL. Le statut décrit la campagne, pas une certification de conformité du moteur.
