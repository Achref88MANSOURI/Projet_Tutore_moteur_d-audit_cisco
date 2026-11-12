# Phase 6 — Limites restantes

## Campagne de dix configurations

Les fichiers et rapports abrégés ne sont pas disponibles. Les 880 verdicts ne
peuvent pas être recalculés, comparés ni attribués à des preuves. Le CSV marque
explicitement ces cas `NOT_RECONSTRUCTED`.

## NTP

`NTP-REL-01` prouve une cohérence statique d'identifiants dans la configuration
fournie. Il ne prouve ni que le secret correspond au serveur distant, ni la
synchronisation, ni la validité cryptographique, ni l'acceptation par IOS.

L'endpoint `/api/audit` accepte un RouterContractV1 externe sans SourceMap
scellée ; il ne peut donc pas transformer les absences en incohérences
définitives. `/api/analyze` dispose, lui, du contexte de couverture de la même
opération.

Les diagnostics exposent des JSON Pointers validés mais ne disposent pas encore
d'un objet `PublicProvenance` parallèle avec lignes sources. Le dashboard ne
fabrique aucune ligne de preuve pour eux.

## OSPF

Le moteur prouve la configuration effective selon les règles d'héritage
documentées ; il ne prouve pas l'adjacence, la concordance des clés chez les
voisins ni leur acceptation temporelle sur un routeur réel.

## ACL VTY

La compatibilité d'une ACL nommée reste indéterminée sans image exacte ou preuve
opérationnelle. Le champ `device.software_version` textuel ne constitue pas une
attestation de plateforme.

Le moteur confirme l'existence et l'association d'une ACL, pas que sa politique
est suffisamment restrictive pour l'organisation. Une analyse sémantique de
politique ACL devrait être un diagnostic distinct et disposer d'un oracle
normatif explicite.

## NEEDS_REVIEW légitimes

Les inventaires physiques TTY, les utilisateurs SNMPv3 persistants, la
classification des interfaces externes et les trois contrôles manuels restent
hors preuve du seul running-config. Aucun PASS/FAIL n'a été forcé.

## Origine effective dans le frontend

`effectiveOrigin()` recherche encore certains termes dans `finding.reason` pour
identifier les valeurs par défaut ou absences prouvées. Le graphe de routage
contient une métadonnée `origin` explicite, mais `Finding` n'expose pas encore
une origine structurée générique pour toutes les familles. Cette dette est
documentée ; elle n'a pas été corrigée par une inférence supplémentaire ou un
changement de statut.

## Validation sur image Cisco

Restent à tester sur des images IOS/IOS-XE autorisées : acceptation des syntaxes
ACL VTY nommées par train, comportement exact des commandes NTP remplacées et
validation opérationnelle OSPF/NTP. Aucun test synthétique n'est présenté comme
validation à 100 %.
