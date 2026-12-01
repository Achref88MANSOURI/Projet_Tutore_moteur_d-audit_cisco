# Phase 6 — Diagnostic initial

## État du workspace

- Workspace inspecté : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
- `HEAD` local : `5bb53caae316ff45d5ffaecc0a926a258285572d`, identique au commit de
  référence fourni.
- Le worktree contenait déjà les changements non commités de simplification
  d'export JSON ; ils ont été préservés.
- Aucun commit, push, reset, clean ou changement de branche n'a été effectué.

## Disponibilité de la campagne indépendante

Une recherche récursive, hors `.git` et `.venv`, n'a trouvé ni `level2(4).zip`,
ni aucun des dix fichiers `01_HQ_CORE_OSPF_MD5_L2.cfg` à
`10_REMOTE_RIP_OVERRIDE_BGP_TEMPLATE_L2.cfg`.

Les totaux historiques 469 PASS, 164 FAIL, 93 NEEDS_REVIEW et 154
NOT_APPLICABLE sont donc conservés comme baseline descriptive. Ils n'ont pas
été reproduits ni utilisés comme oracle.

## Pipeline reconstitué

| Étape | Point d'entrée | Observation |
|---|---|---|
| TTP | `parser/run_ttp.py`, `templates/cisco_ios/` | Produit des captures validées et une vue masquée des secrets. |
| Normalisation | `normalizer/engine.py`, `normalizer/domains/` | Rejoue les captures dans l'ordre et construit le contrat canonique. |
| Contrat | `schemas/router_contract_v1.py` | Les identifiants NTP, relations ACL et propriétés OSPF nécessaires existent déjà. |
| Configuration effective | `audit/resolvers/` | Qualifie héritage, override, valeurs par défaut et applicabilité sans parser la CLI. |
| CIS | `audit/cis.py`, `audit/rules/` | Produit 88 findings éligibles sur 90 contrôles catalogue, dont 3 manuels. |
| Preuves | `normalizer/provenance.py`, `audit/provenance.py` | Lie les JSON Pointers à une SourceMap scellée et masque les lignes sensibles. |
| API | `web_analysis.py`, `webapp.py` | Valide le contrat, les comptes, les preuves et la taille avant publication. |
| Dashboard | `web/index.html` | Affiche les findings détaillés et exporte une projection JSON séparée. |

## Frontières de preuve existantes

- `input_completeness=complete` ne suffit pas seul : les absences positives
  requièrent aussi un contexte de couverture scellé issu de la même opération.
- Une commande reconnue partiellement révoque la qualification de la famille
  concernée.
- Les violations certaines précèdent les cibles indéterminées dans
  `cis_routing.Decisions.finish()`.
- Une collection vide ne constitue pas automatiquement une preuve d'absence.
- Les valeurs secrètes sont remplacées par des indicateurs de présence avant le
  contrat et ne sont pas disponibles dans `AuditReport`.

## Reproductions minimales

- NTP clé 6 définie/trusted, serveur key 7 : les quatre CIS restent PASS dans
  le pipeline scellé, mais aucune cohérence transversale n'existait.
- OSPF area MD5 + clé MD5 + override local `authentication null` : `3.3.2.1`
  PASS et `3.3.2.2` FAIL ; le graphe résolu contient simultanément la clé 5
  déclarée et le mode effectif `none`.
- ACL VTY nommée correctement parsée et résolue : `1.2.4` et `1.2.5` restent
  NEEDS_REVIEW à cause d'une garde de compatibilité plateforme explicite.

## Couverture de tests initiale

Le workspace ne publiait qu'un fichier de tests local, consacré à l'export JSON
d'audit. La Phase 6 ajoute une suite ciblée NTP, OSPF, ACL, API, dashboard et
sécurité. Aucun pourcentage de couverture n'est revendiqué, faute de campagne
historique et de mesure de couverture configurée.
