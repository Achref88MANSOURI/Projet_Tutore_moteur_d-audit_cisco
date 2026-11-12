# Phase 6 — Corrections implémentées

## `audit/diagnostics.py`

Nouveau module sans parsing CLI :

- `DiagnosticEvidence` : pointeur canonique et valeur non sensible observée ;
- `ConfigurationDiagnostic` : contrat séparé des findings CIS ;
- `ntp_key_consistency()` : joint serveurs, clés définies et intervalles
  trusted-key ;
- `evaluate_configuration_diagnostics()` : point d'entrée stable.

Règles de décision :

- une association sans identifiant est incohérente ;
- une référence absente de l'inventaire défini/trusted est incohérente
  uniquement si cette famille est qualifiée ;
- une contradiction certaine domine une autre association indéterminée ;
- toutes les associations observées valides ne deviennent CONSISTENT que si
  l'inventaire des serveurs est qualifié ;
- aucun secret n'est lu ni sérialisé.

## `web_analysis.py`

- `AnalysisResponse` expose `diagnostics` hors `AuditReport`.
- Le contexte de complétude scellé de la même opération qualifie le diagnostic.
- `validate_public_response()` refuse les IDs dupliqués, les pointeurs sensibles
  et les valeurs qui ne correspondent pas au contrat normalisé.

## `cis_operation.py`

`ConfigurationAnalysis` transporte les mêmes diagnostics pour l'API Python,
avec le contexte scellé déjà utilisé par l'audit CIS.

## `webapp.py`

- La réponse dashboard conserve les diagnostics.
- L'export JSON d'audit les ajoute au niveau global, sans modifier la projection
  à quatre champs des findings.
- `/api/audit`, qui reçoit un JSON normalisé non scellé, produit une conclusion
  conservative : les absences non qualifiées restent NEEDS_REVIEW.

## `web/index.html`

- Affichage distinct « diagnostics complémentaires — hors catalogue CIS et hors
  calcul de conformité ».
- Validation structurelle avant rendu.
- Rendu DOM avec `textContent` et export HTML avec `escapeHtml`.
- Inclusion dans l'export JSON/HTML, jamais dans les comptes CIS.

## OSPF et ACL

Aucune règle n'a été modifiée. Les reproductions ont montré que :

- l'override OSPF `null` est déjà correctement résolu ;
- la clé déclarée reste distincte du mode effectif ;
- l'ACL nommée est correctement parsée/jointe, puis volontairement qualifiée
  en REVIEW faute de preuve de plateforme.

Des tests de non-régression ont été ajoutés au lieu d'un changement artificiel
de verdict.
