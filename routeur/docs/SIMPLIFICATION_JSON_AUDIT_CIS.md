# Simplification du JSON d'audit CIS

## Résultat

L'export JSON utilisateur conserve la structure globale du rapport d'audit et
projette chaque objet de `findings` sur exactement quatre propriétés, dans cet
ordre :

1. `check_id`
2. `title`
3. `status`
4. `applicability`

Le rapport détaillé reste distinct et inchangé. Il continue d'alimenter le
dashboard, les preuves, les statistiques et les exports CSV et HTML. Le JSON
normalisé `RouterContractV1` n'est pas concerné par cette projection.

## Fichiers modifiés

- `audit/models.py` : ajout de la projection `export_audit_report` et de l'ordre
  contractuel `AUDIT_EXPORT_FINDING_FIELDS`.
- `webapp.py` : ajout de la projection dans la réponse d'analyse destinée au
  bouton d'export et utilisation de la même projection par l'endpoint JSON
  `/api/audit`.
- `web/index.html` : le dashboard conserve `payload.audit`, détaillé, tandis que
  le bouton d'export JSON télécharge `payload.audit_export`. Une validation
  compare les quatre valeurs et leur ordre avant d'accepter l'export. Le fichier
  d'audit reprend le nom de base du fichier importé avec l'extension `.json`
  (par exemple `routeur.cfg` produit `routeur.json`). Le contrat normalisé
  utilise le même nom de base suivi de `-norm.json` (`routeur-norm.json`) afin
  de distinguer clairement les deux artefacts.
- `tests/test_audit_json_export.py` : tests automatisés de la projection, du
  profil cumulatif et de l'intégration dashboard/export.
- `docs/SIMPLIFICATION_JSON_AUDIT_CIS.md` : présent rapport.

Les composants `audit/cis.py` et `web_analysis.py` ont été inspectés mais ne
nécessitent aucune modification. Le premier produit toujours le modèle interne
détaillé ; le second transporte toujours ce modèle vers le dashboard.

## Mécanisme de simplification

`export_audit_report` reçoit un `AuditReport`, le sérialise sans changer ses
métadonnées globales (`profile`, `counts`, `execution_counts`, `scope`, etc.),
puis remplace uniquement la liste sérialisée `findings` par une projection des
objets `Finding` internes.

La compréhension de dictionnaire parcourt un tuple de champs ordonné. L'ordre
d'insertion Python, puis l'ordre de sérialisation JSON, est donc explicitement :
`check_id`, `title`, `status`, `applicability`. Aucun champ optionnel ou `null`
n'est ajouté.

La fonction ne recalcule aucune valeur. Elle reprend le titre, le verdict et
l'applicabilité du résultat réel du moteur. Elle ne modifie pas le rapport source.

## Exemple avant/après

Avant, dans le rapport interne détaillé :

```json
{
  "check_id": "CIS-1.1.2",
  "title": "Enable 'aaa authentication login'",
  "status": "PASS",
  "severity": "high",
  "reason": "Declared authentication methods and references are established",
  "evidence": [
    {
      "json_pointer": "/system/aaa/enabled",
      "observed_value": true
    }
  ],
  "references": [],
  "recommendation": "Review CIS benchmark for remediation steps.",
  "applicability": "APPLICABLE",
  "execution_status": "EXECUTED"
}
```

Après, dans l'export JSON utilisateur :

```json
{
  "check_id": "CIS-1.1.2",
  "title": "Enable 'aaa authentication login'",
  "status": "PASS",
  "applicability": "APPLICABLE"
}
```

## Tests réalisés

Commande exécutée :

```text
.\.venv\Scripts\python.exe -m pytest -q
```

Résultat :

```text
.......                                                                  [100%]
7 passed in 1.58s
```

Les tests vérifient :

- la présence exclusive des quatre propriétés dans chaque finding ;
- leur ordre avant et après une sérialisation/désérialisation JSON ;
- les 88 contrôles éligibles du profil cumulatif Level 1 + Level 2 et leur ordre ;
- l'identité exacte de `check_id`, `title`, `status` et `applicability` entre le
  rapport moteur et l'export ;
- la conservation de toute la structure globale du rapport ;
- l'absence de mutation des findings détaillés et la disponibilité de
  `reason`, `evidence`, `references`, `recommendation`, `severity` et
  `execution_status` ;
- la coexistence, dans la réponse dashboard, du rapport détaillé et de sa
  projection d'export ;
- l'utilisation de la projection par le bouton JSON et le maintien du rapport
  détaillé pour l'affichage et les autres exports.

Un seul cas de configuration automatisé a été utilisé ; aucune campagne de 10
ou 20 configurations n'a été relancée.

Une vérification d'intégration supplémentaire via `webapp.analyze` a confirmé :

```text
dashboard_findings 88
export_findings 88
export_keys ['check_id', 'title', 'status', 'applicability']
details_preserved True
normalized_contract 1.0.0
```

## Confirmation sur le moteur CIS

Aucun évaluateur, critère d'applicabilité, contrôle, catalogue, parser,
normaliseur ou template TTP n'a été modifié. Les objets `Finding` internes et
leurs valeurs restent inchangés avant et après projection. Les verdicts
`PASS`, `FAIL`, `NEEDS_REVIEW` et `NOT_APPLICABLE` sont repris tels quels par
l'export.
