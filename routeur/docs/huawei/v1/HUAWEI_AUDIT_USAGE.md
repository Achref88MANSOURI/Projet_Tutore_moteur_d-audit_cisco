# Exécuter l’audit Huawei NetEngine 8000 V1.0

Ce guide concerne le profil historique. Le [guide de production V2.0](../../../../FINAL_VALIDATION/USAGE.md) décrit le nouveau profil autonome par défaut.

Depuis la racine du dépôt, fournir le contenu enregistré de `display current-configuration include-default`. L’utilisateur est responsable de la collecte. Le dossier de sortie doit être nouveau.

```powershell
.\.venv\Scripts\python.exe routeur\audit_cli.py capture.cfg --output resultat-huawei --os-family huawei_vrp8 --benchmark huawei-netengine-v1.0
```

Le modèle, la release, l’écho, l’en-tête logiciel, `return` et la déclaration de complétude sont facultatifs. Lorsqu’ils sont présents, ils documentent l’entrée. Les 69 contrôles examinent les faits disponibles dans le fichier.

En Python, utiliser `huawei.audit_v1.analyze_configuration(text)` ou `analyze_configuration(text, policy=policy)`. L’opération charge `Huawei_Audit_Control_Catalog_V1/` à la racine du dépôt. La normalisation seule est accessible avec `routeur/cli.py --os-family huawei_vrp8` ou `python -m huawei` depuis `routeur/`.

Pour traiter les fichiers `.cfg` d’un répertoire avec la CLI de production.

```powershell
.\run_huawei_batch.ps1 -InputDirectory test-huwei -OutputDirectory huawei_batch_results
```

Si l’exécution des scripts PowerShell est désactivée, lancer directement `.\.venv\Scripts\python.exe run_huawei_batch.py --input test-huwei --output huawei_batch_results`.

## Politique CORE-B

L’option `--huawei-policy politique-huawei.json` s’applique à la CLI. Le script batch accepte `-Policy politique-huawei.json`. Le fichier contient `profile_version` égal à la chaîne `"1.0"` et un objet `controls`. Chaque clé est un identifiant de contrôle et la valeur est une liste de lignes.

| Champ | Valeur |
| --- | --- |
| `target` | Objet contenant exactement les clés de la fiche dans `applicability_conditions.object_key`, dont `device_id` égal au `sysname` de la capture. |
| `scope` | `applies` ou `excluded`. |
| `parameters` | Pour `applies`, objet contenant tous les paramètres du contrôle dans `POLICY_PARAMETERS.json`, hors `scope` et `targets`. |
| `exemption` | Pour `excluded`, objet contenant `approved` égal à `true` et `reference` égal à l’identifiant local de la dérogation approuvée. |

Employer `con` ou `vty` pour les lignes, `public` pour les instances publiques, `multicast` et `unicast` pour les vues BGP correspondantes, `ipv4` pour la famille VPN, et `ipv4`, `ipv6` ou `unspecified` pour un chemin NETCONF. Les noms d’interface sont canonicalisés. Pour MP-38, renseigner chaque chemin déclaré selon sa famille et son port. `unspecified` désigne une famille omise dans la directive.

Une politique absente, invalide ou dupliquée sur une cible donne un résultat indéterminé pour cette cible. Les recommandations du référentiel ne fournissent aucune valeur par défaut. L’export identifie la ligne du profil local utilisée.

## Résultats

L’archive contient `report.html`, `normalized.json` et `audit.json`. Le JSON d’audit regroupe les 69 fiches, les objets, les valeurs observées et attendues, les lignes de capture, les références et les recommandations.

| Verdict | Interprétation |
| --- | --- |
| `PASS` | Valeur conforme et cibles applicables couvertes. |
| `FAIL` | Au moins un échec indépendant démontré. |
| `NOT_APPLICABLE` | Inventaire autonome qualifié sans objet, désactivation couverte par la fiche ou cibles explicitement exclues. |
| `NOT_VERIFIABLE` | Preuve, politique ou référence manquante, conflit ou valeur hors du sous-ensemble interprétable. |

`DEPENDENCY_LINES_UNRESOLVED` signale des lignes liées à la preuve ou à l’inventaire du contrôle. `ACL_EMPTY_AMBIGUOUS_OR_UNSUPPORTED` signale une définition locale insuffisante pour résoudre la liaison. Les contrôles indépendants poursuivent leur évaluation. Le champ `execution` distingue les contrôles examinés, les contrôles ayant atteint au moins une comparaison et le nombre total de comparaisons par objet.

## Catalogue autonome V1.1

Le [guide V1.1](../../../../reports/huawei_autonomous/USAGE.md) décrit le parcours sans politique et l’identifiant `huawei-netengine-v1.1`. La référence V1.0 ci-dessus reste utilisable explicitement.
