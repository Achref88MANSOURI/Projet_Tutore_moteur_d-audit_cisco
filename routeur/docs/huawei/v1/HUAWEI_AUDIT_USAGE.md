# Exécuter l’audit Huawei NetEngine 8000 V1.0

Depuis la racine du dépôt, remplacer les chemins ainsi que le modèle et la release par les données vérifiées de la cible. Le dossier de sortie doit être nouveau.

```powershell
.\.venv\Scripts\python.exe routeur\audit_cli.py capture.txt --output resultat-huawei --os-family huawei_vrp8 --benchmark huawei-netengine-v1.0 --huawei-model "NetEngine 8000 M14" --huawei-release V800R023C00SPC500 --input-completeness complete --huawei-policy politique-huawei.json
```

Conserver l’écho de `display current-configuration include-default` et le terminateur `return`. La CLI rapproche la release fournie de l’en-tête lorsqu’il est présent. La détection `auto` existante concerne la CLI de normalisation. L’opération Python est `huawei.audit_v1.analyze_configuration(text, platform=…, release=…, declared_complete=…, policy=…)`. Elle normalise la capture dans la même opération et charge les fichiers fournis dans `Huawei_Audit_Control_Catalog_V1/` à la racine du dépôt.

## Politique CORE-B

Le fichier local facultatif contient `profile_version` égal à la chaîne `"1.0"` et un objet `controls`. Chaque clé est un identifiant de contrôle et la valeur est une liste de lignes.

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
| `NOT_VERIFIABLE` | Capture non qualifiée, politique ou référence manquante, conflit ou valeur hors du sous-ensemble interprétable. |

`CAPTURE_CONTAINS_UNQUALIFIED_LINES` indique qu’au moins une ligne ou un marqueur empêche de qualifier la structure. `ACL_EMPTY_AMBIGUOUS_OR_UNSUPPORTED` signale une définition locale insuffisante pour résoudre la liaison. La synthèse compte séparément les quatre verdicts.
