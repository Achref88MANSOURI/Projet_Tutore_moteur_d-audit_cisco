# Journal de campagne

La campagne utilise le code de production au commit `7fce4e8`, Python 3.12.14, TTP 0.10.1, Pydantic 2.14.1 et jsonschema 4.26.0. Elle rejoue les 15 fichiers originaux des trois parties de `test-huwei`. Les 56 fichiers sont inventoriés par chemin, taille et empreinte dans `STATISTICS.json`. Les trois inventaires source sont des déclarations documentaires et incluent des fichiers extérieurs au corpus. Les couvertures locales et cumulatives restent des métadonnées d’origine. Les oracles JSON et la traçabilité des 565 directives ont été vérifiés.

Depuis la racine du dépôt sous PowerShell.

```powershell
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
.\.venv\Scripts\python.exe reports\huawei_validation\replay.py
```

Pour chaque fichier, le script appelle l’opération publique `analyze_configuration` en lui transmettant la complétude déclarée. Il la rejoue avec une cible hypothétique, reproduit les étapes `parse_huawei` et `normalize_huawei` séparément et compare leur document à celui de l’opération publique. Un troisième passage de normalisation et les appels locaux aux résolveurs ou comparateurs isolent les problèmes en aval. Les hypothèses de source ne sont pas injectées dans la capture. Les objets exportés portent la distinction entre résultats du workflow et sondes.

Le rendu HTML de production est appelé en mémoire sur les résultats expurgés et contrôlé pour les 69 identifiants. Les JSON du dossier `results` et le rendu sont expurgés. Les adresses et noms d’objets sont masqués, les mots de passe et autres champs repérés sont retirés. La CLI d’archivage n’a pas été utilisée pour persister les données brutes.

Cette campagne teste uniquement les fichiers fournis. Les diagnostics de syntaxe restent locaux. Aucun scénario CLI supplémentaire, correction du moteur ou écart d’oracle n’a été écrit dans le corpus.
