# Mission Codex — intégrer Huawei VRP 8 v0.4 (TTP obligatoire)

Workspace : `C:\Users\achre\tutoré\network-config-normalizer-ttp`.
Extraire dans un dossier temporaire, lire STATUS.md, REVIEW_V04.md, le catalogue et les sources. Respecter AGENTS.md et les modifications utilisateur. Aucun commit/push, audit Huawei, UI ou modification RouterContractV1.

## Architecture non négociable

TTP est le moteur de parsing. Python prépare les lignes, valide les contextes/arguments et effectue la normalisation. Ne pas rétablir le moteur de reconnaissance v0.3 ni un fallback regex. Les 11 templates sous `routeur/templates/huawei_vrp8/` doivent réellement être chargés à l'exécution. Les motifs historiques du catalogue servent à documenter la migration uniquement.

## Portes de validation avant fusion

1. Inspecter le workspace et la branche, établir la baseline Cisco/Juniper. Comparer la version locale à l'overlay avant de copier uniquement les composants Huawei ; ne rien écraser sans examen. Utiliser la version TTP déjà verrouillée par le dépôt, sans mise à niveau arbitraire. Si elle est indisponible, signaler le blocage.
2. Dans un espace de test, exécuter avec l'interpréteur du projet :

```powershell
Set-Location 'C:\Users\achre\tutoré\network-config-normalizer-ttp\routeur'
python -c "from ttp import ttp; print('TTP import OK')"
$env:HUAWEI_REQUIRE_CONTRACT='1'
python -m pytest -q tests/test_huawei_ttp_migration.py --tb=short
python -m pytest -q tests/test_huawei_overlay.py tests/test_huawei_v03.py --tb=short
python -m huawei tests/huawei_fixtures/synthetic_basic.cfg --platform 'NetEngine 8000 M8' --release V800R023C00SPC500 --include-default --output tmp/huawei-v04
python -m huawei.benchmark
Remove-Item Env:HUAWEI_REQUIRE_CONTRACT
```

3. Corriger toute incompatibilité réelle de TTP (syntaxe des templates, groupes table, résultats, collisions, capture de valeurs, ordre des lignes), sans fallback. Ajouter des cas indépendants positifs/négatifs pour chaque famille, notamment espaces multiples, marqueurs, formes optionnelles, secrets, faux contextes, suffixes inattendus. Vérifier que modifier un template modifie réellement le résultat ; redémarrer le processus pour invalider le cache des templates. Vérifier la projection contre le contrat Python et JSON Schema réels, aucun skip.
4. Étendre la couverture à partir des Command References officielles et captures authentifiées `display current-configuration include-default`. Les 160 signatures ne sont pas exhaustives, 65 restent candidates. Ne pas inventer la sémantique de `~`, des groupes ou des releases non qualifiées. Préserver le contrat et les comportements existants.
5. Exécuter la non-régression Cisco/Juniper selon la baseline et documenter les résultats. Ne pas déclarer le parseur validé si TTP n'a pas été exécuté avec succès. Mesurer les performances de v0.4 et ne pas réutiliser celles de v0.3.
