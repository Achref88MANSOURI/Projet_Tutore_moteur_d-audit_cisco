# Phase 2 — Plateforme et lignes TTY

Le worker accepte `show version`, `show line` et `show line <numéro absolu>`. Les observations scellées entrent dans `EffectiveConfiguration` avant l’évaluation CIS. Les résultats détaillés indiquent les captures utilisées dans `operational_sources`. Le périmètre reste celui des 88 contrôles.

| Observation | Résultat exploité |
|---|---|
| `show version` | Famille IOS ou IOS XE, version annoncée, version IOSd distincte lorsque identifiable, modèle, image locale et hostname lorsque présents. Les numéros de série sont écartés. |
| `show line` | Type et numéro absolu de chaque ligne reconnue, identifiant de port affiché, numéro relatif si explicitement fourni. Le lecteur accepte les formats `Tty Typ` et `Tty Line Typ`, les en-têtes répétés, les marqueurs de session et les plages sans support matériel. |
| `show line N` | Vérification du numéro dans le bloc, identification de la colonne `Idle EXEC`, conversion en secondes et état du délai. |
| CIS 1.1.5 | Correspondance avec les plages configurées, puis évaluation de l’association AAA et de ses méthodes par le moteur existant. |
| CIS 1.2.8 | Vérification de chaque TTY entre 1 et 600 secondes incluses. Une valeur nulle, `never` ou 601 secondes constitue un défaut. Une contradiction sur la même cible est signalée. Les besoins complémentaires précisent les numéros pour lesquels il manque un délai qualifié. |

### Décisions et limites

Le parseur Python conserve les deux versions lorsqu’une bannière XE et une bannière IOSd coexistent. Le modèle NTC étudié présente une seule variable de version. L’exemple Cisco du 2911 distingue notamment le port matériel et le numéro absolu. Une plage relative `line tty N` dont la correspondance physique reste inconnue peut donc laisser le contrôle en revue. [Cisco, versions IOS et IOSd](https://sec.cloudapps.cisco.com/security/center/resources/ios_nx_os_reference_guide) · [Template NTC et fixture XE](https://github.com/networktocode/ntc-templates/blob/master/tests/cisco_ios/show_version/cisco_ios_show_version1.raw) · [Cisco, numérotation](https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_a1.html) · [Exemple Cisco 2911](https://www.cisco.com/c/en/us/support/docs/security-vpn/secure-shell-ssh/212142-Configure-SSH-on-Tty-Lines-with-Menu-Opt.html)

La qualification de l’inventaire demande une déclaration complète, une table reconnue avec console et VTY, des types connus et des numéros couverts par les lignes ou le pied de tableau. Une table cohérente sans TTY peut établir `NOT_APPLICABLE`. Les autres formats restent partiels ou non pris en charge. Un défaut identifié sur une TTY peut établir `FAIL` même si une autre TTY reste indéterminée. Ces captures sont fournies manuellement. [Cisco, champs de show line et délais](https://www.cisco.com/c/en/us/td/docs/ios/termserv/command/reference/tsv_book/tsv_s1.html)

Pour **1.2.4 et 1.2.5**, le guide IOS 15M&T documente une restriction aux ACL numérotées pour `access-class`. Une version exacte améliore le diagnostic, mais les sources examinées ne suffisent pas à établir une table de compatibilité positive par plateforme, image et famille d’adresses. Une ACL VTY nommée dont la compatibilité reste indéterminée conserve `NEEDS_REVIEW`. [Cisco, restrictions VTY](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/15-mt/sec-data-acl-15-mt-book/sec-cntrl-acc-vtl.html)

### Essai manuel via l’API locale

Depuis la racine, lancer `.\.venv\Scripts\python.exe webapp.py`. Dans une seconde console PowerShell, exécuter cet exemple synthétique :

```powershell
$cfg = "version 15.4`nhostname R1`naaa new-model`naaa authentication login M local`nline 2`n login authentication M`nend"
$payload = @{
    configuration = $cfg
    os_family = 'ios'
    input_completeness = 'complete'
    audit_mode = 'enriched'
    show_outputs = @(
        @{command='show version'; declared_completeness='complete'; output="R1#show version`nCisco IOS Software, C1900 Software, Version 15.4(3)M8, RELEASE SOFTWARE`nR1 uptime is 1 day"}
        @{command='show line'; declared_completeness='complete'; output="R1#show line`nTty Typ Tx/Rx A Modem Roty AccO AccI Uses`n0 CTY - - - - - 0`n1 AUX - - - - - 0`n2 TTY 9600/9600 - - - - - 0`n3 VTY - - - - - 0"}
        @{command='show line 2'; declared_completeness='complete'; output="R1#show line 2`nLine 2, Location: `"`", Type: `"`"`nTimeouts: Idle EXEC   Idle Session`n          00:10:00    never"}
    )
}
$url = 'http://127.0.0.1:8000/api/analyze'
$r = Invoke-RestMethod -Method Post -Uri $url -ContentType 'application/json' -Body ($payload | ConvertTo-Json -Depth 8)
$r.audit.findings | Where-Object { $_.check_id -in 'CIS-1.1.5','CIS-1.2.8' } | Select-Object check_id,status,applicability,operational_sources
$r.operational_evidence.captures | ConvertTo-Json -Depth 10
```

Résultat attendu : les deux contrôles sont `PASS / APPLICABLE`. Remplacer `00:10:00` par `00:10:01` fait passer uniquement 1.2.8 en `FAIL`. Retirer la troisième capture laisse 1.2.8 en revue et fait apparaître `show line 2` dans `operational_evidence.needs`.

### Validation ciblée et fichiers

La revue indépendante a reproduit trois faux PASS : une plage TTY configurée dépassait l’inventaire relatif, deux lignes partageaient la même identité relative, ou deux captures de version se contredisaient. Le résolveur vérifie maintenant la couverture des plages et les conflits de plateforme. Le parseur écarte les identités répétées. Les trois reproductions figurent dans `test_qa_conflicts_in_relative_inventory_and_platform`.

Le test HTTP envoie les trois commandes à `POST /api/analyze` et traverse le worker isolé. Sur ce cas, les seuls couples verdict/applicabilité modifiés entre configuration seule et audit enrichi concernent 1.1.5 et 1.2.8. Le document normalisé est identique. La validation de cette phase est ciblée et utilise des captures synthétiques fondées sur les formats documentés.

```powershell
.\.venv\Scripts\python.exe -m compileall -q audit cli.py cis_operation.py normalizer/common schemas/operational_evidence_v1.py show_parsers web_analysis.py tests/test_operational_tty.py
.\.venv\Scripts\python.exe -m pytest -q tests/test_operational_tty.py tests/test_operational_evidence.py tests/test_ios_evidence.py -k 'operational_tty or target_identity or sealed_transaction or configuration_only_and_enriched or http_transaction or parser_contract or library_and_isolated or absolute_line_identity or absolute_ranges or acl_definition_and_attachment' --tb=short
```

Compilation réussie. La sélection pytest finale a donné **22 réussites, 48 tests désélectionnés, en 36,59 s**. La procédure PowerShell ci-dessus a également été exécutée contre un serveur local sur port éphémère. Les trois requêtes ont reçu HTTP 200 et les verdicts 1.2.8 ont été respectivement `PASS`, `FAIL` et `NEEDS_REVIEW`. La suite complète et la campagne des 528 verdicts sont hors du périmètre de cette exécution.

| Fichiers touchés pendant la phase | Intervention |
|---|---|
| `show_parsers/{platform,terminal,registry,preflight,transaction,needs}.py`, `schemas/operational_evidence_v1.py` | Adaptateurs, faits typés, identité du routeur, transaction et demandes de détail. |
| `audit/resolvers/{effective_configuration,terminal_lines}.py`, `audit/rules/{cis_scope,cis_relations,terminal_lines}.py` | Corrélation des plages, plateforme et prédicats TTY. |
| `audit/{cis,models}.py`, `cis_operation.py`, `web_analysis.py` | Dispatch, références aux captures, validation de la réponse et orchestration. |
| `cli.py`, `normalizer/common/{coverage,sensitive}.py` | Couverture des commandes rejetées dans les blocs numériques pour la transaction enrichie. |
| `tests/test_operational_tty.py`, présent rapport | Tests ciblés, parcours HTTP et procédure reproductible. |
