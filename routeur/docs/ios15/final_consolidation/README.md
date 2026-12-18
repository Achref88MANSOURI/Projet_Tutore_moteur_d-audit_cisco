# Réception finale IOS 15

Commencer par [le rapport de synthèse](MASTER_CONSOLIDATION_REPORT.md), puis [le tableau académique](ACADEMIC_RESULTS_TABLE.md) et [le guide](USER_GUIDE.md). Les deux matrices PRO contiennent les colonnes d'attente initiale, d'attente arbitrée, d'observation et de justification. Le statut de réception et les limites figurent dans FINAL_ACCEPTANCE_REPORT.md.

## Rejouer localement

Pour un rejeu, créer une copie de travail neuve du dossier privé à côté de l’original. Les pilotes écrivent dans leur propre répertoire. Les commandes suivantes partent de la racine du dépôt sous PowerShell.

```powershell
$root = (Get-Location).Path
$source = "$root/tmp/ios15-final-consolidation"
$d = "$root/tmp/ios15-rejeu-$(Get-Date -Format yyyyMMdd-HHmmss)"
New-Item -ItemType Directory -Path $d -ErrorAction Stop | Out-Null
foreach ($item in 'probe2.py','requests','fixtures.json','fig.py','ref_ui','exports.py') {
    Copy-Item -LiteralPath "$source/$item" -Destination $d -Recurse
}
$py = "$root/routeur/.venv/Scripts/python.exe"
$env:PYTHONPATH = "$root/routeur"
$env:PYTHONUTF8 = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:NODE_PATH = "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules"
Set-Location routeur
& $py -m pytest -q --tb=short -p no:cacheprovider tests/test_ios15_final.py tests/test_ios15_policy_acl.py
& $py tests/ios15_policy_acceptance.py --out "$d/new_api" --mode api
& $py tests/ios15_policy_acceptance.py --out "$d/new_ui" --mode browser
& $py "$d/probe2.py" new_pro pro extended
& $py "$d/probe2.py" new_cases fixtures
& $py "$d/fig.py" new_figures
& $py "$d/exports.py" new_exports
& $py "$d/exports.py" new_exports
```

Utiliser des noms neufs à chaque rejeu. Les scripts locaux prennent leurs ressources dans tmp/ios15-policy, tmp/ios15-orch, tmp/figures_ios15_travail, tmp/ios15-consolidation/pack, les dossiers voisins IOS15_VALIDATION_METIER_5_CAS et multivendor_integration_diagnostic/scripts, ainsi que Downloads pour les LAB. La suite intégrale correspond aux quatre commandes disjointes de after/test_results/suite*.run.json. Le pilote campaign.py a servi sur la base et sur le candidat avec deux dossiers distincts before et after. Pour un autre essai, travailler dans une copie de ces pilotes et désigner un répertoire neuf. Ne pas remplacer les preuves de référence. Le fichier validation.json est la synthèse des contrôles de validate.py. Les chemins des résultats sont relatifs au dossier privé, sauf les chemins du code relatifs à routeur.

L'archive de réception exclut les fichiers bruts, la campagne privée et les documents CIS. Les entrées de test synthétiques utilisent exclusivement des valeurs de démonstration. Les fichiers locaux du dossier tmp ne doivent pas être publiés. Les maquettes d'équipement et les sorties fournies ne sont pas des observations d'un routeur de production.


## Chemins de réception

* Documents et matrices sous `C:\Users\achre\tutoré\network-config-normalizer-ttp\routeur\docs\ios15\final_consolidation`.
* Archive vérifiée dans `C:\Users\achre\tutoré\network-config-normalizer-ttp\tmp\ios15-final-consolidation-reception.zip`. Les pièces de réception sont rangées sous docs et figures. SHA256SUMS.txt couvre tous les autres membres.
* Dossier expérimental privé sous `C:\Users\achre\tutoré\network-config-normalizer-ttp\tmp\ios15-final-consolidation`. Son fichier manifest.sha256 contient le chemin de chaque artefact par rapport à cette racine, sauf le manifeste lui-même. REPRODUCTION.md reprend la procédure de rejeu. Les fichiers de preuve bruts ne sont pas destinés à la diffusion.
* Les trois figures PNG sont dans `C:\Users\achre\tutoré\network-config-normalizer-ttp\tmp\ios15-final-consolidation\figtest`. Les trois requêtes originales et les réponses sont sous figtest/transactions. L'archive inclut les requêtes expurgées et les empreintes des réponses. Les réponses intégrales restent privées.

### Pièces expérimentales par fonction

|Chemin relatif au dossier privé|Contenu|
|---|---|
|before.json, after.json, provenance.json|Versions, environnement, empreintes et comparaison de provenance|
|before/test_results, after/test_results|Résultats pytest, campagnes LAB, fixes, P1, P2, XE et PRO, journaux et durées|
|inputs, requests|Originaux, sorties show, contextes et politiques explicites|
|oracle.json, frozen.json, adjudicated.json, fixtures.json|Attentes initiales, gel, arbitrages et cas synthétiques|
|initial, ref, ref_ui|Reproduction des défauts et campagnes de référence|
|pro_before, pro_after, pro_metrics.json|Requêtes, réponses et décomptes PRO|
|api, extensions, ui_final, exports|Réception HTTP, navigateur et téléchargements|
|figtest/verification.json|Dimensions, transactions, nombres et empreintes des trois figures|
|validation.json, speed.json|Contrôles finaux et mesures de durée|
|campaign.py, probe2.py, fig.py, exports.py|Pilotes de campagnes et de capture|
|freeze.py, compare.py, supp.py, validate.py, receipt.py|Gel, comparaison, contrôle et assemblage de cette réception|

### Index documentaire

* [ACADEMIC_RESULTS_TABLE.md](ACADEMIC_RESULTS_TABLE.md)
* [ACCEPTANCE_MATRIX.csv](ACCEPTANCE_MATRIX.csv)
* [ACL_SEMANTIC_VALIDATION.md](ACL_SEMANTIC_VALIDATION.md)
* [ADDITIONAL_CHECKS.csv](ADDITIONAL_CHECKS.csv)
* [ADDITIONAL_PAIRS.csv](ADDITIONAL_PAIRS.csv)
* [BASELINE_REPORT.md](BASELINE_REPORT.md)
* [BEFORE_AFTER_COMPARISON.csv](BEFORE_AFTER_COMPARISON.csv)
* [BROWSER_VALIDATION_REPORT.md](BROWSER_VALIDATION_REPORT.md)
* [CHECKPOINT.md](CHECKPOINT.md)
* [DATA_DEPENDENCY_MATRIX.csv](DATA_DEPENDENCY_MATRIX.csv)
* [FILES.csv](FILES.csv)
* [FINAL_ACCEPTANCE_REPORT.md](FINAL_ACCEPTANCE_REPORT.md)
* [HISTORICAL_130.csv](HISTORICAL_130.csv)
* [IMPLEMENTATION_REPORT.md](IMPLEMENTATION_REPORT.md)
* [MASTER_CONSOLIDATION_REPORT.md](MASTER_CONSOLIDATION_REPORT.md)
* [NON_REGRESSION_REPORT.md](NON_REGRESSION_REPORT.md)
* [NORMATIVE_QUALIFICATION.md](NORMATIVE_QUALIFICATION.md)
* [PARSING_ROBUSTNESS_REPORT.md](PARSING_ROBUSTNESS_REPORT.md)
* [PRO_CONTEXTUAL_RESULTS_MATRIX.csv](PRO_CONTEXTUAL_RESULTS_MATRIX.csv)
* [PRO_FULL_VERDICTS_MATRIX.csv](PRO_FULL_VERDICTS_MATRIX.csv)
* [README.md](README.md)
* [ROOT_CAUSE_MATRIX.csv](ROOT_CAUSE_MATRIX.csv)
* [SNMPV3_VALIDATION.md](SNMPV3_VALIDATION.md)
* [SNMP_DESTINATIONS_VALIDATION.md](SNMP_DESTINATIONS_VALIDATION.md)
* [TEST_COMPARISON.csv](TEST_COMPARISON.csv)
* [USER_GUIDE.md](USER_GUIDE.md)
* [VALIDATION_PLAN.md](VALIDATION_PLAN.md)
* [acceptance.json](acceptance.json)
