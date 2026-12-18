# Résultats de validation

| Campagne | Résultat |
| --- | --- |
| Suite complète existante avant correction | 1 010 réussites, 5 ignorés, 10 échecs |
| Suite complète existante après raccordement | 1 010 réussites, 5 ignorés, les mêmes 10 échecs |
| Sélection finale Huawei et intégration Junos, après les derniers ajustements | 283 réussites, dont les 111 cas de robustesse nouveaux |
| Comparateur de référence Cisco LAB A à F | 528/528 couples verdict/applicabilité identiques. Normalisations et diagnostics concordants. |
| Rejeu final des 15 configurations | 502 directives cohérentes, 63 inconnues, 0 mal classée. |
| Règles d’audit réellement validées de bout en bout sur ces captures | 0/69. Les 1 035 décisions de qualification sont indéterminées, comme attendu. |

Les dix échecs sont ceux d’AAA VRF IOS XE, des deux tests d’export/interface utilisateur, du diagnostic de version IOS XE, des deux tests de preuves opérationnelles, des deux tests IOS services, du TTY et du test statique du dashboard. Ils sont présents dans les deux campagnes complètes. Les changements finaux propres à Huawei sont également couverts par la sélection ciblée et le rejeu.

Le rejeu du corpus initial a terminé avant les modifications. La suite complète de référence avait été lancée auparavant dans le workspace actif, que les sous-processus pouvaient relire pendant la mission.

Depuis `routeur/` sous PowerShell.

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp ../tmp/huawei_robust_full_before tests
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp ../tmp/huawei_robust_full_after tests
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp ../tmp/huawei_robust_final tests/test_huawei_v1_robustness.py tests/test_huawei_integration.py tests/test_huawei_overlay.py tests/test_huawei_ttp_migration.py tests/test_huawei_h27.py tests/test_huawei_h27_corpus_mutations.py tests/test_huawei_v03.py tests/test_juniper_integration.py
..\.venv\Scripts\python.exe -m docs.phase_show_evidence.compare_labs --csv ../tmp/huawei_robust_cisco_labs.csv
```

Pour rejouer le corpus depuis la racine en conservant la baseline versionnée.

```python
from pathlib import Path
import sys

sys.path.insert(0, 'reports/huawei_validation')
import replay

replay.OUT = Path('tmp/huawei_robust_final_replay').resolve()
replay.OUT.mkdir(parents=True, exist_ok=True)
replay.main()
```

Les dénominateurs et le détail par dimension figurent dans [les statistiques](BEFORE_AFTER_STATISTICS.json). Les lignes signalées pour 765 sorties après correction sont des preuves de blocage de qualification. Elles ne prouvent aucun verdict de conformité.
