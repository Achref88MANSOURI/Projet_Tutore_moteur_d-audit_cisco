# Non-régression

| Campagne | Résultat |
|---|---|
| Suite complète au jalon d’intégration | 1 171 tests réussis, 5 ignorés, 10 échecs historiques. |
| Suite Huawei et Juniper sur l’état livré | 746 tests réussis, dont 343 Huawei et 403 Juniper. |
| Comparateur Cisco IOS LAB A–F | 528 verdicts et applicabilités concordants. Six normalisations et six ensembles de diagnostics concordants. |
| Production Huawei V1.1 | 15 configurations d’origine et 55 configurations indépendantes traitées. Statuts JSON et HTML concordants dans chaque archive vérifiée. |
| Script PowerShell | Syntaxe contrôlée par le parseur PowerShell. La campagne complète a été exécutée via le batch Python. |

La suite complète a été exécutée au jalon d’intégration, avant les derniers ajouts de qualification et de traçabilité Huawei. La suite Huawei et Juniper a été rejouée sur l’état final. Les changements entre ces jalons se limitent au code et aux données Huawei et à leur validation.

Les dix échecs reproduits correspondent aux identifiants historiques.

- `test_aaa_ntp_lab_reliability.py::test_group_source_overrides_global_and_missing_interface_fails[iosxe]`
- `test_audit_evidence_extensions.py::test_html_export_contains_escaped_manual_evidence`
- `test_audit_evidence_extensions.py::test_frontend_submits_complete_configuration_and_displays_manual_counts`
- `test_cis_targeted_reliability.py::test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory`
- `test_operational_evidence.py::test_unqualified_inputs[input_data10-NO_ADAPTER]`
- `test_operational_evidence.py::test_configuration_only_and_enriched_public_results`
- `test_operational_ios_services.py::test_trap_reset_guards_and_conflicting_severity`
- `test_operational_ios_services.py::test_unqualified_defaults_and_partial_negative_witness`
- `test_operational_tty.py::test_complete_transaction_and_configuration_only`
- `test_phase6_audit_reliability.py::test_dashboard_uses_text_content_and_html_export_escapes_diagnostics`

## Reproduction

Depuis `routeur`.

```powershell
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests -k "huawei or juniper"
```

Le [comparateur Cisco](../../routeur/docs/phase_show_evidence/compare_labs.py) vérifie les verdicts et leurs applicabilités. Le [CSV des comparaisons](CISCO_COMPARISON.csv) conserve les 528 résultats individuels.
