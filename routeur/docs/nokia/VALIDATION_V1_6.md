# Validation Nokia SR OS 25.7 V1.6

| Exécution | Réussites | Échecs |
| --- | ---: | ---: |
| Baseline Nokia V1.5 avant modification | 148 | 0 |
| Suite Nokia V1.6, dont 15 cas supplémentaires | 163 | 0 |
| Tests partagés HTTP et export CIS | 8 | 0 |
| Scénario Edge avec import et quatre téléchargements | 1 | 0 |

Depuis `routeur/`, avec l’environnement Python local.

```powershell
$files = (Get-ChildItem tests/test_nokia*.py).FullName
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/pytest-nokia-v16-candidate @files tests/test_web_listener.py tests/test_audit_json_export.py
```

Les mutations indépendantes portent sur l’algorithme MAC et les index, l’état L3, le timer et la famille LDP, l’ordre des filtres et le port SSH, l’inclusion VACM, les clés redacted et les payloads mal formés, les actions et les choix DCP, le PIR avant/après surcharge, le calendrier à 180 et 181 jours, le choix OSPF de clé par mode, les bornes auto-RD et la référence RT d’export. Une fixture avec deux SAP distingue une violation autonome d’une anomalie de structure. Le contrôle documentaire compare les identifiants du catalogue final aux deux sources DISA et au manifest runtime. [Tests V1.6](../../tests/test_nokia_v16.py) · [Précédence eBGP et lot synthétique](../../tests/test_nokia_v14.py)

Le lot synthétique lance le CLI, vérifie l’ensemble exact des identifiants actifs et détecte les identifiants manquants ou excédentaires. Les fixtures historiques vérifient aussi les identifiants et les résumés V1.3, la distribution par plan, les preuves et la confidentialité.

Le scénario `node tests/nokia_browser.cjs` exécute Edge via Playwright sur le serveur local. Il vérifie le dashboard, le catalogue, les filtres, les preuves et les téléchargements normalisé JSON, audit JSON, rapport HTML et ZIP. La campagne externe des 13 fichiers est réservée à l’équipe.
