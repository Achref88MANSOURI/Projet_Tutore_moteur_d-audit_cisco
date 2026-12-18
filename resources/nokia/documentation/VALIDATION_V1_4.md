# Validation Nokia SR OS V1.4

## Résultats

| Exécution | Réussites | Échecs |
| --- | ---: | ---: |
| Baseline Nokia V1.3, avant modifications V1.4 | 89 | 0 |
| Suite Nokia V1.4, dont 41 cas ajoutés | 130 | 0 |
| Tests des composants partagés HTTP et export CIS | 8 | 0 |
| Scénario Edge, import, filtres, preuves et quatre téléchargements | 1 | 0 |

La baseline a utilisé l’environnement Python du dépôt depuis `routeur/`, avec un dossier temporaire local. Une première exécution avait rencontré une erreur de permission dans le dossier temporaire Windows. Avec `--basetemp` dans le workspace, le test CLI et ZIP a exécuté la chaîne complète.

```powershell
# Depuis routeur/
$files = (Get-ChildItem tests/test_nokia*.py).FullName
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/pytest-nokia-v14-final @files
..\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp tmp/pytest-nokia-v14-shared tests/test_web_listener.py tests/test_audit_json_export.py
```

Le scénario `node tests/nokia_browser.cjs` a utilisé Playwright fourni par le runtime local et Microsoft Edge. Il a vérifié l’affichage des verdicts et des 86 exigences DISA sans prédicat, le filtre local et les téléchargements normalisé, audit, HTML et ZIP.

## Oracles et mutations

| Cible | Vérifications exécutées |
| --- | --- |
| Profils et fichiers locaux | Profil local référencé, profil préprovisionné supprimable, profil manquant, références multiples, méthode SNMP seule, absence et type du booléen, héritage puis surcharge de la restriction |
| AAA | Inversion du mode interactif, retrait du conteneur comptable TACACS+, désactivation d’une méthode et retrait de l’autorisation RADIUS, sélection LDAP, ordre invalide, adresse invalide, portée VPRN, héritage RADIUS et masquage de secret |
| SSH | Omission conforme au défaut Nokia permissif donnant FAIL pour la politique locale, inversion du booléen hérité, surcharge explicite, serveur désactivé et groupe non résolu |
| RD | Formats AS et IPv4, dépassement de borne, auto-RD à revoir, RT présent sans RD, activation et désactivation, héritage et priorité FAIL sur REVIEW dans deux VPRN |
| eBGP | Défaut ambigu en Base et VPRN, héritage des deux sens, inversion au niveau groupe, contexte voisin partiel, voisin désactivé, changement de relation AS et voisinage dynamique |
| Lot | Réussite sur un seul JSON synthétique via le véritable CLI, refus des identifiants manquants, étrangers et dupliqués, contrôle de présence des rapports |

Les attentes des 42 prédicats historiques ont été conservées dans leurs tests. Les assertions portant sur l’inventaire total et les rapports ajoutent explicitement les nouveaux résultats. La suite vérifie aussi les pointeurs de preuve contre le JSON normalisé et l’absence des secrets de fixture dans les artefacts. [Tests V1.4](../../tests/test_nokia_v14.py)

Le corpus externe `02_adapted/` et la campagne de 13 configurations n’ont pas été exécutés dans cette mission.
