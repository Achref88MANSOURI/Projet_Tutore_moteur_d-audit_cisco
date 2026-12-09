# Validation Juniper et non-régression Cisco

Validation terminée le 8 décembre 2026. Statut : **JUNIPER_INTEGRATION_PARTIAL**. Tous les travaux réalisables dans le workspace sont exécutés; la preuve positive au boot du contrôle 6.7.3 reste extérieure au périmètre observé. Résultats structurés : [VALIDATION_RESULTS.json](VALIDATION_RESULTS.json).

## Preuves déjà obtenues

- Comparaison de parsing : [PARSER_EXPERIMENT.json](PARSER_EXPERIMENT.json), sept entrées discriminantes, AST 7/7 sans adresse active ajoutée ou omise. Le modèle TTP installé réussit un des deux cas satisfaisant son format d'entrée, avec un faux positif sur `deactivate`. Les cinq formats/constructions hors préconditions du modèle sont signalés séparément. Mesure unique avec coût de démarrage Python : aucune conclusion statistique de performance.
- Parsing indépendant : 26 tests; dix régressions supplémentaires sur valeurs littérales, exemple public invalide, entrée inconnue et faits clients précalculés. Formats set, hiérarchique et XML, commentaires, citations, inactivité, groupes, provenance et rejets. Une entrée exclusivement composée de racines inconnues est rejetée même si l'appelant déclare Junos.
- Règles et revue indépendante : 212 tests ciblés réussis, incluant un cas distinct pour chacun des 148 Automated, relations de clés, portée multiobjet, valeurs par défaut qualifiées, PKI et non-applicabilité matérielle. Ce total n'est pas une mesure de conformité réelle.
- Intégration : six tests réussis avec worker isolé, HTTP réel, CLI, sélection des profils, configuration partielle/candidate, enrichissement, preuves et exports JSON/HTML/ZIP. Le harnais JavaScript exécute le script réel de la page avec un DOM minimal; il ne vérifie pas le rendu visuel d'un navigateur.
- Six scénarios bout en bout réussis via l'API publique : edge BGP, cœur IS-IS, OOB, extrait partiel, enrichissement et groupes/instances. [Attentes annotées et observations](SCENARIO_RESULTS.json); seuls les échantillons annotés constituent des attentes normatives indépendantes.
- Mutations : cinq défauts injectés en mémoire sont détectés : inactivité ignorée, deactivate ignoré, complétude forcée, sceau contourné, quantification universelle remplacée par existentielle.
- Cisco LAB-A à LAB-F : comparateur existant exécuté contre les références locales. 528 couples verdict/applicabilité identiques; normalisation et diagnostics NTP identiques dans les six LAB. [Synthèse](CISCO_NON_REGRESSION.json), détail local : `tmp/juniper-cisco-labs-comparison.csv`.

## Référence initiale et suite complète

HEAD de départ : `66bf9d4b85c3a0a6d9c2226bb71f3dd05cb904fd`. Huit fichiers comportaient déjà des modifications utilisateur. Un instantané de validation a conservé ces versions et restauré depuis HEAD uniquement les trois fichiers initialement propres déjà modifiés par cette mission; leurs empreintes ont été contrôlées.

Suite active initiale dans cet instantané : **441 passed, 10 failed, 5 skipped**, 456 cas, 1160,38 s. Une première exécution dans l'espace principal donnait les mêmes résultats. Les dix échecs initiaux ne sont pas des régressions Juniper; leurs identités exactes figurent dans le JUnit local `tmp/juniper-cisco-snapshot-before.xml`.

Suite complète finale : **690 passed, 10 failed, 5 skipped**, 705 cas, 1245,94 s. Comparaison par identité de cas avec l'instantané initial : **zéro changement sur les 456 cas initiaux**, 249 nouveaux cas réussis. Les dix échecs préexistants restent identiques; leur liste exacte est conservée dans VALIDATION_RESULTS.json. Aucune attente Cisco n'a été modifiée par la mission.

Après le dernier durcissement Junos des racines inconnues et l'ajout des scénarios/frontières, suite Juniper ciblée à jour : **260 passed en 36,79 s**. Elle comprend les 249 nouveaux cas de la suite complète et onze cas supplémentaires. Ces deux exécutions se chevauchent et leurs totaux ne doivent pas être additionnés. Le garde Junos final ne modifie pas le parcours Cisco; seul le texte d'aide CLI partagé a aussi été actualisé après le lancement de la suite complète. Aucun rerun complet supplémentaire n'est présenté comme exécuté.

Les 148 cas normatifs individuels comportent 100 attentes PASS et 48 attentes FAIL. Cette distribution concerne les entrées de test, pas une précision globale ni la validation de toutes les branches positives de chaque contrôle. Syntaxe Python (18 fichiers), script réel du dashboard (`node --check`), documents JSON et `git diff --check` vérifiés. Les exemples CLI configuration seule et enrichie ont créé et fait relire les archives attendues, contenant chacune 178 findings et aucun des secrets synthétiques recherchés.

Préservation : cinq des huit fichiers utilisateur modifiés au départ sont identiques octet pour octet. README, webapp et index ont été étendus; toutes leurs lignes ajoutées par l'utilisateur initialement sont conservées. Aucun fichier suivi hors routeur n'a changé par rapport aux empreintes initiales. `pytest` sans cible à la racine routeur collecte aussi des overlays historiques et échoue à la collecte; cette commande n'est pas présentée comme validée.

## Reproduction depuis la racine du dépôt

```powershell
Set-Location routeur
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_juniper_parser.py tests/test_juniper_additional.py tests/test_juniper_rules.py tests/test_juniper_audit_independent.py tests/test_juniper_integration.py tests/test_juniper_scenarios.py
..\.venv\Scripts\python.exe tests/juniper_mutations.py
..\.venv\Scripts\python.exe -m juniper.compare --output ../tmp/juniper-parser-reproduced.json
..\.venv\Scripts\python.exe -m pytest -q --tb=short tests --junitxml=../tmp/juniper-final-suite.xml
```

Le comparateur historique nécessite ses fichiers LAB privés dans Downloads. Pour garder les imports depuis routeur :

```powershell
..\.venv\Scripts\python.exe -c "import runpy,sys; sys.argv=['compare_labs','C:/Users/achre/Downloads','--csv','../tmp/cisco-comparison-new.csv']; runpy.run_path('docs/phase_show_evidence/compare_labs.py',run_name='__main__')"
```

Le chemin CSV doit être nouveau. Les résultats reproductibles ne contiennent aucune configuration privée. Les captures et fixtures Juniper de test sont synthétiques ou explicitement sourcées.

## Défauts corrigés et limites

Les régressions ciblées couvrent notamment options AAA/NTP cumulées, masquage contextuel des secrets sans perte des identifiants de clés, portée des instances XML, valeurs citées ressemblant à des directives, Telnet désactivé, SSH implicite, NTP local présenté comme externe, clés référencées sans matériel, liaisons PKI et exports enrichis.

Non observés : fonctionnement sur un MX/vMX réel, joignabilité au boot, rendu visuel complet. Le navigateur automatisable était indisponible; la validation automatique a refusé l'accès à la fenêtre Opera existante parce qu'elle affichait une conversation Teams privée. L'utilisateur a choisi de continuer sans contrôle visuel. Aucune capture de cette conversation n'a été prise. Ces limites ne sont pas masquées par les tests JavaScript. Aucun défaut critique connu et reproductible ne demeure dans les parcours Juniper testés; cela ne constitue pas une certification ni une preuve d'absence de tout défaut.
