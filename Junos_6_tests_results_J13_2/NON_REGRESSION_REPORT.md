# J13.2 — non-régression

Référence réelle avant correction : **701 passed, 10 failed,
5 skipped**, 716 cas, 725.65 s, sur copie des sources HEAD
1712ffc7. La référence historique J12 690/10/5 ne remplace pas cette mesure.

État final : **781 passed, 10 failed, 5 skipped**,
796 cas, 662.33 s. Les 340 cas Juniper sont
réussis dans cette suite. Aucun nouvel échec, aucun cas initial perdu.
Les dix échecs ont exactement les identités préexistantes (non_regression.json).

Comparaison par identité avec un renommage déclaré du test Telnet. Les trois
attentes de portée statique et les compteurs diagnostiques des scénarios ont
été corrigés ouvertement, avec justification dans FIXES_REPORT.md. Les attentes
du corpus indépendant J13.1 restent intactes. Les résultats verts ne prouvent
donc pas une identité de toutes les assertions anciennes : ils prouvent la
non-régression sous le contrat corrigé et les migrations normatives documentées.

Les 528 couples verdict/applicabilité des LAB Cisco A–F, leurs normalisations et
diagnostics NTP sont identiques. Les 1 246 couples des sept transactions des six
scénarios Juniper historiques sont comparés; seules les transitions services
statiques et messages documentées sont autorisées. Les 1 068 couples des six LAB
indépendants concordent entre staging et transaction publique.

Sept mutants J13.2 et cinq mutants historiques détectés en mémoire. Les nouveaux
tests couvrent masquage, XML, services, Syslog, BGP, complétude et qualification.
338 cas Juniper ont passé lors du contrôle intermédiaire; les 70 cas de
consolidation ont passé après le dernier durcissement, puis la suite complète
ci-dessus couvre toutes les sources figées. Ne pas additionner ces exécutions.

Commande valide depuis routeur :
`..\.venv\Scripts\python.exe -m pytest -q tests --tb=short --basetemp=../tmp/j132-final-freeze --junitxml=../Junos_6_tests_results_J13_2/final_tests.xml`.
La collecte sans cible échoue sur deux overlays historiques, résultat initial
séparément archivé; elle n'est pas présentée comme une suite réussie.

Deux démarrages complets intermédiaires ont été interrompus lorsque des correctifs
supplémentaires de confidentialité ont imposé de retirer le gel. Ils ne servent
pas de preuve de validation. Le rapport final porte uniquement sur final_tests.xml
achevé et les empreintes tested_sources.json vérifiées.
