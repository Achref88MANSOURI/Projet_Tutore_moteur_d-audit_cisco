# Réception de l’orchestration Cisco IOS 15

**ACCEPTED_WITH_DOCUMENTED_LIMITATIONS** sur le périmètre expérimental vérifié. Le moteur reste un outil d’aide à la décision. Aucun équipement réel, émulateur ou service de collecte n’a été interrogé. Ce résultat ne certifie ni le catalogue entier ni la conformité d’un équipement.

### Décision

Sur 13 causes examinées, 9 sont confirmées, 2 partiellement confirmées (RC21 et RC26), 1 relève de la validation séquentielle (RC27) et 1 du risque d’intégration (RC28). Aucune cause supplémentaire autonome, aucune hypothèse intégralement réfutée. Le diagnostic initial surestimait la confusion des rejets de version et la perte de formulaires imputable au navigateur. L’erreur CLI isolée était déjà rejetée et le sélecteur facultatif existait.

[Référence](ORCHESTRATION_BASELINE.md) · [Analyse](ROOT_CAUSE_ANALYSIS.md) · [Matrice RC](ROOT_CAUSE_TRACEABILITY.csv) · [Plan](ORCHESTRATION_CORRECTION_PLAN.md) · [Contrat](ORCHESTRATION_DECISION_CONTRACT.md) · [Implémentation](ORCHESTRATION_IMPLEMENTATION_REPORT.md)

### Résultats métier

| Mesure | 6e8b2dc | Après correction |
|---|---:|---:|
| Variantes, comparaisons et répétitions identiques | 8/8, 15/15, 8/8 | 8/8, 15/15, 8/8 |
| Verdicts et applicabilités attendus | 121/121 et 118/118 | 121/121 et 118/118 |
| Analyses réussies et refus de l’ancien snapshot | 43 + 1 | 43 + 1 |
| Revues automatiques finales | 47 | 47 |
| Revues sans besoin ni blocage | 29 | 0 |
| Revues avec review_reason | 12 | 47 |
| Conflits structurés dans PRO04 périmé | 10 | 23 |
| Commandes inutilisables dans PRO04 à la prise en charge | 2 | 0 |
| Formulaire indépendant perdu dans PRO04 | 1 | 0 |
| Tours interactifs cumulés | 11 | 11 |
| Demandes actives cumulées | 76 | 75 |
| Captures cumulées en fin de parcours interactif | 43 | 41 |

Les demandes comptent les entrées CAPTURE_REQUIRED ou CONTEXT_REQUIRED à partir de 01_intake et à chaque étape interactive, avec répétitions. Un formulaire à trois champs compte une fois. Les états initiaux, le dossier complet, la répétition et les blocages seuls sont exclus. Les captures incluent la version préalable imposée par le pilote. Le nombre de revues est inchangé. Les 47 revues sont expliquées par 23 conflits de plateforme, 16 limitations VTY, 2 inventaires de communautés incomplets et 6 demandes SNMP encore possibles. Les dossiers de PRO02 et PRO05 avant ne fournissent pas les groupes et utilisateurs demandés. Les deux variantes de PRO03 n’ont pas la capture utilisateurs requise. Aucun secours générique sans justification spécifique ou demande exploitable dans ces huit états finaux. Les chemins génériques restent possibles sur d’autres configurations.

| Variante | Tours | Captures avant → après | Demandes avant → après | Revues sans besoin avant → après |
|---|---:|---:|---:|---:|
| PRO01 nominal | 1 | 6 → 6 | 8 → 8 | 2 → 0 |
| PRO02 héritage | 2 | 6 → 6 | 14 → 14 | 2 → 0 |
| PRO03 partenaire | 1 | 5 → 5 | 9 → 9 | 2 → 0 |
| PRO03 interne | 2 | 6 → 6 | 11 → 11 | 2 → 0 |
| PRO04 périmé | 1 | 3 → 1 | 4 → 3 | 15 → 0 |
| PRO04 réconcilié | 1 | 6 → 6 | 8 → 8 | 2 → 0 |
| PRO05 avant | 2 | 6 → 6 | 14 → 14 | 2 → 0 |
| PRO05 après | 1 | 5 → 5 | 8 → 8 | 2 → 0 |

La variante PRO04 périmée présente désormais une sélection liée à l’inventaire. Le contrôle 3.1.4 reste en revue sous conflit avec APPLICABLE en interactif comme en dossier complet. L’ancienne requête interactive sans classification reste de portée inconnue, y compris sur le nouveau code. À périmètre déclaré constant, la réconciliation de la version rend le prédicat strict de nouveau évaluable.

Le pilote métier original vérifie les empreintes du corpus. Le serveur de référence était identifié comme checkout propre. Le serveur corrigé (PID 11380, port 58671) produit functional_passed=true, runtime_unchanged=true et accepted_reference=false. Ce dernier indicateur requiert une arborescence routeur propre à la référence, incompatible avec les modifications locales de la mission. Les manifestes séparés base.json et final.json incluent aussi le nouveau module non suivi audit/review.py. Aucun oracle ajusté.

### Preuves indépendantes

- OR01 à OR24 sont exercés par les tests référencés dans la matrice. Huit tests groupés ajoutés à la suite standard et cinq cas spécifiques hors découverte automatique. Ces derniers vérifient notamment qu’une contradiction sur une ligne n’empêche pas de demander le détail d’une autre ligne, l’indépendance AUX/Syslog et l’absence de boucle sur une destination SNMP locale. Quatre tests négatifs historiques exécutés avec eux. Ne pas additionner les relances ciblées à la suite générale.
- Six requêtes API et dix analyses Chrome 159.0.8154.108 via Playwright sur le serveur 127.0.0.1:52196. Concordance des 90 décisions aux cinq étapes comparables. Après rapprochement et collecte, les deux parcours donnent 53 PASS, 13 FAIL, 19 exclusions et 5 revues. Aucun besoin de capture encore actif. La répétition vérifie l’ensemble des constats et des besoins. Le changement de configuration réinitialise les imports et le contexte.
- Chaque carte de besoin correspond à son entrée API avec son motif, ses contrôles, sa commande et ses champs. Retrait et remplacement SSH vérifiés après disparition de la demande. Les JSON normalisé, audit détaillé et preuves correspondent aux objets HTTP. Vérification des 90 lignes HTML, des motifs et des demandes par contrôle. Les quatre membres ZIP égalent les fichiers séparés en ignorant uniquement la date de génération HTML. L’export HTTP réduit conserve son format historique. Aucun export PDF ou CSV natif revendiqué.
- Le validateur rejette les mutations de contrôle, d’état, de commande et de motif. L’erreur injectée reste INTERNAL_ERROR sans détail confidentiel. Les contrôles d’intégrité, d’identité et de non-régression des transactions font partie de la suite générale.

### Comparaisons et limites

Le premier contrôle du CSV LAB a démarré avant la fin du processus de comparaison. Après fermeture des fichiers, les deux matrices comptent chacune 528 lignes de données et leur SHA-256 est identique. La vérification complète a été relancée sans modifier les attentes.

Les 43 requêtes métier de référence ont été comparées intégralement, dont 11 rejouées séparément car absentes à l’identique de la nouvelle séquence. Les 26 requêtes techniques valides de la seconde campagne sont également identiques. Ces 69 entrées représentent 6 210 couples de verdict et d’applicabilité inchangés. La première campagne fournit en plus 11 réponses complètes comparables à configuration normalisée, contexte et captures sémantiques équivalents, soit 990 autres couples. Aucun changement du JSON normalisé et aucun INTERNAL_ERROR détecté sur les campagnes. Les sorties brutes de requête de la première campagne ne sont pas émises par son pilote. Cette comparaison a donc une portée distincte.

- Campagnes historiques en loopback sur le port 58667, PID 16572. 45/45 puis 224/224 assertions, 26 succès HTTP et cinq rejets attendus. Trois observations et un seul signalement, T08. Un inventaire vide reste insuffisant pour conclure à l’inapplicabilité.
- LAB A–F, 528/528 verdicts et applicabilités conformes à leurs références, mêmes matrices avant/après. IOS 15 en configuration seule conserve 88 résultats. Enrichi, 90 dont 87 automatisés et trois manuels. Les schémas de données publics restent inchangés.
- IOS XE 17.6, 17.9 et 17.12 en configuration seule et enrichie, 84 constats par exécution. Les empreintes des constats complets, compteurs et documents normalisés restent identiques, avec validation du DTO. Le résumé JUnit ventile les modules de tests partagés. Cette vérification des autres constructeurs couvre leurs tests existants.

### Suite générale

Comparaison de chaque identifiant JUnit, avec conservation des états des tests préexistants. Avant, 1 584 réussites, 4 échecs et 5 tests ignorés. Après, 1 592 réussites, 4 échecs et 5 tests ignorés. Aucun nouvel échec, aucune erreur de collecte, aucun xfail ajouté. Les modules dont le nom contient juniper, huawei ou nokia comptent respectivement 403, 553 et 163 réussites. Le filtre porte sur le nom des modules, sans extrapolation à toutes les fonctions de chaque constructeur.

Échecs identiques sur les deux versions, un cas VRF IOS XE et trois contrôles de diagnostic ou de défaut Syslog rencontrant BenchmarkMismatch 17.x.

- `tests/test_aaa_ntp_lab_reliability.py::test_group_source_overrides_global_and_missing_interface_fails[iosxe]`
- `tests/test_cis_targeted_reliability.py::test_ios_specific_syslog_default_requires_a_qualified_release_and_inventory`
- `tests/test_operational_ios_services.py::test_trap_reset_guards_and_conflicting_severity`
- `tests/test_operational_ios_services.py::test_unqualified_defaults_and_partial_negative_witness`

Tests ignorés sur les deux versions, faute de leurs entrées locales optionnelles. Les quatre reproductions propres aux tests de LAB et le ZIP RSA ne sont pas comptés comme réussis.

- `tests/test_aaa_ntp_lab_reliability.py::test_lab_a_reproduction_if_available`
- `tests/test_operational_rsa_ssh.py::test_supplied_zip_examples_are_data_not_independent_oracles`
- `tests/test_routing_semantic_coverage.py::test_supplied_lab_c_reproduction_when_available`
- `tests/test_bgp_ospf_audit_resolution.py::test_lab_e_expected_routing_results_if_available`
- `tests/test_snmp_ipsec_lab_reliability.py::test_lab_f_if_available`

Aucun test de charge, d’authenticité ou de fraîcheur des captures. Les résultats ne valent que pour les entrées et les propriétés exercées. Les quatre échecs historiques restent ouverts et hors du changement d’orchestration. Aucun commit ni push.

## Reproduction locale

Les entrées, sorties brutes et journaux sont isolés dans `tmp/ios15-orch` à la racine, hors Git. Les deux lancements du pilote métier ont utilisé `--launch --repo .. --out` avec des dossiers neufs. Les ports sont choisis par les lanceurs. Les réponses synthétiques stockées contiennent les textes d’entrée et sont réservées à la vérification locale. Le [résumé](acceptance.json) contient les empreintes utiles sans texte CLI.

Les commandes suivantes, depuis routeur, vérifient les preuves existantes sans relancer les serveurs. Le dernier script contrôle aussi la correspondance des sources locales avec le manifeste de production final.

```powershell
$env:PYTHONUTF8 = '1'
$env:PYTHONPATH = '.'
$py = '.venv/Scripts/python.exe'
$d = (Resolve-Path '../tmp/ios15-orch').Path
$c = (Resolve-Path '../../IOS15_VALIDATION_METIER_5_CAS').Path
& $py "$c/test_validation_metier.py" --verify-only
& $py tests/ios15_orchestration_acceptance.py verify $d
& $py -m pytest -q --tb=short tests/test_ios15_orchestration.py tests/ios15_orchestration_edges.py tests/ios15_negative.py
```

Pour refaire une exécution, employer un répertoire de résultats neuf, conserver les deux versions de production et exécuter la même procédure pour chacune. Le dossier local contient les lanceurs `suite.py`, `count.py`, `xe.py`, `campaign.py`, `serve.py` et `characterize.py`. Le premier répartit les modules pytest triés en quatre lots modulo 4, avec cache, répertoire temporaire et XML séparés. Les campagnes techniques du pack précédent sont sous `tmp/ios15-consolidation/pack/campaigns`. Le script `campaign.py` exige le manifeste JSON de la version exécutée. Les deux pilotes externes sont les originaux. Les sources de la référence sont également accessibles au commit de référence. Ne pas archiver de configuration réelle avec ces résultats.

```powershell
$out = "../tmp/replay-" + [guid]::NewGuid()
New-Item -ItemType Directory $out
& $py "$c/test_validation_metier.py" --launch --repo .. --out "$out/final-pro"
& $py docs/phase_show_evidence/compare_labs.py --csv "$out/final.csv"
& $py -m pytest -q --tb=short -rfEs tests
```

Pour le cycle Chrome et API, utiliser un serveur loopback fraîchement démarré. Copier dans un nouveau dossier de résultats la référence `base-pro` et le manifeste de la version testée sous `browser.json`. Le lanceur local `serve.py browser wait` placé dans ce dossier écrit `browser/server.json`. Attendre sa disponibilité. Adapter `$out` à ce dossier et lancer dans une seconde console depuis routeur.

```powershell
$url = (Get-Content -Raw "$out/browser/server.json" | ConvertFrom-Json).url
$env:NODE_PATH = "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules"
node tests/ios15_orchestration.cjs $url "$out/browser-final" $c
& $py tests/ios15_orchestration_acceptance.py replay $out
& $py tests/ios15_orchestration_acceptance.py cycles $out
& $py tests/ios15_orchestration_acceptance.py fixed $out
New-Item -ItemType File "$out/browser/stop"
```

Le mode `fixed` rejoue les requêtes de référence qui ne figurent plus à l’identique dans la nouvelle campagne. Le mode `verify` exige les deux campagnes et leurs artefacts complets sur disque. Le fichier `matrix.csv` donne les empreintes de chaque série de 90 couples et de son document normalisé. Les données expérimentales manquantes ne sont pas remplacées par des valeurs calculées depuis les attentes.
