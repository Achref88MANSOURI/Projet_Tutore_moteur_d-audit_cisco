# Réception du 17 décembre 2026

**ACCEPTED sur le périmètre contextualisé et le corpus testé.** La suite générale du dépôt conserve quatre échecs antérieurs hors périmètre. L'acceptation ne couvre ni équipement réel, ni exhaustivité des syntaxes IOS, ni certification de conformité. Les résultats et identifiants exacts sont dans [acceptance.json](acceptance.json). Le [registre RC01 à RC15](ROOT_CAUSE_TRACEABILITY.csv) rattache les causes aux tests.

## Gates

| Phase | Vérification | Résultat |
|---|---|---|
| 0 | HEAD, manifestes, instance identifiée, caractérisation, rejeu, suite isolée | Référence établie. Voir [baseline](BASELINE_REPORT.md) |
| 1 | Lecture des pages imprimées et décisions avant code | [Oracle des onze contrôles](IOS15_CONTEXTUAL_DECISION_TABLES.md) |
| 2 | Deux motifs sans cible, compatibilité des conditions, saturation, sérialisation et worker | 3 tests ciblés réussis |
| 3 | Dix contrôles SNMP, neuf déclarations, agent, utilisateurs, destinations, ACL, interface HTTP | T01–T06 et T22–T26 conformes aux prédicats et appels publics validés |
| 4 | Modes et éligibilité, cas négatifs et couverture | 8 tests ciblés réussis, T07a–T21 et T27/28 vérifiés |
| 5 | Motifs, remplacements, pointeurs, compteurs et téléchargements | Vérifiés en HTTP, rendu de page et Chrome |
| 6 | Rejeux, tests bloquants, contrôle des écarts et suite générale | Aucun nouvel échec, aucune différence inattendue dans le périmètre testé |

### Campagnes et invariants

Le serveur initial utilisait le port 54605 et le PID 30652. Le second utilisait le port 60425 et le PID 10184. Ces deux instances ont été arrêtées. Les empreintes du code de production ont été revérifiées après les essais. Les réponses complètes sont locales, hors suivi. Les captures sont comparées sur cible, champs, contenu, identité et qualification, en neutralisant uniquement l'identifiant lié à l'ordre.

| Mesure | Avant | Après |
|---|---:|---:|
| Campagne 1, assertions des deux laboratoires | 45/45 | 45/45 |
| Campagne 2, HTTP 200 et 400 | 26 et 5 | 26 et 5 |
| Campagne 2, assertions | 224/224 | 224/224 |
| FLAG et observations | 6 et 3 | 1 et 3 |
| LAB A–F, statut et applicabilité | 528/528 | 528/528 |
| Suite générale, succès / échecs / ignorés | 1573 / 10 / 5 | 1584 / 4 / 5 |
| Erreurs de suite après correction des chemins de fixtures | 0 | 0 |

La première campagne retrouve LAB01 N/A, PASS, PASS et LAB02 PASS, N/A, FAIL pour 1.5.1, 1.5.7 et 3.1.4. Le script vérifie 86 autres couples et le comparateur supplémentaire retrouve 87 constats identiques par LAB à captures constantes, 3.2.2 compris. Les 224 assertions de la seconde campagne concernent 31 requêtes. La réception compare les 26 réponses valides au même scénario avant modification, soit 26 × 79 = 2 054 constats complets hors périmètre sans écart. Aucun INTERNAL_ERROR. Les JSON normalisés restent identiques à texte constant. Les contrôles manuels restent en revue.

T17 à T21 ont été rejetés respectivement pour nom inconnu, doublon après normalisation de casse, snapshot périmé, snapshot manquant et liste non renseignée avec confirmation. La réponse publique est générique. La vérification des causes passe par les mêmes validateurs sur les requêtes enregistrées. T25 confirme la détection CLI_ERROR sans invalidation de l'observation indépendante. Quatre tests supplémentaires dans ios15_negative.py valident aussi l'identité étrangère, les dates différentes, les doublons, la saturation, les propriétés d'hôte et la preuve sans rapport.

### Vingt changements de verdict ou de portée

R signifie NEEDS_REVIEW. Le suffixe ? désigne une applicabilité inconnue. Les autres R sont applicables.

| Cas | Contrôles | Avant | Après | Motif |
|---|---|---|---|---|
| T01, T04, T05 | 1.5.2 et 1.5.3 | PASS | R? | L'arrêt de l'agent ne certifie pas la suppression des communautés |
| T04 | 1.5.7 | N/A | R | Notifications explicitement nécessaires, service arrêté |
| T05 | 1.5.1 | PASS | R? | Déclarations incompatibles |
| T05 | 1.5.7 | N/A | R? | Même clarification, sans substitution de réponse |
| T07b, T10a, T11, T13, T27 et T28 | 3.1.4 | R? | R | Cible reconnue malgré une preuve insuffisante |
| T10a et T10b | 1.5.4 | PASS | R? | Conflit de version affectant la qualification du profil |
| T10b | 3.1.4 | PASS | R? | Le sur-ensemble ne contourne plus le conflit |
| T24 | 1.5.6 et 1.5.8 | PASS | R? | Le conflit d'agent interdit le repli sur les déclarations |

Le seul FLAG restant est T08. L'outil externe préfère N/A sur l'inventaire vide. La réception impose une revue de portée inconnue avec INVENTORY_INCOMPLETE. T14 apporte le contre-exemple positif avec candidats qualifiés et exclusion explicitement confirmée. Les scripts historiques sont inchangés.

### Navigateur et exports

Chrome 159.0.8154.108 piloté par Playwright local sur Windows, en mode sans fenêtre. Un premier essai concomitant a reçu 429 du verrou d'analyse. Il est exclu des six analyses réussies réalisées ensuite sur le même serveur, sans concurrence. Import du fichier, affichage initial, classification, déclaration SNMP, capture invalide, remplacement par un agent actif, ajout d'une observation contraire, revue motivée exportable puis nouveau texte sans ancienne capture ni réponse. Aucun événement d'erreur de page. Le dernier audit avant invalidation donne 6 PASS, 23 FAIL, 38 R et 23 N/A. Score 6/29, soit 21 % arrondi au tableau de bord et 20,7 % dans le HTML.

Les JSON normalisé, audit détaillé et preuves correspondent aux objets HTTP. Le JSON réduit audit_export du serveur conserve quatre champs par constat. Les 90 identifiants, statuts, applicabilités et motifs HTML ont été comparés. Les quatre membres du ZIP correspondent aux téléchargements séparés, en ignorant strictement l'unique balise d'heure de génération HTML. La page IOS propose HTML, JSON et ZIP. Pas de téléchargement CSV ou PDF natif identifié. Le CSV LAB appartient au comparateur. L'impression du HTML ne constitue pas un export PDF vérifié.

### Échecs et corrections des tests

La copie initiale donne 1571 succès, 11 échecs et 6 ignorés. Une fixture Juniper et une archive Nokia dépendent du répertoire parent. Rejoués sur le checkout initial avant correction, les deux tests passent. Les fichiers JUnit et les deux identifiants de reprise figurent dans les preuves locales. Les cinq autres tests optionnels sont ignorés avant et après. Le comparateur indépendant retrouve bien les six LAB.

Six anciens tests ont été remis en cohérence avec les contrats exécutés. Le cas NO_ADAPTER conserve son assertion avec un registre explicitement dépourvu de cet adaptateur. Le registre réel est testé avec l'agent. Les comparaisons configuré/enrichi distinguent les deux exclusions et vérifient les écarts SNMP, TTY, AUX et CDP sur le cas de référence. Le script de rendu charge la page entière au lieu d'extraire des fonctions obsolètes. Les tests conservent notamment les contrôles d'échappement, masquage, pointeurs, totaux et manuels. Le motif et les captures de la fixture de démonstration sont ajustés à la preuve réellement utilisée. La portée de 1.5.7 sans déclaration devient inconnue même si l'agent est actif. Celle de 3.1.4 avec cible reconnue devient applicable. Aucun test supprimé, aucun xfail ajouté.

Les quatre échecs résiduels sont les mêmes identifiants qu'en référence. Le contrôle 2.4.2 sur une VRF IOS XE donne PASS au lieu de la revue attendue. Trois scénarios Syslog, traps et valeurs par défaut sont bloqués par BenchmarkMismatch sur une version incompatible avec XE 17. Ils sont hors des onze contrôles. Les trois fixtures XE 17.6, 17.9 et 17.12 dans les deux modes donnent les mêmes empreintes avant et après sur les normalisés, compteurs et 84 constats par analyse. Ni les anciennes attentes hors périmètre ni les gardes de version n'ont été modifiées.

## Reproduction

Depuis routeur en PowerShell avec l'environnement existant, les commandes suivantes rejouent les tests indépendants et vérifient les artefacts conservés dans ce workspace.

```powershell
$env:PYTHONPATH = '.'
$py = '.venv/Scripts/python.exe'
$d = (Resolve-Path '../tmp/ios15-consolidation').Path
& $py -m pytest -q --tb=short tests/test_ios15_consolidation.py tests/ios15_negative.py tests/test_ios15_context.py tests/test_operational_snmp.py tests/test_ui_enriched.py
& $py tests/ios15_acceptance.py $d
& $py docs/phase_show_evidence/compare_labs.py
& $py -m pytest -q --tb=short -rfEs --basetemp ("tmp/ios15-" + [guid]::NewGuid()) tests
```

Pour refaire les campagnes avec de nouvelles réponses, utiliser les scripts originaux vérifiés dans le pack. Choisir un port libre et un répertoire de sortie inédit. La première console reste ouverte pendant le test. Arrêter uniquement ce serveur avec Ctrl+C après le parcours Chrome.

```powershell
$env:CONFIG_STUDIO_PORT = '60425'
.venv/Scripts/python.exe webapp.py
```

Dans une seconde console depuis routeur, attendre la fin de chaque commande avant la suivante. Utiliser le même port. Le pilote Chrome utilise le module déjà présent dans le runtime local.

```powershell
$py = '.venv/Scripts/python.exe'
$url = 'http://127.0.0.1:60425'
$pack = '../tmp/ios15-consolidation/pack/campaigns'
$corpus = "$pack/Cisco_3_corpus_contextuels(1).zip"
$out = "../tmp/ios15-" + [guid]::NewGuid()
& $py "$pack/phase1/test_ios15_context_auto.py" --url $url --corpus $corpus --out "$out/p1" --save-responses
& $py "$pack/phase2/test_ios15_context_robustesse.py" --url $url --corpus $corpus --repo .. --output "$out/p2"
$env:NODE_PATH = "$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules"
node tests/ios15_browser.cjs $url "$out/browser-final"
```

Le comparateur de réception exige également les manifestes, XML convertis, résultats XE et campagnes de référence. Sur cette machine, ils sont conservés sous tmp/ios15-consolidation avec les lanceurs init.py, suite.py, count.py, campaign.py, xe.py et les extraits locaux contrôlés. Ne pas remplacer une référence existante lors d'une nouvelle campagne. Les preuves volumineuses et le PDF ne sont pas suivis par Git.
