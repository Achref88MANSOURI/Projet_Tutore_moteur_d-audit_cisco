# Démonstration contextuelle Cisco IOS 15

## Phase 0 · 17 décembre 2026

HEAD 25c61b4e0fd2245583a0292721639b5add66b679, 36 fichiers suivis déjà modifiés, dont webapp.py et web/index.html. Dossier voisin absent. Mission identique octet par octet à celle du ZIP fourni. Consultation locale de l’étude, de la matrice (90 identifiants), de la méthodologie Nipper (questions conditionnelles, sans découverte de topologie) et des procédures du CIS Cisco IOS 15 v4.1.1 archivé. Aucun extrait normatif redistribué.

| CIS et page imprimée | Faits, preuve et évaluateur | Formulaire, test et décision |
|---|---|---|
| 1.5.1 p. 69 L1 | system.snmp.enabled et observation qualifiée de l’agent, resolvers/snmp et rules/snmp | snmp_required, test_operational_snmp. Conserver show snmp comme preuve du prédicat agent du moteur, distinct de la commande community de la procédure. |
| 1.5.7 p. 81 L1 | system.snmp.hosts[].destination, type, version, identité masquée ou show snmp host, cis_relations.snmp_hosts et rules/snmp | snmp_notifications_required indépendant, test_operational_snmp. Conserver la revue en l’absence de destination résolue. Ni autorisation métier ni réception certifiées. |
| 3.1.4 p. 156 L2 | interfaces[].name, kind, ipv4.{addresses,assignment_method,unnumbered_interface}, urpf.mode, strict_urpf | Deux listes existantes jusque-là inutilisées par la règle. Ajouter confirmation et tests de variation à inventaire constant. |
| 3.2.2 p. 160 L2 Manual | interfaces[].acl_ingress[], security.acls[].{name,family,entries}, indices dans audit/cis.py | Reporté. La fixture résout visuellement BORDER mais la couverture acl_definitions ne qualifie pas les liaisons entrantes IOS 15. Contrôler manuellement direction, unicité, entrées et politique sur chaque frontière. Conserver NEEDS_REVIEW. |

Les templates cisco_ios/interfaces.ttp et services/snmp.ttp alimentent normalizer/domains/interfaces.py et services.py. La sonde réelle via web_analysis.analyze_request a donné deux interfaces IPv4, rx puis null, BORDER en entrée sur la première, une définition IPv4 et hosts null. Les quatre verdicts initiaux sont NEEDS_REVIEW. RouterContractV1 reste séparé des faits scellés de cis_operation, de la transaction opérationnelle et des réponses. EffectiveConfiguration qualifie la couverture avant audit/cis.py et cis_scope. Le panneau web/index.html relance /api/analyze via webapp et le worker web_analysis.

### Phase 1

Le registre de besoins reste show_parsers/needs.py. Le catalogue normatif et les exclusions restent inchangés. Un JSON supplémentaire dupliquerait les conditions de demande.

## Phases 2 et 3 · Déclarations et verdicts

Le mode enrichi IOS 15 place les réponses dans SecurityContext, hors du modèle normalisé. Le premier POST /api/analyze renvoie operational_evidence.security_context.snapshot_id (SHA-256 du texte UTF-8 après retrait éventuel du BOM). Renvoyer cet identifiant avec les choix sur le même texte. Les fins de ligne comptent. Une empreinte assure la corrélation, sans authentifier la provenance. La transaction reconstruit et scelle séparément les faits. Un changement de texte ou de famille efface les réponses et les captures dans la page.

- snmp_required inconnu laisse 1.5.1 en revue. Oui exclut cette désactivation conditionnelle. Non exige un état d’agent qualifié, désactivé pour PASS, actif pour FAIL. Un conflit reste en revue.
- snmp_notifications_required inconnu laisse 1.5.7 en revue. Non donne NOT_APPLICABLE. Oui appelle les vérifications de destination existantes. Dans la démo sans host, une réponse seule laisse le verdict en revue. Le contrôle d’une liste de destinataires autorisés reste hors démo.
- external_interfaces et high_risk_interfaces contiennent les noms natifs exacts, sans expansion des abréviations. Une sélection inconnue vaut null. Une liste vide indique qu’aucun nom n’a été sélectionné dans cette catégorie. Les doublons internes sont rejetés. L’union déduplique les recouvrements. interface_classification_complete vaut null par défaut. La confirmation exige deux listes explicites. Les catégories interne et autre restent distinctes à l’écran et sont toutes deux hors de la liste externe. Les réponses négatives individuelles restent locales au formulaire partiel.
- Un nom inconnu ou une empreinte périmée entraîne HTTP 400. Compatibilité avec l’ancien transport de listes sans empreinte sur une entrée de complétude inconnue dépourvue de tout inventaire et sans indicateur de classification. Ces indices restent sans effet sur la règle. Les clients SNMP seuls peuvent continuer à soumettre leurs booléens directement.
- 3.1.4 cible les interfaces hors loopback avec adresse, méthode d’attribution ou référence IPv4 unnumbered. Une configuration complète, une version 15.x et la couverture des adresses et des commandes uRPF permettent de qualifier le mode de chaque cible. Une cible confirmée sans rx (mode absent ou any) suffit pour FAIL, même avec une classification partielle. Un mode legacy reste indéterminé. La déclaration complète autorise PASS si toutes les cibles sont strictes ou NOT_APPLICABLE si aucune n’est déclarée sur un inventaire IPv4 qualifié non vide. L’ancien PASS par couverture stricte du sur-ensemble est conservé avec contrôle des lacunes IPv4. Une entrée partielle ou une lacune de couverture rend la conclusion incertaine. Les compteurs IOS 15 sont agrégés par famille, donc une commande rejetée peut bloquer plusieurs ports.
- Le périmètre est celui des interfaces configurées. Aucun inventaire physique exhaustif, état FIB ou acheminement effectif n’est attesté. NAT outside reste un indice. Vérifier le routage asymétrique avant toute remédiation. L’audit opérationnel demandé p. 156 reste à compléter sur l’équipement.

Documentation Cisco IOS 15M&T consultée pour les limites du prédicat. La section [Configuring the Device to Send SNMP Notifications](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-mt/snmp-15-mt-book/nm-snmp-cfg-snmp-support.html) distingue hôte et activation des notifications. [How Unicast RPF Works](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_urpf/configuration/15-mt/sec-data-urpf-15-mt-book.pdf#page=9) décrit la dépendance à CEF et à la FIB. La fixture indique 15.5 sans prouver un modèle matériel ni une image précise.

## Phases 4 et 5 · Démonstration locale

1. Depuis routeur, lancer `.venv\Scripts\python.exe webapp.py` et ouvrir http://127.0.0.1:8000. Choisir Cisco IOS 15 et configuration complète. Importer `tests/fixtures/ios15_context/demo.cfg`. Lancer l’analyse et examiner le JSON. Le mode enrichi conserve 90 contrôles éligibles dont 87 automatiques et 3 manuels. Le mode configuration seule en conserve 88.
2. Dans « Compléter l’audit », répondre oui aux deux questions SNMP. Importer les fichiers synthétiques show-snmp.txt et show-snmp-host.txt pour les commandes correspondantes avec complétude complète. Ne jamais les présenter comme des observations de production.
3. Choisir externe et à risque pour GigabitEthernet0/0, interne et sans risque élevé pour GigabitEthernet0/1. Confirmer la classification, puis actualiser. Vérifier les preuves et exporter le rapport et les preuves opérationnelles. La réanalyse complète conserve le JSON normalisé.
4. Changer uniquement le risque de la seconde interface en oui. La confirmation est retirée et les exports sont bloqués. Actualiser sans confirmer pour observer FAIL. Les sélections restent visibles. Pour tester le cas vide, classer les deux en interne sans risque élevé et confirmer.
5. Pour le scénario désactivé, répondre non aux deux questions, retirer les captures et importer uniquement show-snmp-disabled.txt pour show snmp. Les fichiers JSON sont des exemples du champ security_context de l’API, à reproduire par les sélecteurs dans la page.

## Phase 6 · Sorties observées

Les fichiers du répertoire de démonstration sont fictifs. results.json est la projection produite par tests/test_ios15_context.py, avec motifs, applicabilité, pointeurs et identifiants de captures. Les lignes wan à none utilisent les mêmes deux captures.

| Scénario | 1.5.1 | 1.5.7 | 3.1.4 | 3.2.2 |
|---|---|---|---|---|
| initial, sans capture | NEEDS_REVIEW | NEEDS_REVIEW | NEEDS_REVIEW | NEEDS_REVIEW |
| wan.json | NOT_APPLICABLE | PASS | PASS | NEEDS_REVIEW |
| risk.json | NOT_APPLICABLE | PASS | FAIL | NEEDS_REVIEW |
| partial.json | NEEDS_REVIEW | NEEDS_REVIEW | NEEDS_REVIEW | NEEDS_REVIEW |
| none.json | FAIL | NOT_APPLICABLE | NOT_APPLICABLE | NEEDS_REVIEW |
| none.json, agent désactivé | PASS | NOT_APPLICABLE | NOT_APPLICABLE | NEEDS_REVIEW |

Comparaison avant et après sur la fixture initiale. L’empreinte du document normalisé commence par 18349785 et celle des 90 couples verdict et applicabilité avec identifiant par d33c80b9. Les empreintes intégrales relevées avant modification sont vérifiées dans le test. La comparaison entre contextes fixe les captures pour isoler les effets des réponses sur les 86 autres contrôles.

### Vérifications depuis routeur

Python 3.12.14, pytest 8.4.2, TTP 0.10.1 et Node 26.13.0. Utiliser le Python de .venv et définir PYTHONPATH sur le répertoire courant pour les scripts.

- `python -m pytest -q --tb=short tests/test_operational_snmp.py tests/test_operational_evidence.py tests/test_ui_enriched.py` avant et après intégration, 65 réussites et deux échecs identiques. test_operational_evidence attend NO_ADAPTER pour show snmp alors qu’un adaptateur répond, puis l’égalité des rapports en modes configuration seule et enrichi dont les périmètres diffèrent. Attentes inchangées.
- `python -m pytest -q --tb=short tests/test_ui_enriched.py` avec parcours étendu, 2 réussites. Le script Node utilise un DOM simulé, le serveur HTTP local et le vrai worker. Aucun essai graphique sur navigateur réel.
- `python tests/test_ios15_context.py` régénère les résultats synthétiques. `python -m pytest -q --tb=short tests/test_ios15_context.py` vérifie les scénarios, les empreintes et l’isolation.
- `python docs/phase_show_evidence/compare_labs.py` avant et après intégration, aucune différence sur les 528 comparaisons verdict et applicabilité des LAB A à F. Les six normalisations concordent.
- Résultat final des six tests de tests/test_ios15_context.py, 6 réussites. La sélection SNMP, preuves et UI complétée par test_juniper_integration.py::test_real_worker_http_catalog_analysis_and_benchmark_rejection et test_huawei_integration.py::test_platform_protection_and_template_isolation donne 67 réussites et les 2 mêmes échecs.
- Suite large `python -m pytest -q --tb=short tests` lancée avant les modifications et terminée pendant le travail. 1 542 réussites, 16 échecs, 5 tests ignorés, 19 erreurs. Cette exécution a chevauché les changements de fichiers utilisés par les workers et ne constitue pas une référence immuable.
- Reprise des 35 cas par `python -m pytest -q --lf --lfnf=none --tb=short --basetemp tmp/ios15-<identifiant-unique> tests` pour éviter les refus d’accès au dossier temporaire. 25 réussites, 10 échecs et aucune erreur. Les 10 concernent TACACS, syslog et services IOS, export HTML, affichage et diagnostics, TTY et les deux échecs de preuves opérationnelles. Tous figuraient déjà dans le cache des échecs antérieur à la suite large. Seuls les deux échecs des tests ciblés ont été reproduits directement avant la modification. Aucun changement d’attentes ou de composants hors périmètre pour les contourner.

### Checkpoint

Démo intégrée et testée localement. Aucun changement de template, du parsing, de RouterContractV1, du catalogue normatif ou des autres benchmarks. Le prochain travail éventuel sur 3.2.2 nécessite de qualifier les références et l’inventaire ingress et de borner la politique attendue. Il reste hors de cette mission.
