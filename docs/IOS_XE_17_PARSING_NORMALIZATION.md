# Parsing et normalisation Cisco IOS XE 17.x

## Point de départ

L’intégration part de `ea91862a04fe14067fc4ccb19f0fa07838c9bcc6` (`Phase 5`). Le seul élément local au démarrage était `iosxe17_update/`, non suivi. Le README et `apply_update.py` du package déclarent `bc95d1c275dce92f164671bb54365787d189dc96` et le script vérifie les blobs de cette base. Le dépôt actuel contient aussi la Phase 4 RSA/SSH, les corrections 4B et la Phase 5. L’intégration a été préparée sur une copie de `ea91862`, puis reportée fichier par fichier. Le package original sert de référence.

La suite existante a été lancée sur le dépôt principal avant toute intégration avec `.\.venv\Scripts\python.exe -m pytest -q --tb=short tests`. Elle a donné **432 réussites, 4 ignorés et 5 échecs en 885,23 s**. Les cinq échecs concernent des attentes historiques de l’UI, de la projection d’export et du périmètre des preuves opérationnelles.

## Revue du package

| Point | Risque identifié | Traitement intégré |
| --- | --- | --- |
| Script de déploiement | Empreintes et ancres de `bc95d1c`. Les fichiers normalisés incluent depuis des changements Phase 5. Le chargement du registre seul ne couvre pas la chaîne réelle. | Réconciliation avec le HEAD et test du moteur réel. Aucun remplacement intégral des fichiers partagés du package. |
| Portée IOS/XE | L’overlay intercepte des captures globales communes quelle que soit la famille. | Filtrage des nouveaux adaptateurs lors de l’extraction IOS XE. Les commandes historiques conservent leur parcours en mode `ios`. |
| HTTP | Les resets proposés effacent uniformément la liste. Une négation portant sur une autre méthode ou une autre liste ne justifie pas cet effacement. | Propriétés HTTP communes rattachées à `http`. L’activation HTTPS reste dans `https`. Réécriture en ordre source et négation ciblée pour les formes retenues. |
| WebAuth | L’overlay couvre le global historique. Il manque les parameter-maps directs et les délimiteurs avec caret réellement affichés par Cisco. | Inventaire des blocs opaques, capture TTP des en-têtes masqués et association au parameter-map exact. Les chemins sont traités comme une preuve de configuration de fichier. |
| Logging | Risque de confusion entre succès, échec et Syslog global. La fréquence absente et la fréquence numérique explicitement configurée sont distinctes. | Deux propriétés de journalisation des logins. `logging enable` est qualifié sous `archive` → `log config`. Un reset enlève la valeur explicite. |
| NTP | L’overlay élargit les algorithmes sans séparer les familles et généralise les formes de stockage de MD5. | Le redactor XE reconnaît les algorithmes documentés. Le secret et les suffixes inconnus restent opaques. Les formes 0/7 déjà qualifiées sont conservées pour MD5. Les identifiants 32 bits sont acceptés pour les clés en contexte XE. |
| SSH | Vocabulaire incomplet et perte de toute la liste après une suppression différentielle. | Vocabulaire revu sur les guides, ordre préservé, suppression d’un membre d’une liste connue avec conservation des propriétaires. Le reset n’invente aucune liste. |
| SNMPv3 | Absent du package. Ajouter seulement une chaîne SHA-2 au normaliseur aurait perdu ou mal interprété les opérandes au filtrage des secrets. | Redaction et qualification coordonnées, puis résolution des paramètres structurés après TTP. L’adresse et le port participent à l’identité distante. |

## Matrice de compatibilité

« Intégration » désigne un essai synthétique par la chaîne TTP, validation, Pydantic, export et provenance. Le numéro de version d’un fichier d’essai situe le format documenté. Les résultats ne certifient pas l’acceptation de chaque commande sur chaque image matérielle.

| Fonctionnalité | Commande Cisco | Parsing | Validation | Normalisation | Tests | Lacunes |
| --- | --- | --- | --- | --- | --- | --- |
| Authentification HTTP et HTTPS | `ip http authentication local`, `aaa`, `aaa login-authentication NAME` | TTP, global | Modes et nom qualifiés | Méthode et liste configurées selon la commande finale | Intégration 17.6 et 17.9, remplacement et négations | Listes d’autorisation distinctes hors projection. Résolution effective AAA non vérifiée. |
| Connexions HTTP | `ip http max-connections N` | TTP, global | 1–16 selon la référence utilisée | Limite et état de configuration | Intégration 17.6 et 17.9, limites et reset | Plages spécifiques à d’autres images non vérifiées. |
| Politique HTTP | `ip http timeout-policy idle I life L requests R` | TTP, global | Idle 1–600, life et requests 1–86 400 | Trois valeurs et état de configuration | Intégration 17.6, limites, ordre et reset | Aucune inférence du comportement d’une connexion existante. |
| WebAuth classique | `ip admission auth-proxy-banner http ...` | TTP sur en-tête sûr | Délimiteur fermé ou chemin local reconnu | Type et présence de texte | Intégration 17.6, contenu opaque et erreurs | Support partiel. Grammaire historique documentée sur Catalyst, disponibilité à confirmer par image. |
| WebAuth parameter-map | `parameter-map type webauth NAME` et `banner`, `banner text`, `banner file`, `no banner` | TTP, enfant direct | Identité du map, bannière texte/file qualifiée | Une entrée distincte par map et état de bannière | Intégration 17.9, cas caret, remplacement et suppression | Support partiel. Sous-commandes de portail, association effective, formes négatives à operand et chemins non locaux hors projection. |
| Journalisation login | `login on-success/failure log [every N]` | TTP, global | Bornes techniques, aucun seuil CIS dans la validation | État par résultat et fréquence explicite | Intégration 17.6 et 17.12, limites, `no` et `default` | Disponibilité des fréquences par plateforme à confirmer. État opérationnel et prérequis de login non vérifiés. |
| Journalisation de configuration | `archive` → `log config` → `logging enable` et `no logging enable` | TTP, parents directs | Qualification distincte de Syslog global | État sous `config_archive.config_logging` | Intégration 17.6 et 17.12, contexte et ordre | État du journal et historique d’événements non vérifiés. |
| Clés NTP | `ntp authentication-key ID ALGO KEY` et `no ntp authentication-key ID` | TTP, secret masqué avant capture | MD5, SHA1/SHA2, HMAC-SHA1/HMAC-SHA2-256 et CMAC-AES-128 | ID, algorithme, présence et format MD5 connu | Intégration sur les trois fichiers, six algorithmes et limites | Support partiel. Formats de stockage des clés FIPS hors grammaire qualifiée. Compatibilité des IDs avec `ntp trusted-key` distincte. |
| Politiques SSH | `ip ssh server/client algorithm ...` | TTP, global | Rôles et catégories encryption, MAC, KEX, publickey et hostkey serveur | Listes configurées dans l’ordre, `no` par membre, `default` | Intégration sur les trois fichiers, réécritures et provenance | Support partiel. Vocabulaire borné. Suites disponibles et négociation à vérifier par image. |
| SNMPv3 | `snmp-server user ... v3 [encrypted] auth sha-2 256/384/512 ... [priv aes N ...]` | TTP, redaction structurante | SHA-2 avec AES si privacy présente, contrôle du port distant | Algorithmes, présence des secrets, ACL et sélection de port | Intégration 17.12, trois tailles SHA-2, négatifs et suppression ciblée | Support partiel. ACL IPv6 et formes type 6 des versions récentes hors grammaire qualifiée. Les utilisateurs absents d’un running-config peuvent nécessiter des preuves opérationnelles. |

## Références et frontières de version

- CIS Cisco IOS XE 17.x v2.2.2 local, pages imprimées 24–25, 53–56, 64–65, 120–121, 134 et 138–139. Les exemples CIS `max-connections 2` et `idle 600` servent au contrôle de conformité. La référence de commande sert à valider les plages CLI.
- Les options HTTP sont communes au serveur HTTP/HTTPS. Les limites de connexion et timeout sont documentées en configuration globale, y compris pour HTTPS sur Catalyst 9300 17.12. Les formes `no` restaurent ou retirent le réglage concerné selon la commande. [Référence des commandes HTTP](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html) · [Guide HTTP IOS XE 17](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/configuration/xe-17/https-xe-17-book/HTTP_1-1_Web_Server_and_Client.html) · [HTTPS Catalyst 9300 17.12](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/configuring_secure_socket_layer_http.html)
- Cisco documente le mode WebAuth classique et les parameter-maps. Le guide IBNS documente la bannière chargée depuis flash et le caret ajouté au caractère délimiteur dans le running-config. [WebAuth classique et moderne](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-3/configuration_guide/sec/b_173_sec_9300_cg/configuring_web_based_authentication.html) · [Référence IBNS 17.12](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/command_reference/b_1712_9300_cr/m9_1712_security_ibns_cr.html) · [WebAuth historique et chemins locaux](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3650/software/release/37e/consolidated_guide/b_37e_consolidated_3650_cg/b_37e_consolidated_3650_cg_chapter_01001101.html)
- Les commandes de login génèrent des événements distincts. La référence Catalyst SD-WAN indique 0–65 535 pour le succès, et la projection conserve `0` explicitement configuré sans lui attribuer une cadence effective. Le décompte d’échec est accepté entre 1 et 65 535 dans le périmètre testé. L’enregistreur des changements est commandé dans le sous-mode archive. [Cisco IOS Login Enhancements](https://community.cisco.com/kxiwq67737/attachments/kxiwq67737/5931-discussions-network-management/31146/1/12459-CISCO%20IOS%20Login%20Enhancements%20%28Login%20Block%29.pdf) · [Référence globale Catalyst SD-WAN](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-global-configuration-commands.html) · [Configuration Change Notification and Logging](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-logger-0.html)
- `sha1` et `sha2` NTP figurent à partir de 17.4 dans le guide XE. Les plages de clés configurées et de clés de confiance sont différentes dans les références. Les catégories SSH et leurs valeurs par défaut évoluent par release. Par exemple, GCM OpenSSH est introduit en 17.9.1 et de nouveaux groupes KEX apparaissent en 17.11.1a. Le moteur projette les variantes documentées, sans reconstruire une matrice de disponibilité pour un appareil inconnu. [NTP IOS XE 17](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_bsm-time-calendar-set.html) · [Référence NTP](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/bsm/command/bsm-cr-book/bsm-cr-n1.html) · [SSH IOS XE 17](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-secure-shell-algorithm-ccc.html) · [SSH Catalyst 9600 17.9](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9600/software/release/17-9/configuration_guide/sec/b_179_sec_9600_cg/ssh_algorithms_for_common_criteria_certification.html)
- Cisco introduit SHA-2 SNMPv3 à partir de 17.10.1a sur les plateformes listées dans son guide. Les algorithmes legacy et leur activation dépendent de la release et des capacités configurées. Le corpus place SHA-2 en 17.12. [SNMP IOS XE 17](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/xe-17-x/snmp-xe-17-book/nm-snmp-cfg-snmp-support.html) · [Référence SNMPv3](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/command/nm-snmp-cr-book/nm-snmp-cr-s5.pdf)

## Fichiers et invariants

| Composant | Fichiers |
| --- | --- |
| Extraction et famille | `cli.py`, `parser/run_ttp.py`, `parser/inventory.py`, `parser/webauth.py`, `templates/cisco_ios/services/xe17.ttp`, `templates/rule_metadata.json` |
| Validation et confidentialité | `parser/validation.py`, `parser/xe17_rules.py`, `parser/routing_secrets.py`, `parser/admin_secrets.py` |
| Projection et preuves | `normalizer/engine.py`, `normalizer/domains/services.py`, `normalizer/domains/xe17.py`, `normalizer/common/coverage.py`, `normalizer/provenance.py` |
| Modèle et schéma généré | `schemas/router_contract_v1.py`, `schemas/router_contract_v1.schema.json` |
| Tests | `tests/test_iosxe17_normalization.py`, `tests/fixtures/iosxe17/xe_17_6.cfg`, `xe_17_9.cfg`, `xe_17_12.cfg` |

Les nouvelles propriétés optionnelles sont omises en l’absence de données. Des chaînes inconnues ou mal formées conservent les protections de validation et les lacunes de couverture. Les ultimes commandes qualifiées pilotent la projection et leurs références sont conservées lors de la réindexation des listes. La provenance des commandes sensibles est masquée. Aucun contenu de bannière ni chemin local, clé NTP ou mot de passe SNMP ne traverse le contrat. La qualification du catalogue et les prédicats CIS IOS 15 suivent leur code existant.

## Tests reproductibles

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_iosxe17_normalization.py tests/test_ios_evidence.py::test_contract_schema_matches_public_file
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests
.\.venv\Scripts\python.exe cli.py tests/fixtures/iosxe17/xe_17_12.cfg --os-family iosxe --output out-xe17
git diff --check
```

La sélection du corpus et de la comparaison de schéma a réussi dans la copie d’intégration avec **16 tests**. Les trois fichiers du corpus sont synthétiques. Ils disposent d’attentes explicites indépendantes des données produites par le moteur. Les vérifications incluent les formes `no` et `default` représentées, les erreurs de contexte, les limites numériques, la confidentialité et la sérialisation de la provenance.

| Exécution | Réussis | Ignorés | Échecs |
| --- | ---: | ---: | ---: |
| Suite avant modification | 432 | 4 | 5 |
| Suite après intégration | 447 | 4 | 5 |

Après intégration, les 20 fichiers `tests/**/test_*.py` ont été répartis en quatre lots parallèles. Chaque lot a exécuté `python -m pytest -q --tb=short -p no:cacheprovider` avec sa liste de fichiers obtenue par `sorted(Path('tests').rglob('test_*.py'))[i::4]` pour `i` de 0 à 3. Le lot le plus long a pris 411,69 s. Les 15 réussites supplémentaires proviennent de `tests/test_iosxe17_normalization.py`. Les mêmes cinq identifiants échouent avant et après.

- `test_audit_evidence_extensions.py::test_frontend_submits_complete_configuration_and_displays_manual_counts`
- `test_audit_json_export.py::test_dashboard_consumes_detailed_report_and_json_button_consumes_projection`
- `test_operational_evidence.py::test_unqualified_inputs[input_data10-NO_ADAPTER]`
- `test_operational_evidence.py::test_configuration_only_and_enriched_public_results`
- `test_operational_tty.py::test_complete_transaction_and_configuration_only`

La compilation et `git diff --check` ont réussi. Le CLI a exporté le fichier synthétique 17.12 et projeté SHA-2-256, SHA-2-512, AES et le port distant, avec les marqueurs de secrets fictifs absents du JSON. Deux témoins IOS 15, LAB-H et LAB-I, ont été normalisés et audités avant et après à partir des mêmes configurations conservées en lecture seule. Chaque témoin a produit le même document normalisé et les mêmes 88 couples verdict/applicabilité.

La qualification matérielle sur routeur ou switch réel reste à effectuer pour les variantes par image. Le catalogue CIS XE 17 et son évaluation relèvent d’une mission distincte.
