# Extension ciblée IOS XE 17 — parsing et normalisation

Base inspectée : `bc95d1c275dce92f164671bb54365787d189dc96`, dépôt `Achref88MANSOURI/Projet_Tutore_moteur_d-audit_cisco`.

Ce paquet est une proposition de mise à jour du code, pas un nouveau moteur CIS. Il n'a pas été intégré au dépôt distant. Les ancres de modification ont été vérifiées sur les fichiers du commit et le script refuse d'écrire si les fichiers locaux ne correspondent pas aux blobs de cette base. Les 16 tests indépendants du paquet passent ; les tests TTP/Pydantic/provenance réels doivent encore être exécutés dans le workspace d'origine (le clone direct et les dépendances TTP étaient indisponibles dans l'environnement de préparation).

## Périmètre

| CIS XE 17 v2.2.2 | Extension | Données normalisées |
|---|---|---|
| 1.1.5 | `ip http authentication aaa login-authentication NAME` + méthode simple et reset | `system.management.http.authentication`, `authentication_method_list`, `authentication_setting` |
| 1.2.9 | `ip http max-connections N` et reset | `max_connections`, `max_connections_setting` |
| 1.2.10 | `ip http timeout-policy idle I life L requests R` et reset | `timeout_idle_seconds`, `timeout_life_seconds`, `timeout_request_limit`, `timeout_policy_setting` |
| 1.3.4 | WebAuth global historique : bannière délimitée (opaque) ou chemin local explicite | `webauth_banner_kind`, `webauth_banner_text_present` |
| 2.2.1 | `logging enable` / `no logging enable` dans `archive → log config` | `system.config_archive.config_logging.enabled` et état de configuration |
| 2.2.8 | `login on-success/failure log [every N]`, désactivation et reset | `system.logging.login_*_logging`, fréquence et état |
| 2.3.1.2 | NTP MD5 + algorithmes Cisco documentés (SHA, HMAC, AES-CMAC) | `system.ntp.authentication_keys[].algorithm` et présence de secret, jamais le secret |
| complément SSH | Listes configurées `ip ssh server/client algorithm ...` | `system.management.ssh.*_algorithms`, ordre conservé |

Les réglages HTTP communs sont placés dans l'objet `http` déjà utilisé pour l'authentification commune ; le booléen d'activation HTTPS reste dans `https`. Ne pas lire `https.authentication` comme une preuve indépendante. Les champs nouveaux absents sont omis de la sérialisation. Les resets ne produisent pas de valeurs par défaut supposées. Les listes SSH représentent la configuration, pas la négociation effective. Une suppression différentielle SSH invalide prudemment la liste connue dans cette proposition, même si elle pourrait être reconstruite ; à améliorer avant audit.

## Application (Windows PowerShell)

Extraire le ZIP **hors du dépôt**, par exemple dans `Downloads`. Depuis le workspace :

```powershell
cd 'C:\Users\achre\tutoré\network-config-normalizer-ttp'
$update = "$env:USERPROFILE\Downloads\iosxe17_update\apply_update.py"
git status --short
.\.venv\Scripts\python.exe $update --repo . --diff "$env:TEMP\iosxe17-preview.diff"
```

Le mode par défaut ne modifie rien ; examiner le diff. Le schéma JSON est régénéré seulement lors de l'application. Si une base ne correspond pas, ne pas contourner la vérification : réconcilier les modifications avec Codex.

```powershell
.\.venv\Scripts\python.exe $update --repo . --apply
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_iosxe17_normalization.py tests/test_ios_evidence.py::test_contract_schema_matches_public_file
git diff --check
git status --short
```

Utiliser l'interpréteur `.venv` existant ; aucune installation, aucun commit/push automatique. Le script restaure les fichiers touchés si la génération du schéma ou le chargement du registre échoue. Il n'est pas une transaction résistante à un arrêt brutal du processus. Ne pas appliquer sur un serveur Web actif ; redémarrer après modification du contrat. Examiner ensuite la non-régression IOS 15, les tests de provenance, et rejouer le corpus indépendant avant toute déclaration de compatibilité.

## Fichiers et limites

- `overlay/templates/cisco_ios/services/xe17.ttp` : nouveaux groupes TTP source-numbered.
- `overlay/parser/xe17_rules.py` : qualification des opérandes et du contexte, gestion opaque des bannières WebAuth.
- `overlay/normalizer/domains/xe17.py` : projection des captures, invalidation des valeurs supprimées, bindings.
- `apply_update.py` : modifications ciblées des fichiers existants, vérification des blobs, régénération du schéma.
- `overlay/tests/test_iosxe17_normalization.py` : tests d'intégration proposés ; `local_checks/` : tests indépendants effectivement exécutés.

Ne couvre pas toutes les variantes de toutes les plateformes et versions 17.x. En particulier : les parameter-maps WebAuth modernes (IBNS), les chemins de bannière non qualifiés, les en-têtes WebAuth sans délimiteur sur la même ligne, les autres sous-commandes d'autorisation HTTP, les algorithmes SSH hors vocabulaire qualifié, les syntaxes NTP hors format testé et les preuves opérationnelles `show` restent à traiter. La présence d'un fichier de bannière n'établit pas son contenu. Une bannière ambiguë ou non fermée bloque la normalisation pour éviter d'interpréter son texte comme des commandes. Le mapping de `login on-success log` est complété, ce qui peut modifier les sorties IOS 15 contenant cette commande ; la non-régression n'est donc pas présumée. Aucune modification du catalogue CIS, des évaluateurs, de l'API ou de l'UI. Les nouvelles données ne permettent pas encore d'auditer IOS XE 17 ; il faut notamment un catalogue et un registre distincts. Aucun test sur routeur réel.

## Sources constructeur

- HTTP IOS XE 17 : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/configuration/xe-17/https-xe-17-book/HTTP_1-1_Web_Server_and_Client.html
- Référence HTTP (authentification AAA, plages et resets) : https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html
- WebAuth XE 17.12 (Catalyst, support routeur à qualifier) : https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/configuration_guide/sec/b_1712_sec_9300_cg/configuring_web_based_authentication.html
- Journalisation des modifications : https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-logger-0.html
- Commandes de login XE (référence SD-WAN qualifiée, plages à confirmer par plateforme) : https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-global-configuration-commands.html
- NTP XE 17 : https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_bsm-time-calendar-set.html
- SSH XE 17 : https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-secure-shell-algorithm-ccc.html
- CIS Cisco IOS XE 17.x Benchmark v2.2.2 (PDF fourni, pages 24–25, 53–56, 64–65, 120–121, 134, 138–139). Le PDF n'est pas redistribué.
