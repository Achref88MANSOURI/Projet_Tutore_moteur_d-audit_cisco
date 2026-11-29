# Phase 4 — Audit opérationnel RSA et SSH

L’implémentation repose sur `bc95d1c275dce92f164671bb54365787d189dc96`. Le workspace était propre au démarrage. L’équipe rapporte 24 scénarios sur 24, 42 réponses HTTP sur 42 et 3 927 assertions satisfaites pour la validation indépendante V2 après 3B. Les vérifications ci-dessous portent sur la Phase 4.

## Sources et arbitrages

| Contrôle | Exigence et interprétation appliquée |
| --- | --- |
| 2.1.1.1.3 | Le CIS impose au moins 2 048 bits. Le moteur applique cette exigence à la paire RSA identifiée pour SSH. La taille minimale permettant à une version d’IOS d’activer SSH relève de la plateforme. |
| 2.1.1.1.4 | Le CIS donne 60 secondes comme exemple et indique un maximum technique de 120 secondes. Le moteur conserve PASS de 1 à 60, `NORMATIVE_AMBIGUITY` de 61 à 120 et pour zéro. Une valeur absente ou hors domaine reste à examiner. |
| 2.1.1.1.5 | Le moteur conserve le maximum de 3 tentatives. Les valeurs 4 et 5 dans le domaine IOS donnent FAIL. |
| 2.1.1.2 | Une observation de SSH actif en 2.0 donne PASS. Les versions actives 1.5 et 1.99 donnent FAIL. Une version inconnue ou un service désactivé donne NEEDS_REVIEW. |

Le texte des quatre contrôles a été relu dans le PDF CIS IOS 15 v4.1.1 local, pages imprimées 94 à 101 (pages PDF 95 à 102). L’ordre des décisions du moteur conserve la priorité aux contradictions. Pour timeout et retries, un paramètre explicitement configuré et qualifié peut être évalué même lorsque le service est désactivé. Le verdict porte alors sur le paramètre configuré. Les valeurs affichées avec un service désactivé restent disponibles pour la comparaison et ne remplacent pas un paramètre configuré absent.

- Les formats RSA documentent les usages distincts, la protection, l’exportabilité et la possibilité d’une clé supplémentaire `.server`. [Cisco IOS Security Command Reference — show crypto key mypubkey rsa](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/s1/sec-s1-cr-book/sec-cr-s3.html)
- Cisco documente la sélection par `ip ssh rsa keypair-name` et un mécanisme historique lié à la première paire générée. La capture d’inventaire ne démontre pas cet ordre de sélection effectif. [Cisco IOS Security Command Reference — ip ssh, ip ssh rsa keypair-name](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/d1/sec-d1-cr-book/sec-cr-i3.html)
- Les formats SSH distinguent compatibilité 1.99, versions 1.5 et 2.0, service désactivé et paramètres d’authentification. Les variantes incluent des listes d’algorithmes, des données SECSH, un réglage Diffie-Hellman et un message mentionnant le minimum technique de 768 bits. [Cisco IOS 15M&T — Secure Shell Version 2 Support](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_usr_ssh/configuration/15-mt/sec-usr-ssh-15-mt-book/sec-secure-shell-v2.html), [Cisco IOS 15.2(7)Ex — show ip ssh](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst1000/software/releases/15_2_7_e/command_reference/b_1527e_1000_cr/security_commands.html#show_ip_ssh), [Cisco — variantes SECSH](https://www.cisco.com/c/en/us/support/docs/security-vpn/secure-shell-ssh/222700-resize-default-ssh-rsa-keys-on-cisco-ios.html)
- La forme courte demandant de créer des clés est reconnue comme absence du prérequis RSA dans le périmètre SSH. La forme précisant une taille minimale de clé établit seulement la désactivation du service. [Cisco — réponse de `show ip ssh` sur un service désactivé](https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-20050406-ssh.html)
- Les exemples A/B de `PHASE4_EXEMPLES_RSA_SSH.zip` ont été lus directement dans l’archive. Les extraits synthétiques et leurs clés publiques servent à vérifier le traitement de preuve. La déclaration de complétude dans les tests A/B est une hypothèse de scénario pour le périmètre RSA. Elle n’établit pas la complétude d’un running-config réel.

## Décodage et résolution

- RSA conserve le nom, l’usage, la date, les métadonnées reconnues, les tailles annoncée et décodée et une empreinte SHA-256 de la clé publique. Le parseur décode un seul objet DER canonique SPKI ou PKCS#1 avec `load_der_public_key`, exige `RSAPublicKey` et utilise `key_size`. Longueur DER incohérente, octets supplémentaires, format ancien non standard ou clé non RSA bloquent l’usage de la taille. Un écart annoncé/décodé est conservé comme conflit. Aucune variante sans DER n’a été qualifiée pour établir une taille sur les sources consultées. [Documentation de l’API cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.load_der_public_key)
- La résolution exige une sélection configurée qualifiée, un inventaire complet et un seul bloc General Purpose correspondant par nom exact. Les blocs Signature et Encryption restent distincts. Les noms `.server`, la taille d’une autre clé et l’historique de génération ne désignent pas la paire SSH. Une paire sélectionnée absente d’un inventaire qualifié donne FAIL. Une capture vide ou une erreur CLI n’établit aucune absence. Une sélection connue et un DER qualifié peuvent établir la conformité de la paire même si SSH est désactivé.
- Les commandes de sélection sont traitées en contexte global. La forme positive définit le nom, `no` efface la sélection et `default` la remet à l’état non renseigné. Une suppression nommant une autre clé révoque la certitude jusqu’à une réécriture qualifiée. Le contrat `RouterContractV1` publié conserve sa structure.
- SSH conserve l’état et la version exacte, le timeout d’authentification dans 0–120 et les retries dans 0–5. Les algorithmes, données SECSH et valeurs Diffie-Hellman sont reconnus comme informations annexes. RSA utilise les preuves dédiées issues de `show crypto key mypubkey rsa`. Les paramètres observés peuvent être évalués avec un extrait de configuration si la transaction est valide et qu’aucune lacune pertinente ou contradiction n’est connue. La résolution de la sélection RSA garde l’exigence d’une configuration déclarée complète.
- Le préfiltrage autorise seulement les messages attendus pour chacune des deux commandes et conserve les rejets de transport. Les captures pertinentes sont référencées dans les findings et les faits configurés restent dans leur propre document. Les pointeurs RSA ciblent des champs scalaires autorisés d’un inventaire scellé et vérifient position, valeur, type, capture et opération. Les blocs bruts et les clés privées sont exclus des réponses.

## Périmètre, intégration et fichiers

| Mode cumulatif | Éligibles | Automatiques | Manuels | Exclusions |
| --- | ---: | ---: | ---: | --- |
| `configuration_only` | 88 | 85 | 3 | 1.5.1 et 2.1.1.1.3 |
| `enriched` | 90 | 87 | 3 | Aucune, 53 niveau 1 et 37 niveau 2 |

L’éligibilité enrichie repose sur la projection d’une transaction vérifiée. Une capture RSA manquante laisse le contrôle éligible avec NEEDS_REVIEW et un besoin de collecte. Les besoins SSH se limitent aux champs manquants qui peuvent être acquis. Un résultat bloqué par la norme ou une désactivation déjà établie ne provoque pas de nouvelle demande SSH.

Le plafond reste de **16 captures par transaction**, 256 Kio par capture et 1 Mio cumulé. Avec RSA, SSH et l’inventaire `show line` en mémoire, il reste au plus 13 places pour les détails TTY, à réduire du nombre d’autres captures importées. L’interface rappelle le plafond. Les détails manquants conservent le verdict prudent de l’évaluateur TTY. Examiner séparément des lots peut aider à lire des preuves individuelles. Les résultats de lots distincts ne démontrent pas la conformité globale d’un inventaire.

| Fichiers | Intervention |
| --- | --- |
| `show_parsers/{rsa,ssh,registry,preflight,transaction,needs}.py`, `schemas/operational_evidence_v1.py` | Adaptateurs, types, qualification, pointeurs et besoins. |
| `audit/resolvers/{rsa_ssh,effective_configuration}.py`, `audit/rules/rsa_ssh.py`, `audit/cis.py`, `audit/catalog/execution_scope.py` | Corrélation, verdicts et éligibilité de la transaction. |
| `parser/admin_context.py`, `templates/cisco_ios/services/administration.ttp`, `templates/rule_metadata.json`, `normalizer/common/coverage.py`, `normalizer/domains/{aaa_administration,services}.py` | Qualification et cycle de vie du paramètre de sélection. |
| `web_analysis.py`, `webapp.py`, `web/index.html` | Validation des périmètres, métadonnées et limite visible. |
| `requirements.lock`, `wheelhouse/` | Installation hors ligne Windows x64 / Python 3.12. `cryptography` 50.0.2 (Apache-2.0 ou BSD-3-Clause), `cffi` 2.1.1 (MIT-0), `pycparser` 3.12 (BSD-3-Clause). Téléchargement de wheels publics et vérification avec `pip check`. [Distribution cryptography sur PyPI](https://pypi.org/project/cryptography/50.0.2/) |
| `tests/test_operational_rsa_ssh.py`, tests SNMP, UI et HTTP 3B concernés | Nouveaux cas et attentes de périmètre mises à jour. |

## Vérifications et reprise

L’exemple A donne PASS aux quatre contrôles. L’exemple B donne FAIL à RSA, `NEEDS_REVIEW / NORMATIVE_AMBIGUITY` au timeout, FAIL aux retries et FAIL à la version. La paire de 1 024 bits sélectionnée dans B est évaluée malgré la présence d’une autre paire à 3 072 bits. Les deux rapports `configuration_only` des exemples A/B correspondent intégralement à l’évaluateur de HEAD exécuté en mémoire sur les mêmes faits normalisés. Le parcours HTTP utilise un serveur éphémère et le worker réel.

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_rsa_ssh.py tests/test_ui_enriched.py tests/test_operational_snmp.py::test_communities_groups_acl_and_notifications tests/test_operational_tty.py::test_timeout_witness_and_conflict
# 31 réussites en 59,76 s
.\.venv\Scripts\python.exe -m pytest -q --tb=short tests/test_operational_rsa_ssh.py::test_weak_selected_key_other_keys_and_usage_are_not_substituted tests/test_operational_rsa_ssh.py::test_http_scope_exports_and_public_serialization
# 2 réussites en 20,54 s après avoir exigé la complétude pour conclure à l’absence du prérequis RSA
.\.venv\Scripts\python.exe -m pip check
git diff --check
```

La compilation ciblée des modules modifiés, `pip check` et `git diff --check` passent. Le parcours UI utilise le script de la page et un DOM simulé avec le serveur HTTP réel. Les tests vérifient le rejet de données forgées, la conservation des captures, la sérialisation et l’absence de blocs bruts dans les réponses. La validation indépendante et la campagne G–L restent hors de cette exécution.

Pour reproduire, installer le verrou hors ligne avec `setup.ps1`, redémarrer le serveur local, importer la configuration et les deux sorties publiques avec leur complétude, puis relancer l’audit enrichi. Comparer les résultats et l’export à 90 contrôles avec une requête API `configuration_only` à 88 contrôles. Les variantes RSA anciennes, la sélection implicite, les plateformes IOS XE pour les décisions Phase 4 et les captures incomplètes restent des limites de qualification. Les captures manuelles conservent la mention d’origine et de fraîcheur non authentifiées.
