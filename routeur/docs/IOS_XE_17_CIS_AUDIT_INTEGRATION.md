# Intégration du CIS Cisco IOS XE 17.x v2.2.2

## État initial et vérification des sources

Le dépôt était sur le commit 4bea9a1cbfc81a84a4dbe40bfafd3e8567645de1, qui inclut le parsing et la normalisation IOS XE 17. Le dossier non suivi iosxe17_audit/ et les trois modifications locales de .codex/agents/ étaient déjà présents et ont été préservés.

Les 84 entrées du catalogue ont été comparées au PDF local CIS Cisco IOS XE 17.x Benchmark v2.2.2. Les identifiants, titres, niveaux, classifications et pages imprimées concordent. Le profil cumulatif comprend 51 contrôles Automated et 33 Manual. Le niveau 1 comprend 75 contrôles (51 Automated, 24 Manual) et le niveau 2 seul en comprend 9, tous Manual. Le catalogue conserve les empreintes des PDF v2.2.2 et v2.2.1 utilisés pour la comparaison.

Le package proposait le catalogue, une CLI et des correspondances de prédicats. Son installateur lançait des tests propres au package et ne raccordait ni le worker HTTP ni l’interface. L’intégration a repris les modules utiles après inspection. Les hypothèses du package sur les valeurs par défaut, le timeout SSH, les preuves d’absence et la couverture des commandes ont été réexaminées.

## Architecture intégrée

La chaîne TTP et RouterContractV1 est commune. Le sélecteur choisit le catalogue et le registre après normalisation. Le rapport porte l’identifiant et la version du référentiel. L’API contrôle la concordance des contrôles, du profil, des compteurs et des associations de provenance avant de publier la réponse.

- Les sélections explicites vérifient la famille déclarée et rejettent une version majeure connue incompatible. Le défaut historique des appels sans sélection reste IOS 15. Pour rendre un verdict automatique XE, le moteur exige une déclaration 17.x reconnue et la preuve scellée de l’opération de normalisation courante.
- La couverture de normalisation qualifie notamment la déclaration de version, les états HTTP/HTTPS et les contextes WebAuth/Archive. Cela permet de distinguer une valeur reconnue d’une commande pertinente non résolue. Les templates TTP, le schéma RouterContractV1 et le contrat opérationnel restent utilisables sans migration.
- Les 44 adaptateurs ont été comparés sur les procédures d’audit et de remédiation. Le registre appelle les prédicats réutilisés avec leurs identifiants IOS 15 d’origine et projette leurs résultats vers les identifiants XE. Ainsi, VTY XE 1.1.4 réutilise IOS 15 1.1.6 et les keepalives XE 2.1.5/2.1.6 réutilisent IOS 15 2.1.6/2.1.7. Les valeurs par défaut historiques sont désactivées pour cet appel.
- Une décision partagée exige une couverture pertinente et un témoin qualifié. Les constats SNMP issus de la preuve privée scellée conservent le masquage des communautés. Une absence seule ou une applicabilité héritée ne suffit pas à conclure. L’évaluation de l’effectivité ou d’une exception non démontrée reste en revue, notamment pour AUX, les ACL VTY, les notifications SNMP et certaines relations NTP. Les 33 contrôles Manual produisent une entrée MANUAL / NEEDS_REVIEW.
- L’interface associe chaque famille à son référentiel, charge le manifeste correspondant et affiche la version logicielle lorsqu’elle est connue. Les exports d’audit JSON, HTML et CSV identifient le référentiel. IOS 15 conserve le flux de captures show et ses périmètres 88/90. XE 17 utilise la configuration seule. Un JSON normalisé importé peut être audité avec XE, avec les conclusions en revue faute de preuve scellée.

## Évaluateurs propres à XE

| Contrôle | Décision dans le périmètre de la configuration fournie |
| --- | --- |
| 1.1.5, p. 24 | Évalue l’association à la liste AAA de connexion par défaut ou nommée. L’authentification enable qualifiée échoue. La méthode locale directe reste en revue car elle diffère de la procédure AAA décrite. |
| 1.2.9, p. 53 | Compare la limite de connexions qualifiée au maximum de 2. |
| 1.2.10, p. 55 | Compare le délai HTTP d’inactivité qualifié à 600 secondes. |
| 1.3.4, p. 64 | Évalue la présence d’un texte WebAuth classique. Le contenu d’un fichier et l’association effective d’un parameter-map laissent le contrôle en revue. |
| 2.1.1.1.4, p. 101 | Le timeout d’authentification configuré de 1 à 60 secondes satisfait la cible. De 61 à 120 secondes, le titre et les informations supplémentaires laissent une ambiguïté. Zéro et les valeurs inconnues restent en revue. |
| 2.2.1, p. 120 | L’audit filtre logging host tandis que la remédiation active la journalisation des changements sous archive. La règle fournit la preuve configurée et conserve NEEDS_REVIEW. |
| 2.2.8, p. 134 | Vérifie les deux catégories d’événements. Une désactivation explicite qualifiée échoue. Une valeur absente ou une fréquence de succès à zéro reste en revue. |

Pour les quatre contrôles HTTP et WebAuth, la désactivation explicite et qualifiée des deux services satisfait les informations supplémentaires du benchmark. Documentation Cisco pour les commandes HTTP, WebAuth et la journalisation de connexion. [HTTP/HTTPS](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/https/command/nm-https-cr-book/nm-https-cr-cl-sh.html) · [WebAuth](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-12/command_reference/b_1712_9300_cr/m9_1712_security_ibns_cr.html) · [Journalisation des connexions](https://www.cisco.com/c/en/us/td/docs/routers/sdwan/command/iosxe/qualified-cli-command-reference-guide/m-global-configuration-commands.html)

Cisco documente séparément la borne technique du timeout SSH et la journalisation des changements de configuration. Les arbitrages retenus sur le seuil CIS et le contrôle 2.2.1 restent à valider avec l’équipe. [SSH sur IOS XE 17](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-secure-shell-v2-0.html) · [Configuration Change Logger](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/syst-mgmt/b-system-management/m_cm-config-logger-0.html)

## Fichiers

- Ajoutés. audit/catalog/cis_iosxe17_v2_2_2.json, audit/catalog/xe17_loader.py, audit/cis_xe17.py, audit/rules/xe17.py et audit_cli.py.
- Modifiés. audit/cis.py, audit/models.py, audit/resolvers/effective_configuration.py, normalizer/common/coverage.py, cis_operation.py, cli.py, web_analysis.py, webapp.py, web/index.html et docs/DEVELOPMENT_STATE.md.

## Vérifications techniques

- Compilation Python des 12 modules concernés, imports via .venv, chargement Pydantic et vérification du registre réussis. Le registre raccorde 7 prédicats XE et 44 adaptateurs et le chargeur vérifie la classification des 84 entrées. Syntaxe JavaScript vérifiée avec Node.
- Cinq tests pytest existants réussis (21,49 s au dernier passage). Sélecteurs utilisés : tests/test_iosxe17_normalization.py::test_release_corpus, tests/test_ios_evidence.py::test_contract_schema_matches_public_file et tests/test_operational_rsa_ssh.py::test_http_scope_exports_and_public_serialization. Ce dernier couvre les réponses et exports IOS 15 à 88/90 contrôles.
- Démarrage réel de webapp.py sur localhost. Interface, santé, catalogues et manifestes IOS 15/XE reçus en HTTP 200. L’analyse des trois fichiers existants 17.6, 17.9 et 17.12 renvoie HTTP 200, 84 résultats dont 51 automatiques et 33 manuels, provenance disponible et métadonnées XE jusque dans l’export JSON. La sélection explicite d’IOS 15 renvoie HTTP 200 avec 90 contrôles et des besoins opérationnels sur la configuration déjà utilisée par le test RSA/SSH. Une version XE présentée au profil IOS 15 retourne HTTP 422. L’import du JSON normalisé par /api/audit retourne HTTP 200 avec 84 résultats à examiner.
- La CLI a produit les trois fichiers attendus sur le fichier 17.6 existant. git diff --check réussi. Le téléchargement HTML/CSV reste à vérifier dans le navigateur pendant la validation manuelle.

## Reprise manuelle

Depuis la racine, lancer **.\.venv\Scripts\python.exe webapp.py** et ouvrir **http://127.0.0.1:8000**. Importer une configuration existante de la famille voulue, sélectionner son référentiel, puis analyser. Vérifier les compteurs, ouvrir un contrôle pour consulter sa provenance, puis télécharger les rapports JSON et HTML. Pour XE, le profil cumulatif affiche 84 contrôles et l’interface indique le mode configuration seule. Pour IOS 15, l’interface conserve la section de preuves complémentaires après l’analyse.

La CLI audit_cli.py prend un fichier de configuration existant, un dossier de sortie neuf et le choix explicite **--os-family iosxe --benchmark CIS_IOS_XE_17_V2_2_2** ou **--os-family ios --benchmark CIS_IOS15_V4_1_1**. Utiliser **--input-completeness complete** seulement si le fichier est complet.

La qualification par image et équipement, les valeurs opérationnelles implicites et les décisions normatives signalées restent à vérifier. Le périmètre de parsing du dépôt s’applique, notamment l’exclusion historique des configurations identifiées comme plates-formes de commutation non prises en charge.
