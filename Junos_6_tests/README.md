# Corpus indépendant Junos — 6 scénarios

Référentiel : CIS Juniper OS Benchmark v2.1.0 (23-11-2020), PDF fourni. Cible nominale : vMX, Junos 18.3R1.9 (version historique testée par le CIS). Toutes les configurations sont synthétiques, autonomes et destinées au test hors ligne; elles ne constituent pas une configuration recommandée pour production. Adresses RFC 5737/RFC 3849, ASN privés, identifiants et secrets fictifs. Aucun équipement ni réseau externe ne doit être contacté.

## Contenu

Chaque dossier comporte le fichier brut, scenario.json (métadonnées et contexte conceptuel), expected.json (faits sémantiques attendus et contrôles CIS annotés). Les fichiers JSON ne sont **pas** des sorties du normaliseur ni des payloads garantis compatibles avec son API. Mapper ces attentes vers les champs réels du modèle sans utiliser le résultat du moteur comme oracle. Le CSV regroupe 85 attentes sur 18 identifiants distincts (sur 178 recommandations au total). Les autres contrôles ne sont pas annotés et ne doivent pas être considérés comme validés.

| Scénario | Format | Objectif |
|---|---|---|
| 01 | hiérarchique | cas favorable, descriptions, SSH, NTP, Syslog, loopback |
| 02 | set | non-conformités explicites, SNMP, double adresse loopback |
| 03 | hiérarchique | authentification BGP par voisin, héritage groupe et un voisin non protégé |
| 04 | set | groupe appliqué/non appliqué, priorité locale, deactivate et bannière |
| 05 | hiérarchique | IPv4/IPv6, instance BLUE, filtre IPv6 non appliqué |
| 06 | XML | structure XML native-style, SNMP, NTP, journalisation |

## Utilisation avec Codex

1. Copier ce dossier dans un emplacement de fixtures indépendant (ne pas remplacer les fixtures existantes).
2. Lire manifest.json, puis utiliser la configuration brute seule pour parser/normaliser. Ne pas fournir expected.json comme entrée de l'audit. Adapter les métadonnées de scenario.json au contrat réel. Sélectionner CIS_JUNIPER_OS_V2_1_0, Junos, profil 2 (incluant L1 si l'outil le définit ainsi), source committed, complétude complete, format explicite.
3. Comparer les faits normalisés, y compris la portée, les valeurs héritées/inactives et la provenance, à facts_semantic_oracle. Les champs de cet oracle sont conceptuels; ne pas exiger une égalité JSON de forme. Ne pas faire fuiter les secrets de test dans les exports.
4. Comparer chaque verdict attendu par identifiant. Si NEEDS_REVIEW à la place de PASS/FAIL, identifier la preuve requise et la raison; ne pas affaiblir le moteur pour satisfaire le test. Un contrôle Manual ne doit pas être promu automatiquement. Pour 4.1.1, l'absence de clé du troisième voisin est une violation statique attendue; documenter toute exigence supplémentaire de preuve opérationnelle.
5. Contrôler l'origine des preuves. Aucun scénario ne démontre la joignabilité NTP au démarrage : 6.7.3 doit rester indéterminé avec boot-server présent sans preuve qualifiée. Pour 3.9, distinguer famille et instance. Pour 3.10, ne pas confondre définition du filtre et attachement.
6. Produire une comparaison par scénario et par contrôle, distinguer erreur de parsing, mapping, applicabilité, règle et manque légitime de preuve. Ne modifier aucune attente pour masquer une erreur; si un oracle est contesté, justifier la correction avec le CIS et la documentation Juniper.

Exemple CLI (à adapter au chemin et à la syntaxe effectivement disponibles; exemple pour 01) :

```powershell
.\.venv\Scripts\python.exe routeur/audit_cli.py path/to/Junos_6_tests/01_baseline_durcie/configuration.conf --output tmp/junos-independent-01 --benchmark CIS_JUNIPER_OS_V2_1_0 --os-family junos --configuration-source committed --input-completeness complete --source-format hierarchical --profile-level 2
```

## Références techniques

- CIS Juniper OS Benchmark v2.1.0 : pages imprimées indiquées dans les oracles (page PDF = page imprimée + 1). Règles 3.4, 3.8–3.10, 4.1.1, 5.1–5.3, 6.7.1–6.7.3, 6.10.1.2/5, 6.10.6/8, 6.12.1/2, 6.18.
- Juniper SSH : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/ssh-edit-system.html
- Juniper groupes : https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/configuration-groups-usage.html
- XML Syslog (exemples de structure) : https://github.com/Juniper/ansible-junos-stdlib/blob/master/ansible_collections/junipernetworks/junos/docs/junipernetworks.junos.junos_logging_global_module.rst
- YANG SNMP (2019, référence de structure) : https://www.netconfcentral.org/modules/junos-conf-snmp/2019-01-01/source/raw/
- Juniper BGP : https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/group-edit-protocols-bgp.html
- Juniper filtres : https://www.juniper.net/documentation/us/en/software/junos/routing-policy/topics/concept/firewall-filter-stateless-guidelines-for-applying.html

## Limites

Vérifications locales réalisées lors de la création : équilibrage lexical des accolades, tokenisation des instructions set, lecture XML, unicité des identifiants par scénario, JSON/CSV et intégrité ZIP. Aucun commit check sur vMX, aucune exécution du moteur Codex; syntaxe et schéma XML restent à qualifier sur un équipement ou un validateur Junos indépendant. Les cas sont des instantanés synthétiques supposés complets pour tester l'absence, pas des captures réelles. L'absence de preuves d'état et de contexte complet est volontaire. Les scénarios ne visent pas une conformité CIS intégrale et ne sont pas destinés à être déployés. Ne pas utiliser les secrets fictifs en production.
