# Corpus indépendant H27 — Huawei VRP 8

Six fixtures de configuration synthétiques inspirées du format de `display current-configuration include-default`. Elles servent à tester le parsing et la normalisation hors équipement. Elles ne sont ni des captures authentiques, ni des scripts de déploiement, ni des fichiers de restauration. Les secrets sont des sentinelles factices et ne sont pas des ciphertexts VRP valides. Les noms, IP de documentation et AS privés sont inventés. Les ports et cartes sont hypothétiques.

## Scénarios

01 M4 : base minimale inspirée du fichier usine ; 02 M8 : administration sécurisée ; 03 M4 : contre-exemple volontairement faible ; 04 M8 : routage entreprise ; 05 M14 : PE MPLS/VPN ; 06 M14 : agrégation et multiservice. Les scénarios décrivent un routeur, non une topologie entièrement opérationnelle. Des dépendances externes (pairs, clés, NMS, licences) ne sont pas simulées.

## Utilisation Codex

1. Copier ce dossier dans un corpus de validation séparé, sans écraser les fixtures existantes. Conserver les hashes du manifeste.
2. Pour chaque entrée, exécuter le pipeline avec `--os-family huawei_vrp8 --platform '<platform>' --release V800R023C00SPC500 --export-kind include-default`. Ne PAS passer `--declared-complete` : les exports simulés sont partiels.
3. Les oracles sont des assertions sémantiques indépendantes du schéma interne du moteur, avec ligne et parents. Adapter les résultats du moteur vers ces clés, sans régénérer les attentes à partir du moteur. Comparer valeurs, types, contextes, sources et absence de fuite. Chaque assertion manquante doit être classée : syntaxe non couverte, défaut de parsing, normalisation incomplète, projection non représentable, ou preuve documentaire insuffisante. Ne pas considérer une syntaxe candidate comme qualifiée par un test synthétique seul.
4. Les origines `documented_default_synthetic_rendering` désignent un défaut documenté dont la sérialisation est supposée. `factory_baseline_documented` désigne une configuration de démarrage documentée et non un défaut universel. `syntax_needs_export_confirmation` exige une recherche avant d'être une assertion normative. `explicit` décrit une intention configurée, pas un état opérationnel. Les références V et N couvrent des releases voisines : vérifier avant promotion.
5. Les assertions portent sur les déclarations natives ; une projection commune n'est exigible que si le mapping est fidèle et les conditions de qualification satisfaites. Ne pas fabriquer une valeur effective. Tester séparément les mutations, sans modifier les six fixtures originales.
6. Exécuter `python verify_corpus.py` pour vérifier l'intégrité des fichiers et les positions. Ce script n'est PAS un test du parseur Huawei. Aucun test TTP ou test sur matériel n'a été exécuté pour ce corpus lors de sa création.

Voir SOURCES.md pour les valeurs par défaut et limites. Les six configurations ne prétendent pas couvrir toutes les commandes VRP. En particulier NE40E, SRv6, QoS, NAT, héritage complet, marqueurs exportés et inventaire matériel sont hors qualification de cette livraison.

## Révision 2.0
Voir REVISION.md. Les 6 fixtures restent partielles et synthétiques. Les commandes nouvelles ne sont pas supposées reconnues par le moteur actuel. Les attentes signalées comme candidates ne doivent pas être comptées comme oracles normatifs sans confirmation.
