# Recherche technique — Nokia SR OS JSON

## Périmètre retenu

7750 SR et famille SR OS 25.7, région `configure` en JSON natif. La référence `latest_sros_25.7` du dépôt officiel a été consultée ; `revisions.txt` indique notamment une révision 2025-09-03 de `nokia-conf.yang` et de nombreux sous-modules. Cela ne démontre pas une qualification sur toutes les révisions 25.7 ni sur tous les châssis.

## Exports

- La documentation MD-CLI 25.7 présente l'export administratif courant et l'export JSON IETF.
- Les options `detail` et `json` sont disponibles. L'exemple de `info detail json` montre des réglages par défaut visibles, mais les marqueurs textuels `##` (éléments non configurés ou défauts dynamiques) ne sont pas représentés dans le JSON. On ne peut donc pas déduire une désactivation d'une omission.
- La racine native est `nokia-conf:configure`, y compris pour certains exports partiels de sous-arbres avec `full-context`. Une racine valide ne prouve pas la complétude.
- Les vues `running`, `intended` et `inheritance` sont distinctes. Le guide `info` indique que `intended` et `detail` ne se combinent pas. Les groupes sont développés dans la vue intended ; la configuration détaillée ne garantit pas cette expansion.
- La région BOF est distincte de `configure`. Un seul export configure ne fournit pas nécessairement BOF ou état opérationnel.

Sources :
https://documentation.nokia.com/sr/25-7/7x50-shared/md-cli-user/display-information.html
https://documentation.nokia.com/sr/25-7/7750-sr/books/md-cli-command-reference/oper-admin_0.html
https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/model-driven-management-interfaces.html
https://documentation.nokia.com/sr/25-7/7x50-shared/md-cli-user/edit-configuration.html

## Dépôt officiel YANG

https://github.com/nokia-steward/7x50_YangModels/tree/master/latest_sros_25.7

Le modèle principal `nokia-conf.yang` est un module YANG 1.1 avec namespace `urn:nokia.com:sros:ns:yang:sr:conf`. Il inclut des sous-modules pour le système, la sécurité, les ports, les politiques, les services, le routage, les filtres, MPLS, IPsec, MACsec et d'autres fonctionnalités. Les noms de listes et de clés documentés dans `SOURCES.tsv` ont été utilisés pour les identités ; les extraits des types, valeurs par défaut et descriptions ont guidé les projections.

Exemples vérifiés : `router` → `router-name`, `router/interface` → `interface-name`, BGP `neighbor` → `ip-address`, `group` → `group-name`, OSPF et OSPFv3 → `ospf-instance`, IS-IS → `isis-instance`, NTP `server` → composite `ip-address router-instance`, IP filter → `filter-name`, VPRN/VPLS/IES/Epipe → `service-name`, LAG → `lag-name`. Une communauté SNMP est identifiée dans le modèle par `community-string`, qui doit être masquée.

Les valeurs YANG de référence retenues incluent le serveur SSH activé, Telnet et FTP désactivés, l'exécution NTP désactivée, et les états administratifs de BGP/OSPF/IS-IS/VPRN/LAG. Les valeurs ne sont pas appliquées automatiquement : la release réelle, les conditions de présence, les déviations et l'héritage doivent être qualifiés. Le champ SSH `version` est marqué obsolete dans le modèle inspecté.

Le fichier de licence Nokia autorise la distribution de copies non modifiées sous ses conditions. Aucun fichier YANG constructeur n'est redistribué dans ce paquet ; seuls des faits de structure extraits et des références sont intégrés. Les fichiers complets n'ont pas été transférés dans le runtime local et aucune compilation YANG intégrale n'a été effectuée. Les chemins de la matrice sont des mappings ciblés, non une implémentation de toutes les contraintes YANG.

## Alternatives évaluées

- TTP SR OS Parser : le README et `srosparser.py` montrent une extraction de texte par templates spécialisés, sans sélecteur de release dans la classe ; `get_full_config()` concatène les templates. Inutile de reconstruire la CLI pour l'entrée JSON retenue. Ses tests n'ont pas été exécutés dans cette livraison.
- Nokia Documentation Lab : le guide de référence annonce SR OS 25.7.R1 et des exemples MD-CLI flat ; le dossier contient six fichiers `*-startup.partial.txt` (P1, P2, PE1–4). Ce sont des configurations de démarrage partielles textuelles, non des exports JSON détaillés. La consultation de PE1 a servi à reconnaître les familles de services et de protocoles. Aucun de ces fichiers n'est compté comme test JSON externe.
- Containerlab/SR-SIM : permettrait de produire des exports comparables mais l'image et la licence n'étaient pas disponibles. Aucun test sur simulateur n'est revendiqué.
- Décodeur Python JSON : retenu, préserve la hiérarchie et les types JSON sans dépendance réseau ni templates CLI. Une validation YANG complète reste un niveau supplémentaire.

Sources :
https://github.com/h4ndzdatm0ld/ttp_sros_parser
https://github.com/nokia/sros-docs-lab/tree/main/service_config_qrg
https://containerlab.dev/manual/kinds/sros/
https://www.rfc-editor.org/rfc/rfc7951.html
https://www.rfc-editor.org/rfc/rfc6901.html

## Réalisation indépendante

Le paquet ne contient aucune copie du code du dépôt principal. Les définitions de RouterContractV1 avaient été inspectées dans la conversation précédente ; la demande actuelle étant une version autonome, le contrat de sortie est propre au paquet. La projection `common` ne doit pas être présentée comme un RouterContractV1 validé. Aucun commit/push sur un dépôt distant.

## Limites de transfert documentaire

Les fichiers publics ont été consultés via le connecteur GitHub. Le runtime d'exécution ne résout pas `raw.githubusercontent.com` ; la tentative de téléchargement direct du module SSH a également échoué. Aucun modèle complet n'a été cloné ni compilé localement. La preuve documentaire est une lecture ciblée des modèles et des chemins, pas une campagne de conformité exhaustive. Aucun export détaillé authentifié et complet d'un 7750 n'a été obtenu au format JSON lors de cette livraison.
