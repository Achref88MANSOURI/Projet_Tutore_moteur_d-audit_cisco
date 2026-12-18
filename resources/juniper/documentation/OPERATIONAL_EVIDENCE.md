# Preuves opérationnelles Junos

La requête conserve `show_outputs` séparément de la configuration, avec mode `enriched`. Chaque capture porte command, output brut, source_file, captured_at ISO avec fuseau et device_hostname si disponible. Les faits clients précalculés sont interdits par le schéma. Plafonds : 16 captures, 256 Kio par capture, 1 Mio cumulé; aucune commande n'est exécutée sur un équipement.

| Source | Parsing réellement disponible | Ce que cela peut établir |
| --- | --- | --- |
| show version texte ou XML software-information | Hôte, modèle, version; résultat exhaustif seulement si les trois sont présents et non contradictoires | Qualifier un défaut applicable et identifier les divergences avec la version configurée. Aucun statut de support actuel ni absence de vulnérabilité inférés. |
| show interfaces terse XML | physical-interface/logical-interface, name, admin-status, oper-status | Inventaire observé; down ne veut pas dire inutilisé. Le besoin métier reste distinct. |
| XML chassis, BGP, OSPF, IS-IS, BFD, LDP, VRRP, NTP, firewall | Conteneurs allowlistés et comptes d'objets, sans inférence de sécurité de session | Collecte d'indices pour revue. Ces comptes ne prouvent ni authentification effective, ni absence d'objet, ni topologie complète. |
| show security pki local-certificate detail texte | Certificate identifier + empreintes SHA-1/SHA-256 | Liaison positive avec un certificat public. Aucune preuve d'exhaustivité du magasin; données contradictoires bloquent la liaison. |
| show security pki ca-certificate ca-profile PROFILE detail texte | Cible de profil et empreinte de l'ancre du magasin | Rapprochement avec une ancre explicitement approuvée dans le contexte. La cible reste celle de la capture manuelle déclarée. |
| certificate-chain-pem (artefact exporté, pas commande CLI) | Certificats publics, signatures des émetteurs, BasicConstraints CA, validité à captured_at, empreintes | Chaîne vers l'ancre approuvée. La chaîne seule ne prouve pas son installation sur le routeur; aucune clé privée acceptée. |

Les observations possèdent status SUCCESS/PARTIAL/INVALID/UNSUPPORTED, identity MATCHED/CONFLICT/UNVERIFIED, exhaustive et diagnostics. Pagination, accès refusé, XML incorrect/entités et erreurs RPC sont rejetés. L'identité peut être comparée à un hôte présent dans la configuration, mais une capture fournie manuellement reste non authentifiée.

Pour les contrôles REST PKI, les chemins favorables rapprochent identifiant, empreinte, appareil et horodatage identique entre chaîne et magasin; des sources incompatibles restent en revue. Les ancrages CA approuvés sont des empreintes SHA-256 déclarées. Une empreinte SHA-1 native est utilisée seulement comme liaison d'artefact, jamais comme recommandation cryptographique. Les captures utilisées sont référencées dans operational_sources et restent distinctes des chemins de configuration.

Exemple de résolution : configuration synthétique `enriched.conf`, sans modèle/version. Le contrôle 6.6.1.2 ne conclut pas sur le défaut de backoff; l'ajout de `enriched_version.json` qualifie vMX/18.3R1.9 et permet le verdict attendu sans modifier la configuration. Les captures synthétiques ne sont pas présentées comme collectées sur matériel.

Limite externe explicite pour 6.7.3 : la présence d'un boot-server ne prouve pas la résolution DNS et la joignabilité au démarrage par OOB. Aucun équipement ou événement de démarrage qualifié n'est disponible dans ce workspace; ce chemin reste NEEDS_REVIEW. Les configurations, compteurs de sessions et associations NTP actuelles ne remplacent pas cette preuve temporelle.
