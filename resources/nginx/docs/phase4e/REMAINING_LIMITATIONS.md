# Limites restantes

- Qualification limitée aux configurations fournies et au sous-ensemble HTTP reverse proxy. La validité native 1.28.x, une configuration effectivement chargée et les négociations ne sont pas établies. Le corpus synthétique ne couvre pas tous les cas de production.
- Routage complexe, règles conditionnelles, réécritures concurrentes, regex, exceptions et sélection complète des hôtes restent en revue. La vérification de redirection conclut uniquement sur les formes déterministes reconnues.
- Ports implicites ou résolus par DNS, groupes d'écoute ambigus et changements de paramètres entre phases de sélection ne sont pas résolus exhaustivement. Le certificat d'un default_server n'est jamais attribué à un autre hôte sur la seule base d'un port partagé.
- Une commande OpenSSL déclenche une revue quand son effet est pertinent. Les politiques des bibliothèques, suites négociées et exceptions de compatibilité ne sont pas simulées. La reprise effective n'est pas testée.
- Une déclaration de terminaison externe délimite la portée du composant audité. Le contrôle externe et l'identité ou le comportement du pair restent à vérifier. L'exhaustivité des politiques par scope dépend du dossier métier fourni.
- Fichiers de certificats, clés, CA, permissions, paquets, utilisateurs, hôtes et réponses ne sont pas ouverts ou collectés. Les chemins référencés et les états statiques ne prouvent pas la confiance.
- Variables et maps reliées par leur provenance quand le nom est identifiable. Les expressions, flux de confiance Real IP, clés calculées et politiques ACL ou HTTP complexes restent en revue. Les seuils de limitation dépendent aussi des NAT, de la criticité et du trafic réel.
- Les autres modules upstream demeurent hors périmètre. La prudence reste large pour load_module inconnu. L'approbation d'un nom de fichier ne prouve pas la sémantique du code chargé.
- Les lecteurs anciens acceptant ProxyContractV1 peuvent lire les mêmes champs. Les consommateurs fermés du rapport d'audit doivent accepter les champs additifs criteria, configuration_criterion, related_maps et éventuellement business_policy. Les identifiants de scope doivent correspondre au contrat utilisé.
- Vérification HTTP réussie. Vérification navigateur bloquée avant lancement faute de Playwright. Pas de validation visuelle ni de campagne sur un système Linux actif.
