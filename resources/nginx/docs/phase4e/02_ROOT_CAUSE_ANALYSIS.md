# Causes confirmées

| Reproduction | Cause dans le moteur initial | Correction |
|---|---|---|
| Listener 80 et proxy HTTP. 4.1.1 en revue alors que la route est claire | Reconnaissance limitée au retour au niveau serveur, sans cas de route directe simple | Démonstration bornée par la sélection de location et l'absence de redirection |
| Les contrôles TLS entrants deviennent NA sur un listener 80 | Le prédicat de socket clair tient lieu de preuve de topologie | Déclaration de terminaison externe par serveur ou revue |
| TLS 1.3 exclusif avec préférence serveur on échoue à 4.1.5 | Un conseil de la description était traité comme un critère de la procédure | Critère configuré de protocole et conseil explicite distinct |
| 3.1 en revue avec combined ou champ requis manquant | Toutes les erreurs de format étaient confondues avec un format non résolu | FAIL sur formats actifs connus incomplets et REVIEW sur conditions indéterminées |
| grpcs avec verify off en revue | Sécurité du module gRPC absente du registre et des choix de règles | Faits gRPC natifs et contrôle de la bonne famille de directives |
| PASS statiques écartés uniformément | Liste de quatre règles et absence d'une liste de preuves par contrôle | Politique dédiée à chacune des 40 entrées, critères exposés |
| Délais/tampons associés au seul vhost de routage | La sélection initiale du socket précède le routage HTTP complet | Qualification du groupe et conservation de ses membres et paramètres divergents |

Les config tests avec include manquant, routes conditionnelles, variables et réglages OpenSSL gardent une incertitude lorsque les preuves de valeur ou de sélection manquent. La compatibilité des groupes d'écoute et des références effectives est testée sur les anciens JSON.
