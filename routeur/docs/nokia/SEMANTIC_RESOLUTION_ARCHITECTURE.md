# Résolution sémantique Nokia V1.3

L’audit reçoit l’arbre JSON déjà masqué. `resolution.py` qualifie la lecture d’une propriété, conserve son origine et remonte les deux côtés d’une référence. La couche d’audit distingue les valeurs résolues, les absences confirmées, les ambiguïtés, les données invalides et l’inapplicabilité. `defaults.py` applique les valeurs officielles dans les contextes reconnus après les valeurs explicites et le niveau d’héritage pertinent.

Les preuves portent des pointeurs vers le document normalisé. Les valeurs héritées peuvent citer le modèle de groupe et son application ou le niveau protocolaire et la relation vers le groupe BGP. La qualification conserve son chemin de portée, sa règle, son origine, son motif et, lorsqu’elle est renseignée, sa référence Nokia. L’état des secrets est lu à partir du marqueur de masquage et de sa provenance normalisée.

`config_groups.py` résout les groupes applicables dans le périmètre qualifié. `bgp_resolution.py` traite les contrôles BGP sur un même ensemble de voisins et de références par instance. `protocol_resolution.py` résout les relations des autres protocoles. `audit_scope.py` indique les dépendances de chaque règle et rattache les anomalies aux règles concernées.

Le rapport ajoute l’hypothèse de complétude 25.7 aux champs de provenance du normalisé. Le contexte d’une campagne ou le nom d’un fichier ne renseigne pas la version effectivement déployée. Les modèles 25.7 guident les chemins qualifiés. [Contrat V1.3](INPUT_CONTRACT_V1_3.md)

Le rapport V1.3 expose les références, les défauts appliqués, les absences confirmées et les diagnostics qui subsistent après résolution. Le document normalisé conserve son schéma de provenance. Une absence ou un défaut ne crée aucun pointeur vers une feuille qui n’existe pas.
