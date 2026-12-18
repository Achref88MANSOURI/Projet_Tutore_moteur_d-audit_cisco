# ACL IPv4 et VTY

## Choix de représentation

|Approche|Exactitude et coût|Témoin et maintenance|
|---|---|---|
|Intervalles v1.0|Exacts pour la source contiguë. Le produit des bornes pour chaque champ et la décomposition d'une wildcard arbitraire peuvent exploser.|Témoin direct, coût faible dans le domaine actuel. Conservation intégrale pour le contrat historique.|
|Espace de paquets sous forme de cubes|Masques binaires exacts et soustraction par bit. Fragmentation exponentielle au pire, bornée explicitement.|Témoin concret par fixation des bits libres. Python standard, pas de bibliothèque supplémentaire.|
|BDD|Opérations booléennes exactes avec partage de sous-graphes. La taille dépend de l'ordre des variables.|Extraction d'un chemin satisfaisant possible. Gestion d'un graphe ou dépendance à qualifier.|
|SAT ou SMT|Encodage par vecteurs de bits. Complexité et durée difficiles à borner par requête.|Modèle satisfaisant exploitable. Coût de déploiement et d'explication supplémentaire.|

La version 1.1 emploie les cubes. Le masque M et la valeur V représentent les en-têtes x vérifiant x & M = V. Le domaine de 122 bits contient deux adresses, protocole, deux ports, type et code ICMP, indicateur ACK ou RST et fragment non initial. Les contraintes sont réunies seulement si leurs bits communs concordent.

Après chaque ACE, le domaine restant exclut tous ses matches, quel que soit le sens de la décision. La différence de A et B est la réunion disjointe des cubes classés par premier bit supplémentaire de B qui contredit A. Une ACE sans intersection avec le reste est masquée. Une règle ultérieure inconnue maintient la revue. Le refus implicite ne s'applique qu'à la fin d'une liste qualifiée non vide. La violation est une intersection pour les préfixes interdits et une différence pour les sources autorisées. Une liste d'autorisation partielle ne prouve pas l'excès.

## Périmètre et bornes

Le calcul couvre les masques discontinus, hôtes, préfixes, destinations spécifiques, ip, TCP, UDP, ICMPv4, OSPF, ports eq, neq, gt, lt et range, type et code ICMP, fragments et established. Le prédicat established indique un bit ACK ou RST, sans inférence de session. Sur un fragment non initial et une condition L4, la permission peut s'appliquer dès le match L3, tandis que le refus conditionnel est sauté. Les conditions de temps, dépendances dynamiques, IPv6 et options opaques restent à vérifier. Aucun mécanisme de dérogation implicite.

L'inventaire fournit les groupes réseau plats, hôtes et réseaux à masque IPv4 contigu, 64 membres maximum. Une redéfinition, une imbrication, une syntaxe non reconnue ou une absence empêche cette expansion. Le test de groupe relie inventaire et calcul sur une référence normalisée. Il ne qualifie pas toutes les formes CLI de groupes. Une séquence mixte, dupliquée ou non croissante n'est pas réordonnée arbitrairement.

Limites par comparaison de 256 ACE, 128 valeurs, 4096 cubes résiduels, 250000 unités de travail et une seconde avec vérification coopérative. La limite de cubes borne les listes intermédiaires, sans constituer une limite en octets du processus. Les cas TCP et UDP ont d'abord atteint LIMIT. Le découpage du préfixe par bits de poids fort a supprimé cette explosion dans les deux essais.

## Validation

Les 600 listes historiques restent évaluées par énumération de 32 adresses. Le nouveau test indépendant tire 120 listes sur 8 sources, 2 destinations, 2 protocoles et 4 ports. Il rejoue les 128 en-têtes par liste, les règles masquées et le témoin effectif. Les cinq opérateurs sont contrôlés sur les 65536 ports. Les plafonds sont abaissés uniquement dans les tests de dépassement. Les témoins des scénarios PRO sont vérifiés contre les ACE originales dans compare.py, sans appeler le résolveur. Ce sont des contre-exemples de filtrage statique. Certains champs libres sont fixés à zéro et n'établissent aucune accessibilité.

## VTY

Le résumé show line conserve uniquement une empreinte de la colonne entrante des VTY. Une capture de version non conflictuelle avec modèle et release, une numérotation relative complète et une correspondance exacte de toutes les associations IPv4 entrantes simples sont nécessaires pour exploiter une liste nommée. La preuve porte sur l'affichage observé. Une capture synthétique ne qualifie aucune image de production. Les huit scénarios conservent la revue en l'absence de cette preuve ou en présence d'un conflit. Les prédicats officiels de compatibilité restent conservateurs. Les cas de liaison, absence de référence, ambiguïté, retrait, homonymie IPv6, ordre et politique partielle sont répartis entre les tests de la version 1.1 et la série historique C.
