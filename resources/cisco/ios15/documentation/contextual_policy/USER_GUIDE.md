# Guide d'utilisation

1. Depuis routeur, lancer `.\.venv\Scripts\python.exe webapp.py` en local. Dans le tableau de bord, sélectionner Cisco IOS 15 et importer la configuration UTF-8. Préciser si l'inventaire est complet. Analyser. Les décisions CIS sont disponibles indépendamment de l'extension.
2. Ouvrir **Compléter l'audit** puis **Politique de sécurité organisationnelle**. Classer le rôle et le risque séparément pour chaque interface. Confirmer uniquement si le périmètre est exhaustif. Une interface interne à haut risque peut relever de 3.1.4 sans être une frontière. Une réponse vide non confirmée ne déclare aucune absence.
3. Indiquer si SNMP et les notifications sont nécessaires. Fournir les listes connues. Une valeur illustrative n'est jamais préremplie.

|Champ|Exemple|Décision visée|
|---|---|---|
|Préfixes internes|203.0.113.0/24|3.2.1, sources supplémentaires à bloquer en entrée|
|Sources VTY|10.1.0.0/24|1.2.4 et 1.2.5, origines autorisées pour l'administration|
|Sources SNMP|10.1.0.20|1.5.5 et 1.5.6, supervision autorisée|
|Destinations|192.0.2.1|1.5.7, adresses de traps approuvées|
|Notifications|authentication, linkup|1.5.8, activation globale des catégories demandées|

Séparer par des espaces ou virgules. Saisir une IPv4 ou un réseau CIDR canonique pour les sources. La destination est une adresse IPv4 seule. Catégories acceptées, authentication, linkup, linkdown, coldstart et warmstart. Maximum 128 valeurs distinctes par liste. Une même adresse avec et sans /32 est un doublon. Les réseaux qui se chevauchent sont admis. Les exceptions, IPv6, DNS, ports et VRF ne sont pas des entrées du formulaire.

**Non fourni / Retirer** efface la déclaration. **Inconnu** conserve un inconnu explicite. **Partielle** déclare un sous-ensemble certain. **Complète** déclare la liste exhaustive. Vide complète interdit toute permission pour les trois listes d'autorisation, conserve le socle technique des préfixes à bloquer et signifie aucune catégorie requise pour les notifications. Corriger les réponses SNMP contradictoires avant actualisation.

4. Importer seulement les commandes show demandées et disponibles, avec leur invite et leur niveau de complétude. Une capture de version incohérente doit être remplacée ou retirée. Actualiser l'audit. Le snapshot relie les données à ce texte. Il ne garantit ni provenance de l'équipement ni fraîcheur.
5. Lire **Constats complémentaires**. PASS établit la propriété dans le périmètre affiché. FAIL indique un écart, avec témoin quand disponible. NEEDS_REVIEW distingue donnée manquante, conflit et limite technique. NOT_APPLICABLE requiert une absence qualifiée. Les motifs NAMED et PRINCIPALS appellent respectivement une qualification de plateforme et une vérification des principaux v3. Les références de preuve désignent des chemins du JSON normalisé et d'éventuels identifiants de capture. Une liste autorisée n'implique pas que ces sources ou destinations soient joignables.
6. Modifier ou retirer une liste puis actualiser. Décocher la section pour retrouver le comportement historique. Changer de fichier ou de constructeur efface le contexte. En cas d'erreur, corriger puis actualiser avant export. Conserver localement le rapport JSON, les preuves JSON, le HTML et le ZIP car ils contiennent les adresses déclarées. Les résultats supplémentaires sont exclus du score CIS.
