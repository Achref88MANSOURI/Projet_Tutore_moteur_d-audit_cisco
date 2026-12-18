# Limites résiduelles

- La matrice identifie les exigences dépendant du site, notamment les équipements autorisés, les exceptions approuvées, la topologie STP, les ports inutilisés, les seuils liés au dimensionnement et les actions pour les options IPv6 autres que RH0.
- Les contrôles de liaison concluent sur les objets et références couverts. L’effet des règles, les ACL nommées ou dynamiques, les ordres complexes et la conformité aux flux métier demandent une preuve distincte.
- La négociation, les clés effectivement partagées, la synchronisation NTP, la livraison Syslog et la validation d’une CA ne sont pas observables. Les variantes Syslog IPv6 et DNS et plusieurs formes NTP complexes demeurent hors sous-ensemble. Les chiffrements non documentés pour la cible restent explicitement indéterminés.
- La qualification repose sur la famille de commandes et les vues. Une directive inconnue voisine peut bloquer un contrôle indépendant au sein de la même famille. Les occurrences résiduelles et leurs liens sont disponibles dans la matrice des directives.
- Les captures de référence et d’acceptation sont synthétiques. Elles valident les scénarios ciblés. Une campagne sur des sorties intégrales d’équipements reste nécessaire pour valider la couverture du format réel.

Les motifs par objet sont disponibles dans [INDETERMINATE_OBJECTS.csv](INDETERMINATE_OBJECTS.csv), y compris lorsqu’un échec sur un autre objet l’emporte dans l’agrégation.
