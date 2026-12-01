# Politique des verdicts

`nginx_proxy.audit.policy.POLICIES` énumère les critères de clôture des quarante contrôles. Les constats portent un état de leur critère de configuration. `static_status` les agrège dans l'ordre violation prouvée, contexte indéterminé, conformité configurée, puis non-applicabilité. Un PASS configuré peut devenir NEEDS_REVIEW si un des critères de clôture manque. Le rapport ajoute `criteria` avec les états verified, violated, not_verified, indeterminate et not_applicable. Les preuves de configuration conservent identifiants, directives et sources.

PASS configuré et final sont possibles pour les délais 2.4.3–4, la structure des journaux 3.1, la redirection 4.1.1, la politique configurée TLS 4.1.5, HSTS 4.1.8, les tickets 4.1.11 et les tampons habituels 5.2.3, avec les conditions de qualification de la matrice. Les chemins de fichiers, la confiance PKI, l'installation, les permissions et le fonctionnement du serveur restent des preuves distinctes.

Avec un contexte métier, 2.4.1 peut comparer l'inventaire explicite à la liste approuvée. Le critère réseaux de 5.1.1 peut être fermé par des ACL compatibles sur toutes les routes. La criticité approuvée peut établir l'applicabilité de 3.2 sur une route. L'architecture de terminaison joue sur la portée TLS. Les autres comparaisons de politique sont affichées dans `business_policy`. Elles ne se substituent pas aux critères normatifs. Une exception active ne change aucun verdict.

Les contrats incomplets ou hors version cible, les références invalides et les dépendances non qualifiées restent des barrières. L'audit accepte seulement le contrat structuré et le contexte facultatif. Aucune importation de preuves opérationnelles ni décision probabiliste.
