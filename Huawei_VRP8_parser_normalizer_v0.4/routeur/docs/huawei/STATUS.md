# Checkpoint actif — Huawei v0.4 (migration TTP)

Architecture imposée par l'utilisateur : TTP pour l'extraction, Python pour la préparation structurelle, les contrôles de contexte, la normalisation, la résolution et la projection. Aucun fallback Python de reconnaissance des commandes.

160 signatures historiques (95 retenues dans le sous-ensemble documentaire, 65 candidates) transposées dans 11 fichiers `.ttp`, 166 lignes de motifs. Ce sont des comptes d'inventaire, pas des preuves de couverture de VRP ou de succès du moteur. Voir REVIEW_V04.md, TTP_MIGRATION_MANIFEST.json et TEST_RESULTS.txt. Les rapports v0.3 sont historiques et ne valident pas v0.4.

TTP non disponible dans l'environnement de fabrication (installation pip et téléchargement de roue échoués). Compilation Python et vérification statique des 160 groupes réussies ; test de dépendance absente réussi. Deux tests réels TTP échouent faute de dépendance. La suite fonctionnelle complète v0.4, les performances, la projection sur le vrai contrat et la non-régression restent à exécuter. Ne pas fusionner sans passer ces portes.

Limites héritées : catalogue non exhaustif, marqueur `~` non qualifié, héritage incomplet, qualification NE40E non établie, captures authentifiées include-default absentes. Les commandes candidates ne deviennent pas des faits qualifiés. Aucune nouvelle qualification documentaire Huawei dans cette migration.

Aucun fichier Cisco/Juniper, contrat partagé, UI ou audit modifié. Aucune écriture dans le dépôt utilisateur ni commit/push.
