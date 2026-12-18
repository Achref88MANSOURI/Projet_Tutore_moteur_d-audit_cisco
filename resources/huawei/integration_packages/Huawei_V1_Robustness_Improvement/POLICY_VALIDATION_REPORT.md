# Validation des politiques et de l’agrégation

Le profil demeure local et explicite. Le lecteur refuse documents mal formés, clés JSON dupliquées et constantes non JSON. Les validations ciblées couvrent paramètres requis, types et valeurs, paramètres numériques transmis sans conversion implicite et listes non vides. Le jeu de tests parcourt les 56 schémas CORE-B et leurs contraintes de type. Les seuils métier sont définis par la politique et le catalogue.

Les chemins NETCONF et serveurs NTP observés font l’objet d’un rapprochement par identité. Les configurations qui portent plusieurs destinations ne peuvent plus produire un PASS pour MP-30 à partir d’une seule ligne de profil. Les autres inventaires conditionnés par un rôle, comme les VTY du site et les interfaces devant filtrer, exigent toujours une définition de périmètre approuvée.

Les tests couvrent cible omise, cible dupliquée, exclusion approuvée et coexistence d’un échec indépendant avec une cible indéterminée. Les seize couples de verdicts sont vérifiés. L’ordre reste FAIL, NOT_VERIFIABLE, PASS, NOT_APPLICABLE. Un résultat vide demeure indéterminé.

Les 112 oracles locaux du corpus ne constituent pas des profils V1. Seules les 32 sondes locales déjà définies sont comparables sur une sélection d’objets, après rapprochement explicite. La validation d’acceptation des profils par objet et des 69 verdicts reste ouverte.
