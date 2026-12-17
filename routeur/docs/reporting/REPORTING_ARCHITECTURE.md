# Architecture de restitution

Le producteur transmet le résultat public détaillé et la normalisation de la même transaction à [exports](../../reporting/__init__.py). La fonction construit un modèle unique avec [project](../../reporting/model.py), puis passe cet objet à [render](../../reporting/render.py). Le HTML est statique et contient directement les valeurs affichées. Le téléchargement JSON sérialise le même objet. Aucun endpoint ne reçoit une projection client pour décider d’un verdict.

| Point d’entrée | Traitement |
|---|---|
| CLI audit_cli.py | Sélection du générateur selon le benchmark. Écriture atomique du ZIP avec normalized.json, audit.json, report.json et report.html. Les observations Junos restent dans operational_evidence.json si disponibles. |
| POST /api/analyze | Les workers Nokia et Huawei fournissent les clés report et html. Junos ajoute ces clés après validation de la réponse publique dans webapp.analyze. Les contrôles de taille et les délais existants s’appliquent. |
| Dashboard | Junos conserve AuditReport, la provenance, la sélection de profil et les observations. Les exports utilisent la réponse de l’analyse courante. Les panneaux Huawei et Nokia affichent le document autonome en iframe isolée. Les boutons permettent les téléchargements séparés et le ZIP. |
| Campagnes | run_huawei_batch.py et run_nokia_batch.py extraient report.json en plus des membres historiques. Les scripts calculent toujours leurs statistiques sur audit.json. |
| Cisco | Les appels IOS et IOS XE utilisent le générateur historique du dashboard ou du CLI. Le format réduit audit_export et le ZIP historique suivent leur parcours existant. |

## Frontière de confiance

Les adaptateurs lisent les DTO publics. Pour Junos, la jointure vérifie le pointeur et la valeur du fait avant de reprendre les lignes et l’héritage. Seuls les champs publics des captures sont intégrés. Pour Huawei, les clés du parseur et les transformations sont retirées des preuves de déclaration. Pour Nokia, les chemins proviennent des vérifications. Les éventuels exemples de commandes font partie de la remédiation de référence.

Les textes, attributs et valeurs structurées sont échappés à la génération. Le JavaScript fixe de [navigation.js](../../reporting/navigation.js) est autorisé par son empreinte SHA-256 dans la CSP. Aucun texte de configuration n’entre dans son code. Les styles sont locaux. Les iframes autorisent scripts et impression avec origine isolée. La recherche et les filtres agissent sur le DOM. À l’impression, toutes les sections s’ouvrent et tous les contrôles sont visibles, puis la sélection précédente est restaurée.

## Compatibilité et taille

Les consommateurs stricts du ZIP doivent accepter le membre supplémentaire report.json pour les trois constructeurs. La limite HTTP historique de 12 Mio s’applique à la réponse complète. Le cumul du normalisé, de l’audit et de la restitution peut atteindre cette limite sur de grandes entrées. Le CLI reste utilisable hors du budget HTTP. Aucun contenu nécessaire n’est tronqué pour faire tenir une réponse.

La version 1.0.0 désigne la projection. Le catalogue et le moteur ont leurs propres versions. L’horodatage UTC est celui de la génération. Les exemples se lisent directement dans un navigateur hors ligne.
