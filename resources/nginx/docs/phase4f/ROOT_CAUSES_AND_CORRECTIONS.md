# État des corrections Phase 4F

Le HEAD initial est `c20bdee20e6fde6fdfacd4d6bfc07cb8d50f62f2` et le dépôt était propre.
La campagne de référence reproduit 810 traitements et les 32 400 verdicts annoncés.

## Journalisation 3.1

Dans `audit_log_formats`, une destination désactivée était écartée, puis une liste
vide était assimilée à un format indéterminé. Une route proxy dont tous les journaux
effectifs sont `off` ou `/dev/null` reçoit désormais FAIL statique, avec la provenance
de la directive effective. Les contextes sans route restent en revue en l'absence
de destination. Une surcharge locale réactivant un format complet est évaluée
indépendamment. Les tests de reproduction ont échoué avant correction et passent
ensuite. Le test HTTP du scénario faible attend un FAIL supplémentaire.

La procédure CIS 3.1 pages 73–74 exige un format détaillé et son utilisation par
access_log. Le contrôle 3.2 vérifie la disponibilité des logs et les exceptions
non critiques. Une route sans journal actif ne satisfait pas le premier critère,
mais la portée métier et les exceptions de 3.2 restent distinctes.

## Incertitude TLS au niveau location

`control_uncertain` omettait les groupes d'écoute pour les constats de location.
Une divergence de `ssl_reject_handshake` sur un port partagé pouvait aboutir à
un PASS HSTS. Le normaliseur marque la divergence dans le groupe et l'audit consulte
le groupe du serveur parent pour 4.1.8. Les déclarations originales sont conservées.

## Critère métier 5.1.1

Une ACL effective différente des réseaux approuvés produisait FAIL dans la politique
interne et REVIEW dans le verdict CIS, avec `approved_networks: not_verified`.
La procédure CIS page 124 demande de comparer les adresses aux réseaux documentés.
Une divergence démontrée sur une route produit désormais un critère violated et
un verdict FAIL, même si les autres routes sont non renseignées. Les politiques
internes indépendantes et les exceptions restent séparées.

## Travail restant

La révision exhaustive demandée des contrôles, du TLS upstream, des redirections,
de la matrice normative et des transitions n'est pas encore terminée. Les résultats
présentés ici ne constituent pas la validation finale de la mission 4F.
