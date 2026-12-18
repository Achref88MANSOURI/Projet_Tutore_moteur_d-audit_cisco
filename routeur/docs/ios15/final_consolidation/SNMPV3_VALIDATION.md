# Restrictions des principaux SNMPv3

La version 1.1 de la politique de sources 1.5.6 relie le groupe configuré, l'identité pseudonymisée de l'utilisateur, le moteur local et l'état de la ligne. Le résolveur vérifie les algorithmes et le niveau du groupe, les éventuelles observations de groupe, la complétude et les contradictions. Les champs d'identité sensibles restent hors du résultat supplémentaire. Les preuves utilisent des pointeurs et les identifiants de capture.

|Cas synthétique|Résultat voulu|Justification|
|---|---|---|
|v3_group|INCLUDED|L'utilisateur observé n'a explicitement aucune ACL et le groupe limite les sources.|
|v3_user|INCLUDED|Le groupe n'a pas de filtre et l'utilisateur est filtré.|
|v3_same|INCLUDED|Les deux références sont identiques.|
|v3_conflict|PRINCIPALS|Deux références différentes exigent une règle de composition qualifiée.|
|v3_missing|UNRESOLVED|La définition référencée manque.|
|v3_wide|EXCESS|Une permission dépasse le périmètre approuvé.|
|v3_unknown|PRINCIPALS|Aucune valeur d'ACL utilisateur observée.|

Des cas additionnels portent sur le moteur distant, le groupe manquant, l'inventaire partiel, l'agent arrêté avec objets persistants, le niveau et l'autorisation partielle. La configuration seule ne prouve pas que la liste des utilisateurs est exhaustive. Sur EDGE et DC réconcilié, show snmp user ne déclare pas explicitement l'état de l'ACL de l'utilisateur. Une omission ne veut pas dire « aucune ». Pour conclure, fournir la preuve du filtre individuel ou de son absence et le rattachement à un moteur local. Pour deux ACL distinctes, documenter la priorité sur l'image exacte. Une différence de niveau ne prouve pas une exposition effective.
