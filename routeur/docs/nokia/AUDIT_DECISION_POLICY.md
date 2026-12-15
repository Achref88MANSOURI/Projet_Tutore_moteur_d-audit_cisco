# Politique de décision

En V1.3, le moteur qualifie les absences à partir du contrat de configuration complète. Les preuves d’origine et de règle sont conservées dans `resolution`, avec `YANG_DEFAULT` pour un défaut appliqué et `ABSENT_CONFIRMED` pour une obligation absente. Les analyses en revue distinguent `TECHNICAL_BLOCKER` et `EVIDENCE_UNQUALIFIED`.

L’agrégation donne priorité à une violation suffisante sur une cible valable. En l’absence de violation, une preuve indispensable non résolue entraîne une revue. Si toutes les cibles sont hors périmètre, le verdict global devient `NOT_APPLICABLE`. Pour une cible obligatoire absente ou une cardinalité insuffisante dans la configuration qualifiée, le verdict est `FAIL`. [Contrat V1.3](INPUT_CONTRACT_V1_3.md)

## Règles de preuve

`PASS` exige les preuves du sous-critère sur les cibles observées. Pour une condition existentielle telle qu’une destination de journalisation, un témoin configuré valide peut suffire. Pour deux destinations, la cardinalité porte sur les adresses IP canoniques. Une valeur configurée qualifiée qui viole un critère universel permet `FAIL`, sous réserve d’une ambiguïté sur ses dépendances.

Un voisin eBGP est inapplicable au sous-critère de source iBGP. Un voisin iBGP est inapplicable aux sous-critères eBGP. Si tous les voisins qualifiés sont hors périmètre, l’inapplicabilité devient globale. L’état administratif intervient dans les règles où il établit un périmètre de session.

Un diagnostic de structure, d’identité ou d’héritage bloque les contrôles dont les chemins sont concernés. Lorsque le diagnostic porte sur la racine, tous les contrôles peuvent être concernés. À l’intérieur d’une même famille de dépendances, le blocage reste prudent, par exemple une ambiguïté d’identité BGP dans l’inventaire des groupes. Le candidat initial reste visible en tant que `candidate_status`.

Les revues indiquent le motif, la preuve attendue, le périmètre du résolveur et les chemins effectivement observés. Une propriété absente ne produit pas de pointeur fictif. Les 42 règles conservent leur `stig_status = NOT_EVALUATED` pour la conformité STIG intégrale. [Qualification par contrôle](CONTROL_QUALIFICATION.csv)
