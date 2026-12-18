# Expériences contrôlées

Le protocole fait varier les nouveaux champs à texte et captures constants, puis modifie délibérément des propriétés de configuration dans les tests techniques. Les exemples métier originaux n'ont pas été réécrits. Les textes dérivés isolent des ACL numérotées et des règles simples qui permettent les deux conclusions. L'oracle de politique a été fixé avant les prédicats. Le témoin CIS est l'exécution historique à politiques omises. Les motifs et statuts historiques ne servent pas à déterminer les attentes de politique.

Les 95 requêtes A à G génèrent 128 vérifications ciblées. PRO04 fournit deux vérifications supplémentaires D12 et E12, sur la même transaction. Les 130 lignes de la matrice correspondent à 32 empreintes de texte distinctes. Les 7 lignes de rejet et 2 témoins sans extension sont des assertions de transport. Les colonnes d'identité de résultat y sont sans objet. Les 121 autres lignes concernent des décisions supplémentaires, toutes conformes aux attentes. Aucun faux PASS, faux FAIL ou faux N/A dans cet échantillon.

|Contrôle|Vérifications|Décisions|PASS|FAIL|Revue|N/A|Rejet|Historique|
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1.2.4 | 22 | 20 | 6 | 4 | 10 | 0 | 1 | 1 |
| 1.2.5 | 22 | 20 | 6 | 4 | 10 | 0 | 1 | 1 |
| 1.5.5 | 12 | 12 | 3 | 3 | 5 | 1 | 0 | 0 |
| 1.5.6 | 12 | 12 | 3 | 3 | 5 | 1 | 0 | 0 |
| 1.5.7 | 13 | 13 | 4 | 3 | 5 | 1 | 0 | 0 |
| 1.5.8 | 15 | 13 | 2 | 4 | 5 | 2 | 2 | 0 |
| 3.2.1 | 19 | 17 | 6 | 5 | 5 | 1 | 2 | 0 |
| 3.2.2 | 15 | 14 | 1 | 3 | 7 | 3 | 1 | 0 |

Les conclusions PASS ou FAIL sont au nombre de 15 pour les deux constats techniques et 45 pour les six politiques organisationnelles. Les N/A restent distincts. Ces nombres concernent les occurrences ciblées par l'oracle. Le moteur renvoie huit décisions par requête activée. Les totaux complets de chaque campagne, y compris répétitions et contrôles non ciblés, figurent dans acceptance.json sous metrics.all_results. Aucune de ces populations ne modifie les dénominateurs du CIS.

## Six comparaisons causales

|Paire|Variantes|Transitions supplémentaires|Verdicts officiels modifiés|
|---|---|---|---|
| H01 | A01 / A02 | 3.2.2 PASS → NOT_APPLICABLE, 3.2.1 PASS → NOT_APPLICABLE | CIS-3.1.4 |
| H02 | B01 / B02 | 3.2.1 PASS → FAIL | inchangé |
| H03 | C01 / C02 | 1.2.4 PASS → FAIL, 1.2.5 PASS → FAIL | inchangé |
| H04 | D01 / D02 | 1.5.5 PASS → FAIL, 1.5.6 PASS → FAIL | inchangé |
| H05 | E01 / E02 | 1.5.7 PASS → FAIL | inchangé |
| H06 | F01 / F02 | 1.5.8 PASS → FAIL | inchangé |

Les cinq paires à politique seule produisent 7 transitions de statut et conservent les 90 couples officiels à chaque comparaison. H01 modifie le rôle historique et agit sur 3.1.4. Le témoin A09 donne un FAIL uRPF avec un besoin frontalier encore actif. Les détails, empreintes et chemins sont dans CONTEXT_VARIANTS_MATRIX.csv et transitions.json. Les entrées et réponses complètes permettent de relire contexte, preuves et besoins des deux côtés.

Dans le navigateur, PRO01 entraîne 3 transitions supplémentaires à configuration et observations constantes. Une destination configurée peut avoir un PASS officiel et un FAIL organisationnel. Sur PRO04, seul show_outputs change entre UI05-stale et UI05-fixed. On observe 4 changements de statut, avec rétablissement des décisions prouvables. Les motifs des autres revues sont réévalués. PRO05 combine remédiation et évolution du contexte. Cette dernière comparaison n'est pas attribuée au seul contexte.

## Robustesse et mutations

Les 22 contrôles supplémentaires couvrent 17 rejets, deux LAB et trois situations historiques T11, T24 et T25. Les refus couvrent types, format réseau, doublons, dépassement, IPv6, port, DNS, champ ou version hors contrat, null global, quatre plateformes, snapshot, données de résultat client et commande non recevable. L'agent contradictoire reste bloqué et la capture invalide ne justifie aucun résultat positif. D12 et E12 vérifient la version périmée. Les notifications non prises en charge et les deux exceptions B11 et B12 sont refusées explicitement.

Les treize mutations sont observées sur le contrôle ciblé avec transition de statut conforme à l'oracle. Aucune mutation manquée, équivalente ou exclue dans cette série. La liste complète est dans receipt-api/cases/mutations.json. Certaines variantes de masquage modifient plusieurs lignes de l'ACL. Leur interprétation porte sur la priorité effective. Les comparaisons de contexte seul sont réservées à H et aux paires navigateur identifiées plus haut.
