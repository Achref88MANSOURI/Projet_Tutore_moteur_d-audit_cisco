# V2.0.1 — origine et reproduction des écarts

**Référence locale** `3df5bee5139bf61752acec108f67b0f896d7b65f`. Le dépôt était propre à l’ouverture. Les lots initiaux ont été rejoués avant de modifier le moteur. Les attentes des [127 premiers témoins et des trois tests complémentaires NTP](NEW_TEST_CASES.json) ont été fixées avant leur passage sur le moteur de référence. Pour les trois ajouts, le moteur 2.0.0 a été relancé depuis une archive locale du même commit sous `tmp/v201_orig`. Les 127 résultats précédents ont été comparés ligne par ligne à cette reprise. Les deux inventaires, le profil et les attendus historiques ont été conservés. [Référence](BEFORE.json) · [Observations avant correction](REPRODUCED_DEFECTS.csv) · [Résultats corrigés](EXPECTED_VS_ACTUAL.csv).

## Lecture des résultats

Sur 130 témoins, 40 présentaient une différence de décision ou de diagnostic. Plusieurs témoins exposent la même cause. Une décision identique peut aussi cacher un défaut de traitement. Ainsi, la liste universelle isolée échouait initialement parce que sa syntaxe n’était pas reconnue. Le résultat attendu reste FAIL, désormais après comptage de toutes les routes. Les 37 différences entre noms natifs et sémantiques sont comptées séparément.

| Domaine | Écarts avant | Observation et cause vérifiée |
|---|---:|---|
| CP-24 | 11 | Le test de présence de permit ignorait l’ordre, les bornes de longueur, le masquage, la composition et l’ensemble des routes restantes. Quatre PASS contredisaient une attente FAIL et un autre PASS masquait un index dupliqué. |
| CP-23 | 2 | La liaison OSPF à une liste de préfixes n’était pas extraite. |
| CP-04 et CP-05 | 0 | L’algorithme défectueux était partagé. Les quatre témoins choisis conservent leur verdict, avec désormais une évaluation effective de la plage universelle. |
| DP-03 | 3 | L’obligation que chaque behavior soit deny rejetait des politiques mixtes efficaces. Une sélection universelle de classifier était confondue avec une ACL d’accès trop large. |
| MP-21 à 24 | 0 | L’accès au premier fait était fragile. La normalisation regroupait déjà les répétitions et signalait les contradictions. Aucun faux PASS par inversion d’ordre n’a été reproduit parmi les 32 témoins. |
| MP-25, 27, 35 et 38 | 10 | Trois comptes résiduels classés UNKNOWN malgré un service éteint, trois conflits de service classés UNKNOWN, deux activations IPv6 mal reconnues, une exposition IPv6 résiduelle et une désactivation du port NETCONF mal interprétées. |
| DP-04 | 5 | L’adresse IPv4 suffisait à inclure des interfaces sans usage ARP pertinent. |
| DP-16 | 0 | Le zéro de substitution existait dans le code. Les six verdicts restent identiques, car V2 exige déjà une paire explicite lorsque ce réglage est utilisé. Les observations conservent uniquement les bornes présentes. |
| MP-31 | 7 | Le moteur testait la structure d’une ACL sans vérifier l’adresse du pair et ignorait des permissions concurrentes. Il ne traitait pas correctement la forme nommée, la famille IPv6 et la permission de service de temps seule. |
| CP-06 et DP-09 | 2 | La portée DCN globale incluait LoopBack. La suppression du préfixe par défaut RA était ignorée même sans autre préfixe annoncé. |

## Contrôle supplémentaire de l’idempotence NTP

Dans une version intermédiaire du correctif MP-31, deux références identiques passaient le contrôle de cohérence puis provoquaient une ValueError lors de la déstructuration d’une liste supposée de taille un. Cela a été reproduit avec une référence nommée et une référence numérique. En V2.0.0, le premier cas était non reconnu et le second accordait à tort PASS à un pair hors du périmètre autorisé. Le troisième cas, deux identifiants concurrents, produisait déjà un diagnostic correct. La V2.0.1 compare une seule fois le contenu dont l’équivalence a été établie et conserve toutes les lignes de liaison. Les mutations réintroduisent la déstructuration et désactivent séparément le contrôle des contradictions.

## Revue transversale

- Les déclarations SSH équivalentes se réduisent à un état sourcé. Des listes concurrentes incompatibles donnent un diagnostic. Une capture d’état ne constitue pas un historique de saisie qui permettrait de retenir la dernière commande.
- Les modes administratifs et les dépendances de service sont examinés avant les protections. Un état contradictoire n’autorise pas une décision par défaut. La présence d’une ACL ou d’une interface source n’active aucun service à elle seule.
- Les traitements des ACL restent spécifiques aux consommateurs. Les filtres de routage portent sur des réseaux canoniques avec longueur. Les classifiers opèrent sur des adresses de paquets, et NTP sur les droits d’accès des sources.
- Les chaînes de comparaison des voisins BGP restent rattachées au processus et à la famille dans laquelle le pair est activé. Le témoin VPNv4 avec retrait unicast conserve N/A. Aucun défaut universel d’activation implicite n’a été ajouté sans preuve exacte de la combinaison produit, procédure et export.
- Le RP statique est rapproché des adresses IPv4 publiques du contexte courant. Une adresse identique dans une autre VPN ne suffit pas. Le témoin CP-12 était déjà correctement exclu. Le périmètre des pairs MSDP publics reste celui de V2.
- La priorité USM sur l’utilisateur local, les restrictions de confidentialité, l’héritage ND local puis global, le traitement système de Miss et la reprise après conflit DAD ont été revus et rejoués. Les essais existants n’ont pas démontré de nouvelle anomalie justifiant une modification de ces règles.
- Le contrôle d’une propriété globale ARP déclarée reste possible en l’absence de lien retenu. Le témoin négatif historique de plafond nul continue donc de produire FAIL. Cette entrée de laboratoire ne démontre pas qu’un routeur admettrait cette valeur.
- L’analyse de l’ordre des ACL et de leur composition est limitée aux signatures typées. Les marques opaques dans une définition consultée, les index ambigus et les combinaisons incompatibles sont des problèmes techniques. L’absence d’une définition obligatoire et une définition vide valablement identifiée échouent au profil.

## Signification des colonnes

Dans les résultats de laboratoire, `ERROR` signifie qu’il existe un diagnostic technique pour le contrôle et aucun verdict. Cette convention CSV ne fait pas partie des verdicts de production. `discrepancy` compare le résultat avant correction à l’attente. `correct` compare la V2.0.1 à cette même attente. Les diagnostics négatifs vérifiés sont détaillés dans [les résultats](EXPECTED_VS_ACTUAL.csv).
