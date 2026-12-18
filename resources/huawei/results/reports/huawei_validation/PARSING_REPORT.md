# Prétraitement et parsing TTP

Les 784 lignes comprennent 565 directives, dénominateur des mesures. Les 565 associations fichier/ligne du corpus rejoignent le texte physique. Une pile indépendante de l’analyseur vérifie les vues, avec les séparateurs `#` et l’indentation de ces snapshots. Les 15 terminateurs sont reconnus. Le corpus ne contient ni écho de commande, ni en-tête logiciel, ni marqueur `~` ou `*`. La robustesse des variantes de capture reste hors de cette mesure.

| Résultat sur 565 directives | Nombre |
| --- | ---: |
| Signature et contexte cohérents dans le périmètre mesuré | 487 |
| Non reconnues | 76 |
| Reconnues sous une signature incorrecte | 2 |
| Extraction partielle démontrée | 0 |
| Écart de contexte par rapport à la pile indépendante | 0 |

Le taux de reconnaissance cohérente est de 86,2 % (487/565) selon les contrôles effectués. La vérification complète de la sémantique R023 de chaque ligne exige un export attesté. Les formes inconnues ne sont pas toutes des défauts du catalogue V1. Certaines appartiennent au contexte d’administration, comme les vues MIB, le proxy ARP, la redistribution OSPF, les canaux de logs et des paramètres NTP auxiliaires.

La mise en correspondance combine les signatures de la matrice d’intégration, une grammaire lexicale du catalogue et la vue effective pour les cas ambigus. Elle repère 53/126 couples (42,1 %), dont 52/126 (41,3 %) extraits. La différence est la variante de destination Syslog avec options. Cette mesure est une borne observée sur les formes associées, pas une validation de toutes les variantes d’un couple ni de la complétude du corpus. Les 126 lignes de détail sont dans `STATISTICS.json`.

## Défaut reproduit dans les groupes V1

- CFG-12:8. `ipv6 nd miss anti-attack rate-limit 100` produit `v1_nd_rate_global` avec `kind=miss`, alors que le groupe déclaré ne couvre que `na|ns|ra|rs`.
- CFG-14:17. `stp disable` produit `v1_stp_guard` avec `guard=disable`, alors que les deux valeurs du groupe représentent des protections STP.

L’inspection du motif réellement compilé pour `v1_stp_guard` montre `(?P<guard>(?:\S+))`. La restriction créée par `huawei/v1_syntax.py` n’apparaît donc pas dans la regex TTP active. Les deux lignes reproduisent le défaut de reconnaissance. L’impact sur les autres groupes avec énumération reste à mesurer par une campagne dédiée.

Le [registre détaillé](PARSING_GAPS.csv) conserve la vue, la ligne et la commande expurgée de chaque écart. Les rapports par fichier conservent les numéros et l’ascendance des déclarations.
