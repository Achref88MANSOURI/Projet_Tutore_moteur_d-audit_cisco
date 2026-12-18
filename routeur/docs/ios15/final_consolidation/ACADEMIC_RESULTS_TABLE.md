# Tableau académique · huit variantes originales

Chaque tableau comporte 88 décisions. Les trois premières lignes viennent du CIS. Les huit suivantes sont des évaluations supplémentaires. Traités additionne PASS, FAIL et N/A.

## Avant · v1.0

|Contrôle|PASS|FAIL|N/A|Revue|Traités|
|---|---:|---:|---:|---:|---:|
|1.5.1 Désactivation de SNMP inutilisé|1|3|4|0|8|
|1.5.7 Destination des notifications SNMP, CIS|2|0|5|1|7|
|3.1.4 uRPF strict|3|3|1|1|7|
|1.2.4 ACL de gestion VTY|0|0|0|8|0|
|1.2.5 Application des ACL VTY|0|0|0|8|0|
|1.5.5 Restriction des communautés SNMP|4|0|1|3|5|
|1.5.6 ACL SNMP|2|0|1|5|3|
|1.5.7 Destinations approuvées, politique locale|2|0|5|1|7|
|1.5.8 Notifications exigées|2|0|5|1|7|
|3.2.1 Filtrage anti-usurpation, technique|0|0|3|5|3|
|3.2.2 ACL entrantes externes, technique|3|1|3|1|7|
|**Total**|19|7|28|34|54|

## Après · v1.1

|Contrôle|PASS|FAIL|N/A|Revue|Traités|
|---|---:|---:|---:|---:|---:|
|1.5.1 Désactivation de SNMP inutilisé|1|3|4|0|8|
|1.5.7 Destination des notifications SNMP, CIS|2|0|5|1|7|
|3.1.4 uRPF strict|3|3|1|1|7|
|1.2.4 ACL de gestion VTY|0|0|0|8|0|
|1.2.5 Application des ACL VTY|0|0|0|8|0|
|1.5.5 Restriction des communautés SNMP|4|0|1|3|5|
|1.5.6 ACL SNMP|2|0|1|5|3|
|1.5.7 Destinations approuvées, politique locale|2|0|5|1|7|
|1.5.8 Notifications exigées|2|0|5|1|7|
|3.2.1 Filtrage anti-usurpation, technique|0|3|3|2|6|
|3.2.2 ACL entrantes externes, technique|3|1|3|1|7|
|**Total**|19|10|28|31|57|

Trois revues techniques deviennent des écarts de filtrage. Les compteurs CIS ne changent pas. Le socle expérimental interdit les préfixes de la page 159, y compris en présence de trafic légitime à justifier localement.
