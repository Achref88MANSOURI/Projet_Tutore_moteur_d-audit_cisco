# Livraison Nokia SR OS 25.7 V1.5

**Statut `NOKIA_V1_5_PARTIAL`.** Le profil passe de 50 à 57 prédicats. Trois ajouts couvrent des sous-critères DISA sur les Route Targets, la synchronisation IGP/LDP et les bindings mesh VPLS. Quatre politiques locales couvrent les communautés SNMP legacy, leurs permissions, leurs sources et Syslog TLS. [Qualification](NEW_CONTROL_QUALIFICATION_V1_5.csv)

| Plan | V1.4 | V1.5 |
| --- | ---: | ---: |
| Management | 27 | 31 |
| Control | 17 | 19 |
| Data | 6 | 7 |
| **Total** | **50** | **57** |

49 exigences sur 132 disposent d’un sous-critère statique. La conformité DISA intégrale reste `NOT_EVALUATED`. Le registre comporte 70 éléments, avec les révisions et empreintes des 18 modules Nokia récupérés au commit `d9461f8eba7ccf270ecbb0ddeb07e456d4cbce72`. [Registre YANG](YANG_SCHEMA_REGISTER.json)

Le moteur distingue les collections invalides des collections vides, résout les clés composites et localise certains blocages sur l’objet réellement affecté. Les groupes prennent en charge la présence TACACS+ qualifiée. L’évaluateur CPM éprouve l’ordre des règles pour les fragments ICMP IPv4. [Analyse des causes](ROOT_CAUSE_ANALYSIS_V1_5.md)

Les 148 tests Nokia et les huit tests partagés ont réussi. Edge a validé l’import, les filtres et les quatre exports. Le script de lot conserve sa vérification dynamique du manifest. La campagne externe des 13 fichiers n’a pas été relancée. [Validation](VALIDATION_V1_5.md)

M02, M11, C01, C05 et D02 restent hors manifest avec les huit familles conditionnelles. Il reste notamment à résoudre les permissions VACM effectives, les policers DCP et QoS, les relations d’authentification de routage et les ensembles de paquets plus généraux. Les expressions VRF, les vues d’écriture USM et les variantes de topologie non prises en charge restent en revue dans les prédicats activés. [Matrice](NEW_CONTROL_QUALIFICATION_V1_5.csv) · [Limites](LIMITATIONS.md)
