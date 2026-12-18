# Robustesse Huawei V1

Les corrections ciblent les mécanismes qui ont causé des classifications erronées ou des preuves perdues. Le catalogue et les captures de régression demeurent les sources de la comparaison.

| Mesure | Avant | Après |
| --- | ---: | ---: |
| Directives cohérentes / 565 | 487 | 502 |
| Inconnues | 76 | 63 |
| Mal classées | 2 | 0 |
| Couples commande/vue extraits / 126 | 52 | 53 |
| Valeurs normalisées vérifiées indépendamment / 217 | 217 | 217 |
| Références natives non résolues en sonde conditionnelle / 20 | 3 | 0 |
| Sondes locales concordantes / 32 | 32 | 32 |
| Verdicts NOT_VERIFIABLE du workflow | 1 035 | 1 035 |
| Contrôles validés de bout en bout / 69 | 0 | 0 |

Les 85 groupes et 104 formes générées ont des témoins TTP. Le défaut de compilation concernait les motifs internes et la généralisation native des chiffres littéraux par TTP. Les tests incluent une mutation du motif STP qui fait réapparaître sa mauvaise capture et que la validation après extraction rejette.

Les nouveaux faits Syslog distinguent les instances, les ports et les canaux. Les lots VLAN et le mode partagé dans le corps d’une politique de trafic sont extraits sous les formes documentées. Les liaisons ACL et trafic contrôlent les enfants inconnus et les collisions. Le rapprochement des profils NTP et NETCONF rend les objets omis visibles et préserve la priorité d’un échec prouvé.

La qualification par dépendances vise les inconnues circonscrites au domaine racine `info-center`. Les contrôles liés au domaine restent indéterminés sur ces lignes. Les gardes globales continuent de s’appliquer aux autres cas. La restriction est volontaire tant que d’autres domaines ne disposent pas d’une preuve suffisante d’indépendance.

## Implantation

| Fichiers | Responsabilité |
| --- | --- |
| `routeur/huawei/v1_syntax.py`, `ttp_engine.py`, `parser.py`, `catalog.py`, `models.py` | Compilation TTP, domaines, vues, types et provenance |
| `routeur/huawei/normalize.py`, `v1_facts.py` | Identités, intervalles et conditions de résolution |
| `routeur/huawei/audit_v1/qualification.py`, `__init__.py`, `policy.py`, `rules.py` | Qualification, politiques, inventaires et agrégation |
| `routeur/tests/test_huawei_v1_robustness.py` | Témoins documentaires et génératifs, mutations et régressions structurelles |

La sélection finale compte 283 réussites. La suite existante retrouve les 10 échecs historiques et les 528 couples Cisco concordent. Les variantes et oracles encore nécessaires figurent dans [les limites](REMAINING_LIMITATIONS.md). Les mesures d’exactitude ne devront être étendues qu’avec des captures qualifiées et des politiques approuvées.
