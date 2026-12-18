# Matrice des causes

La campagne initiale comporte 21 cat?gories de causes ou limites. La reprise ne traite que les corrections justifi?es. Une forme devenue correctement inconnue peut appara?tre dans le groupe ANC du rejeu. Les r?f?rences ? des commandes auxiliaires d?crivent une limite du corpus technique et ne cr?ent aucun contr?le V1.

| Cause | Cat?gorie | Composants | Contr?les potentiels | D?cision |
| --- | --- | --- | --- | --- |
| ACL | REFERENCE_RESOLUTION | huawei/catalog.py:215; huawei/v1_facts.py:78 | CP-04 CP-05 CP-09 CP-17 CP-23 CP-24 CP-25 CP-26 CP-27 MP-25 MP-26 MP-31 | Restriction V1 maintenue. Contr?le renforc? des enfants opaques et r?gles dupliqu?es. |
| ADV | PARSING | templates/huawei_vrp8/advanced.ttp; huawei/v1_syntax.py | CP-11 CP-12 CP-14 CP-15 DP-03 | Restriction du vocabulaire. Formes restantes ? arbitrer avant toute promotion. |
| ARP_AUX | PARSING | templates/huawei_vrp8/ip_services.ttp | Contexte hors contr?le direct | Contexte auxiliaire. Qualification et extension diff?r?es. |
| CAND | NORMALIZATION | huawei/catalog.py; huawei/normalize.py | Contexte hors contr?le direct | D?clarations candidates conserv?es; l?identit? de politique de trafic est d?sormais qualifi?e dans R023. |
| DCN | APPLICABILITY | huawei/v1_syntax.py; huawei/audit_v1/rules.py | CP-06 | Retrait du corpus en attente de qualification exacte et de port?e. |
| GATE | INTEGRATION | huawei/audit_v1/__init__.py:117,186 | 69 fiches; d?tail dans le registre initial | Correction born?e. Localisation fond?e sur les d?pendances V1 du domaine journalisation. |
| LOG | PARSING | templates/huawei_vrp8/supervision.ttp; huawei/v1_syntax.py | MP-19 MP-20 | Extension partielle document?e. Options et identit? IPv4. Interface source distincte ? qualifier. |
| LOG_AUX | PARSING | templates/huawei_vrp8/supervision.ttp | Contexte hors contr?le direct | Contexte auxiliaire. Qualification et extension diff?r?es. |
| MIB_AUX | PARSING | templates/huawei_vrp8/supervision.ttp | Contexte hors contr?le direct | Contexte auxiliaire. Qualification et extension diff?r?es. |
| NTP_AUX | PARSING | templates/huawei_vrp8/supervision.ttp | Contexte hors contr?le direct | Contexte auxiliaire. Qualification et extension diff?r?es. |
| ORA | INPUT | test-huwei/*/expected_results; Huawei_Audit_Control_Catalog_V1 | 69 fiches; d?tail dans le registre initial | Pr?dicats locaux sans identifiants V1. Comparaisons conditionnelles maintenues distinctes. |
| OSPF_AUX | PARSING | templates/huawei_vrp8/routing.ttp | Contexte hors contr?le direct | Contexte auxiliaire. Qualification et extension diff?r?es. |
| PATH | REFERENCE_RESOLUTION | huawei/v1_facts.py:93; huawei/normalize.py; huawei/v1_syntax.py | DP-03 | Identit? simple et indicateur partag? dans son bloc qualifi?s. Mode explicite requis par DP-03. |
| PIM_AUX | PARSING | huawei/v1_syntax.py; templates/huawei_vrp8/ip_services.ttp | CP-12 | Contexte auxiliaire. Qualification et extension diff?r?es. |
| POL | POLICY | test-huwei/*/expected_results; huawei/audit_v1/policy.py | 56 fiches; d?tail dans le registre initial | Oracle local incompatible. Contr?les du profil et rapprochement exhaustif NTP/NETCONF renforc?s. |
| RA | PARSING | huawei/v1_syntax.py; templates/huawei_vrp8/interfaces.ttp | DP-09 | Variantes hors sous-ensemble courant conserv?es inconnues; m?canismes DAD s?par?s. |
| REX | PARSING | huawei/v1_syntax.py:117; huawei/ttp_engine.py; huawei/catalog.py:284 | CP-03 CP-06 CP-20 DP-03 DP-06 DP-18 DP-20 DP-21 DP-22 MP-04 MP-38 | D?faut corrig?. Variables TTP et validation des domaines. Typage d?fensif contre la mutation. |
| SRC | INPUT | test-huwei/*/README.md; parser.py; audit_v1/__init__.py | 69 fiches; d?tail dans le registre initial | Limite du corpus. Gardes maintenues; causes cumul?es. |
| SSH | PARSING | templates/huawei_vrp8/management.ttp | MP-38 | Variantes de service hors sous-ensemble courant. NETCONF conserve ses portes exactes. |
| STP_AUX | PARSING | huawei/v1_syntax.py; templates/huawei_vrp8/interfaces.ttp | Contexte hors contr?le direct | Activation globale et d?sactivation par interface reconnues s?par?ment. |
| VLAN | PARSING | templates/huawei_vrp8/interfaces.ttp; huawei/normalize.py | Contexte hors contr?le direct | Lot typ? en intervalles. R?solution test?e avec d?finition d?taill?e et collision. |
