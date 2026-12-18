# Résultats de validation — Cisco IOS XE 17

## 1. Traçabilité de la campagne

| Élément | Valeur |
|---|---|
| Exécution source | `RUN_20261202_035517_355608Z` |
| Commit HEAD déclaré | `262cbb0d2b19916a19ec6b63925fae091a2799e3` |
| État local déclaré | `repo_dirty: true` (modifications locales non enregistrées dans le commit) |
| Référence de préparation du corpus | `47abfe30c0771c45327570a7e15502becfa742d2` |
| Version du corpus | 2.0 |
| Référentiel | CIS IOS XE 17 v2.2.2 — L1 + L2 |
| Origine | Transcriptions et captures de laboratoire reconstituées |

Les résultats proviennent de l’exécution archivée ; le moteur n’a pas été réexécuté lors du conditionnement de ce dossier. Le HEAD seul ne suffit pas à reproduire exactement une exécution réalisée avec un arbre de travail modifié.

## 2. Méthodologie

La campagne importe une configuration `show running-config all`, exécute le parsing et la normalisation, puis produit un premier audit. Les captures complémentaires sont ensuite traitées pour qualifier les propriétés observées et réévaluer les contrôles concernés. Les assertions comparent les résultats obtenus aux attentes enregistrées dans le corpus. Les constats techniques des contrôles Manual sont distincts des verdicts CIS officiels.

## 3. Résultats globaux

| Scénario | Assertions réussies | Captures reconnues | Commandes pertinentes | Commandes projetées |
|---|---:|---:|---:|---:|
| [01_OSPF_Multi_Aires](01_OSPF_Multi_Aires/) | 34/34 | 13/13 | 74 | 74 |
| [02_Agence_Ecarts_Securite](02_Agence_Ecarts_Securite/) | 37/37 | 15/15 | 65 | 65 |
| [03_AAA_RADIUS_VRF](03_AAA_RADIUS_VRF/) | 34/34 | 13/13 | 90 | 90 |
| [04_VPN_IKEv2_Hub](04_VPN_IKEv2_Hub/) | 41/41 | 15/15 | 117 | 117 |
| [05_Dual_Stack_SNMPv3](05_Dual_Stack_SNMPv3/) | 34/34 | 16/16 | 79 | 79 |
| **Total** | **180/180** | **72/72** | **425** | **425** |

Les cinq documents normalisés sont identiques avant et après enrichissement (comparaison octet par octet). Parmi les 72 captures reconnues, 15 ont une complétude qualifiée `complete` et 57 `unknown`. Les diagnostics exportés ne signalent aucune famille de couverture incomplète ; ce résultat porte sur les commandes pertinentes recensées par le moteur, pas sur toute la CLI Cisco.

## 4. Verdicts CIS officiels

### Configuration seule

| Scénario | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
|---|---:|---:|---:|---:|
| 01_OSPF_Multi_Aires | 37 | 5 | 41 | 1 |
| 02_Agence_Ecarts_Securite | 8 | 35 | 40 | 1 |
| 03_AAA_RADIUS_VRF | 42 | 0 | 41 | 1 |
| 04_VPN_IKEv2_Hub | 37 | 5 | 41 | 1 |
| 05_Dual_Stack_SNMPv3 | 33 | 9 | 42 | 0 |
| **Total** | 157 | 54 | 205 | 4 |

### Audit enrichi

| Scénario | PASS | FAIL | NEEDS_REVIEW | NOT_APPLICABLE |
|---|---:|---:|---:|---:|
| 01_OSPF_Multi_Aires | 38 | 5 | 36 | 5 |
| 02_Agence_Ecarts_Securite | 9 | 37 | 37 | 1 |
| 03_AAA_RADIUS_VRF | 43 | 0 | 36 | 5 |
| 04_VPN_IKEv2_Hub | 38 | 5 | 36 | 5 |
| 05_Dual_Stack_SNMPv3 | 35 | 10 | 37 | 2 |
| **Total** | 163 | 57 | 182 | 18 |

Les captures complémentaires réduisent le nombre de `NEEDS_REVIEW` de 205 à 182, soit 23 résultats de moins. Parmi les 255 instances Automated, 238 sont conclusives (PASS, FAIL ou NOT_APPLICABLE), soit 93,33 %. Ce taux de résolution n’est pas un taux d’exactitude ni un score de conformité. Les 165 instances Manual restent officiellement en revue.

### Constats techniques structurés

| Statut | Nombre |
|---|---:|
| PASS | 33 |
| FAIL | 7 |
| NEEDS_REVIEW | 29 |
| NOT_APPLICABLE | 58 |

Les rapports finaux présentent le constat technique `NOT_APPLICABLE` en premier et le verdict CIS officiel `NEEDS_REVIEW` en second pour les 58 occurrences vérifiées. Les compteurs de synthèse restent ceux des verdicts officiels.

## 5. Assertions exécutées par scénario

Les tableaux ci-dessous reprennent les attentes et résultats enregistrés dans `checks.json` et `summary.json` de l’archive source, sans réexécution ni modification. Les intitulés originaux sont conservés pour faciliter la traçabilité.

### 01_OSPF_Multi_Aires — 34/34

| Vérification | Attendu | Obtenu | Résultat |
|---|---|---|---|
| Configured control count | `84` | `84` | OK |
| Enriched control count | `84` | `84` | OK |
| Manual control count | `33` | `33` | OK |
| Stable normalized document | `true` | `true` | OK |
| CIS 1.1.1 | `"PASS"` | `"PASS"` | OK |
| CIS 1.2.2 | `"PASS"` | `"PASS"` | OK |
| CIS 2.1.1.1.4 | `"PASS"` | `"PASS"` | OK |
| CIS 2.1.1.1.5 | `"PASS"` | `"PASS"` | OK |
| CIS 2.3.2 | `"PASS"` | `"PASS"` | OK |
| CIS 1.5.9 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.3 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.6 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 2.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.3 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.7 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.5.8 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| Manual official 3.3.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 3.3.2.1 | `"PASS"` | `"PASS"` | OK |
| Manual official 3.3.2.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 3.3.2.2 | `"PASS"` | `"PASS"` | OK |
| All supplied captures represented | `13` | `13` | OK |
| Qualified completeness show line | `"complete"` | `"complete"` | OK |
| Qualified completeness show snmp community | `"unknown"` | `"unknown"` | OK |
| Capture recognized show line | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line / tty_inventory | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show line | `17` | `17` | OK |
| Capture recognized show snmp community | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp community / snmp_agent_enabled | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show snmp community | `false` | `false` | OK |
| No fabricated field show snmp community | `true` | `true` | OK |
| Review reason 2.2.1 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |
| Review reason 1.5.2 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |
| Review reason 1.5.3 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |

### 02_Agence_Ecarts_Securite — 37/37

| Vérification | Attendu | Obtenu | Résultat |
|---|---|---|---|
| Configured control count | `84` | `84` | OK |
| Enriched control count | `84` | `84` | OK |
| Manual control count | `33` | `33` | OK |
| Stable normalized document | `true` | `true` | OK |
| CIS 1.1.1 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.2.2 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.2.7 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.2.8 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.2.9 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.5.2 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.5.3 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.1.1.1.4 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.1.1.1.5 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.1.4 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.2.3 | `"PASS"` | `"PASS"` | OK |
| CIS 1.2.6 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.7 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.8 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual official 1.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 1.2.1 | `"FAIL"` | `"FAIL"` | OK |
| Manual official 2.1.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 2.1.2 | `"FAIL"` | `"FAIL"` | OK |
| All supplied captures represented | `15` | `15` | OK |
| Qualified completeness show line | `"complete"` | `"complete"` | OK |
| Qualified completeness show line 1 | `"complete"` | `"complete"` | OK |
| Qualified completeness show snmp community | `"complete"` | `"complete"` | OK |
| Capture recognized show line | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line / tty_inventory | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show line | `18` | `18` | OK |
| Capture recognized show snmp | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp / snmp_agent_enabled | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show snmp | `true` | `true` | OK |
| Capture recognized show line 1 | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line 1 / idle_exec_seconds | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show line 1 | `0` | `0` | OK |
| Review reason 2.2.1 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |

### 03_AAA_RADIUS_VRF — 34/34

| Vérification | Attendu | Obtenu | Résultat |
|---|---|---|---|
| Configured control count | `84` | `84` | OK |
| Enriched control count | `84` | `84` | OK |
| Manual control count | `33` | `33` | OK |
| Stable normalized document | `true` | `true` | OK |
| CIS 1.1.1 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.2 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.6 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.7 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.8 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.9 | `"PASS"` | `"PASS"` | OK |
| CIS 1.1.10 | `"PASS"` | `"PASS"` | OK |
| CIS 2.1.1.1.4 | `"PASS"` | `"PASS"` | OK |
| CIS 1.2.3 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.6 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 2.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.3 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.7 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.5.8 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| Manual official 2.4.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 2.4.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| All supplied captures represented | `13` | `13` | OK |
| Qualified completeness show line | `"complete"` | `"complete"` | OK |
| Qualified completeness show snmp community | `"unknown"` | `"unknown"` | OK |
| Capture recognized show line | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line / tty_inventory | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show line | `17` | `17` | OK |
| Capture recognized show snmp community | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp community / snmp_agent_enabled | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show snmp community | `false` | `false` | OK |
| No fabricated field show snmp community | `true` | `true` | OK |
| Review reason 2.2.1 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |
| Review reason 1.5.2 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |
| Review reason 1.5.3 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |

### 04_VPN_IKEv2_Hub — 41/41

| Vérification | Attendu | Obtenu | Résultat |
|---|---|---|---|
| Configured control count | `84` | `84` | OK |
| Enriched control count | `84` | `84` | OK |
| Manual control count | `33` | `33` | OK |
| Stable normalized document | `true` | `true` | OK |
| CIS 1.1.1 | `"PASS"` | `"PASS"` | OK |
| CIS 1.2.2 | `"PASS"` | `"PASS"` | OK |
| CIS 2.1.1.1.4 | `"PASS"` | `"PASS"` | OK |
| CIS 2.1.1.1.5 | `"PASS"` | `"PASS"` | OK |
| CIS 1.5.9 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.3 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.6 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 2.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.3 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.7 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.5.8 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| Manual official 3.1.3 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 3.1.3 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual official 3.1.2 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 3.1.2 | `"PASS"` | `"PASS"` | OK |
| All supplied captures represented | `15` | `15` | OK |
| Qualified completeness show line | `"complete"` | `"complete"` | OK |
| Qualified completeness show snmp community | `"unknown"` | `"unknown"` | OK |
| Capture recognized show line | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line / tty_inventory | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show line | `17` | `17` | OK |
| Capture recognized show snmp community | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp community / snmp_agent_enabled | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show snmp community | `false` | `false` | OK |
| No fabricated field show snmp community | `true` | `true` | OK |
| Capture recognized show ip interface Tunnel41 | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show ip interface Tunnel41 / proxy_arp | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show ip interface Tunnel41 | `false` | `false` | OK |
| Capture recognized show ip interface Tunnel42 | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show ip interface Tunnel42 / proxy_arp | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show ip interface Tunnel42 | `false` | `false` | OK |
| Review reason 2.2.1 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |
| Review reason 1.5.2 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |
| Review reason 1.5.3 | `"INVENTORY_INCOMPLETE"` | `"INVENTORY_INCOMPLETE"` | OK |
| IKEv2 profiles with local and remote pre-share | `2` | `2` | OK |
| IKEv2 peers with both configured key directions | `2` | `2` | OK |

### 05_Dual_Stack_SNMPv3 — 34/34

| Vérification | Attendu | Obtenu | Résultat |
|---|---|---|---|
| Configured control count | `84` | `84` | OK |
| Enriched control count | `84` | `84` | OK |
| Manual control count | `33` | `33` | OK |
| Stable normalized document | `true` | `true` | OK |
| CIS 1.2.5 | `"PASS"` | `"PASS"` | OK |
| CIS 1.2.9 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.5.2 | `"PASS"` | `"PASS"` | OK |
| CIS 1.5.3 | `"PASS"` | `"PASS"` | OK |
| CIS 1.5.9 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.1.1.1.4 | `"FAIL"` | `"FAIL"` | OK |
| CIS 2.1.1.1.5 | `"FAIL"` | `"FAIL"` | OK |
| CIS 1.2.3 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 1.2.6 | `"NOT_APPLICABLE"` | `"NOT_APPLICABLE"` | OK |
| CIS 2.2.1 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.7 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.5.8 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| CIS 1.1.5 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual official 1.5.10 | `"NEEDS_REVIEW"` | `"NEEDS_REVIEW"` | OK |
| Manual technical 1.5.10 | `"FAIL"` | `"FAIL"` | OK |
| All supplied captures represented | `16` | `16` | OK |
| Qualified completeness show line | `"complete"` | `"complete"` | OK |
| Qualified completeness show snmp host | `"complete"` | `"complete"` | OK |
| Capture recognized show line | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show line / tty_inventory | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show line | `17` | `17` | OK |
| Capture recognized show snmp | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp / snmp_agent_enabled | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed value show snmp | `true` | `true` | OK |
| Capture recognized show snmp host | `"SUCCESS"` | `"SUCCESS"` | OK |
| Observed field show snmp host / hosts | `"OBSERVED"` | `"OBSERVED"` | OK |
| Observed row count show snmp host | `1` | `1` | OK |
| Expected observed row show snmp host | `true` | `true` | OK |
| Review reason 2.2.1 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |
| Review reason 1.1.5 | `"NORMATIVE_AMBIGUITY"` | `"NORMATIVE_AMBIGUITY"` | OK |

## 6. Vérifications lors de la préparation pour GitHub

- Intégrité CRC de l’archive source et empreintes SHA-256 de toutes les 77 entrées (5 configurations et 72 captures), comparées au manifeste original : aucune divergence.
- Concordance des 84 identifiants et verdicts finaux par scénario entre les JSON d’audit et les attributs des 84 fiches HTML : 420/420.
- Concordance des preuves opérationnelles séparées avec les preuves intégrées dans `audit.json`.
- Absence des sections HTML « Métadonnées techniques », « Recommandation » et « Comparaison après enrichissement » dans les rapports enrichis retenus (vérification des titres).
- Aucun changement des entrées, des données JSON ou du contenu HTML retenu : seul `report_enriched.html` est renommé `report.html`.
- Suppression des scripts autonomes, exports redondants et fichiers séparés de diagnostic, provenance et validation. Les assertions sont reprises dans ce document. Le JavaScript embarqué dans les rapports est conservé pour la navigation.

## 7. Limites

- Les scénarios sont synthétiques/reconstitués ; la compatibilité exhaustive des syntaxes et la conformité effective sur équipement réel ne sont pas démontrées.
- Les 180 assertions couvrent des critères ciblés (dont 25 identifiants de contrôles CIS Automated vérifiés par les assertions de verdict `CIS ...`), ainsi que les constats manuels, la structure et les preuves. Elles ne constituent pas 180 contrôles CIS distincts ni une vérification normative exhaustive des 420 verdicts.
- Les observations de laboratoire ne prouvent pas l’identité matérielle ni la fraîcheur des captures. La topologie, les politiques métier et la configuration des pairs ne sont pas connues.
- Le commit déclaré ne représente pas à lui seul toutes les modifications locales de cette exécution.
- Les valeurs d’authentification présentes dans les configurations sont déclarées de laboratoire ; leur absence de réutilisation sur des systèmes réels ne peut pas être confirmée à partir des fichiers seuls.

## Annexe — Empreintes des entrées originales

Les valeurs suivantes, issues du manifeste source et vérifiées lors du conditionnement, permettent de contrôler l’intégrité des entrées conservées.

| Fichier | SHA-256 |
|---|---|
| [01_OSPF_Multi_Aires/running-config-all.txt](01_OSPF_Multi_Aires/running-config-all.txt) | `a6265dd13f33f7cb232df7f57fc4584bd27e8ed91191fd75845eb353a17325df` |
| [01_OSPF_Multi_Aires/show/show_version.txt](01_OSPF_Multi_Aires/show/show_version.txt) | `878e8733b29706745a12c129dc548663230efcabf919e6dd208c340f1a2fc61a` |
| [01_OSPF_Multi_Aires/show/show_ip_ssh.txt](01_OSPF_Multi_Aires/show/show_ip_ssh.txt) | `81d06894c50a39b33925f6d2f8c4431ecc47596285484d5b8af326111bf4a0ba` |
| [01_OSPF_Multi_Aires/show/show_crypto_key_mypubkey_rsa.txt](01_OSPF_Multi_Aires/show/show_crypto_key_mypubkey_rsa.txt) | `9345869e5f6e80f150148edc94d258a3db5c97da0d03a27c4c3cf47cabd7f322` |
| [01_OSPF_Multi_Aires/show/show_ip_http_server_status.txt](01_OSPF_Multi_Aires/show/show_ip_http_server_status.txt) | `a13a3f31f4b4b598a9a3729404802dc2e29a9e7b309678b8fe969801eed30cfb` |
| [01_OSPF_Multi_Aires/show/show_ip_http_server_secure_status.txt](01_OSPF_Multi_Aires/show/show_ip_http_server_secure_status.txt) | `7dfd5e1a7531f2e3af47980900c223f2d8ff645936357a83ebeed96da6fe38f6` |
| [01_OSPF_Multi_Aires/show/show_logging.txt](01_OSPF_Multi_Aires/show/show_logging.txt) | `bd2abef33668a8820ece242465a3ac2212ebb50df20d821301b7c65889b9c57c` |
| [01_OSPF_Multi_Aires/show/show_cdp.txt](01_OSPF_Multi_Aires/show/show_cdp.txt) | `c42f5f21443f228dc6acb4e415fc2a3f3182eb5d889657862473ffcff6206113` |
| [01_OSPF_Multi_Aires/show/show_ntp_associations.txt](01_OSPF_Multi_Aires/show/show_ntp_associations.txt) | `2159cb1a4fa0edc41876f34e5b5cf672032745bde82225f4603d8fdb157b2b32` |
| [01_OSPF_Multi_Aires/show/show_ip_interface_brief.txt](01_OSPF_Multi_Aires/show/show_ip_interface_brief.txt) | `5fcd96f77a253b5d6b4713672e69f92695bb8395b6d192d5938b7bf535ec6d5e` |
| [01_OSPF_Multi_Aires/show/show_line_0.txt](01_OSPF_Multi_Aires/show/show_line_0.txt) | `19b4694154045ce9ed51b7775e6ecf3370472a3c3400df41116fc4f3d4b8e1a7` |
| [01_OSPF_Multi_Aires/show/show_snmp.txt](01_OSPF_Multi_Aires/show/show_snmp.txt) | `a9cba8582c74cdbe3d76c9e08d5c665d3823682cfbfbc01b579697ba661aede3` |
| [01_OSPF_Multi_Aires/show/show_line.txt](01_OSPF_Multi_Aires/show/show_line.txt) | `3a0dd88d6b8d3a85a1cb0eb63c4d4657bc9a6cbb43d14b44b75f2742d12d91e4` |
| [01_OSPF_Multi_Aires/show/show_snmp_community.txt](01_OSPF_Multi_Aires/show/show_snmp_community.txt) | `476a38aa823fa119f6f112437b1fa87f9c577475738be6a992509d63303135b5` |
| [02_Agence_Ecarts_Securite/running-config-all.txt](02_Agence_Ecarts_Securite/running-config-all.txt) | `aa1bb52b72865d6e23e1034018be8806f315fe48827781d86aba5fbea865e583` |
| [02_Agence_Ecarts_Securite/show/show_version.txt](02_Agence_Ecarts_Securite/show/show_version.txt) | `54f50cb98bfdf7cf2b8a5411553891a84b43cb52451c6ff0a8171225130bc8e4` |
| [02_Agence_Ecarts_Securite/show/show_ip_ssh.txt](02_Agence_Ecarts_Securite/show/show_ip_ssh.txt) | `2bf3ec1697f99c632f1f8fc62f649521311ad14a90e655f476e97461d9932040` |
| [02_Agence_Ecarts_Securite/show/show_crypto_key_mypubkey_rsa.txt](02_Agence_Ecarts_Securite/show/show_crypto_key_mypubkey_rsa.txt) | `e18052fbcb13b59620a16b24db78bfe2a9e2ad93a5c5320159b7a07ca0aa4779` |
| [02_Agence_Ecarts_Securite/show/show_ip_http_server_status.txt](02_Agence_Ecarts_Securite/show/show_ip_http_server_status.txt) | `77f69aa9d1de191bebc43bdc2e9cc3fbfe7b68a4f8c5ad5cc219822cb9aa4dd7` |
| [02_Agence_Ecarts_Securite/show/show_ip_http_server_secure_status.txt](02_Agence_Ecarts_Securite/show/show_ip_http_server_secure_status.txt) | `554064d9f57c108df65b94f6ca80f3ff4e4c2e81d80823e8d5943ed94dc9aecb` |
| [02_Agence_Ecarts_Securite/show/show_logging.txt](02_Agence_Ecarts_Securite/show/show_logging.txt) | `f214a05131acdef8c97e1c1edebd17610f2a9f8358a9d3a7101f7295573ce464` |
| [02_Agence_Ecarts_Securite/show/show_cdp.txt](02_Agence_Ecarts_Securite/show/show_cdp.txt) | `2fc7f6ec6f1b9d46bd9f5fd9d3506c9728150e4d6286e2b29601296bdc4d24fa` |
| [02_Agence_Ecarts_Securite/show/show_ntp_associations.txt](02_Agence_Ecarts_Securite/show/show_ntp_associations.txt) | `3973f32acf7e5a284e6a10c3612fd22ac7446423185b7b0d357c9a9cf40128d1` |
| [02_Agence_Ecarts_Securite/show/show_ip_interface_brief.txt](02_Agence_Ecarts_Securite/show/show_ip_interface_brief.txt) | `bfee2da23fa26f25a54931dcd25f7de97a551d9935c45656350c7071285f111f` |
| [02_Agence_Ecarts_Securite/show/show_line_0.txt](02_Agence_Ecarts_Securite/show/show_line_0.txt) | `ac046e688ee263a73d9e6e46d30427eb4aa01bc6436fb800e2453df751ae289b` |
| [02_Agence_Ecarts_Securite/show/show_snmp_community.txt](02_Agence_Ecarts_Securite/show/show_snmp_community.txt) | `06c240f889069a886d339ee4f837b617c67d8d7faa13d047889d979db8479a1c` |
| [02_Agence_Ecarts_Securite/show/show_ip_interface_GigabitEthernet0-0-0.txt](02_Agence_Ecarts_Securite/show/show_ip_interface_GigabitEthernet0-0-0.txt) | `e74b90a9a4aa45c2e6600b5993e3e4dc2808b9223e18bec548d98bd5e17f2566` |
| [02_Agence_Ecarts_Securite/show/show_line.txt](02_Agence_Ecarts_Securite/show/show_line.txt) | `0e5ccdd83e48d4bb1f819e5bc1283116c79cc488369fdd2c3d2ba1b4c935348f` |
| [02_Agence_Ecarts_Securite/show/show_snmp.txt](02_Agence_Ecarts_Securite/show/show_snmp.txt) | `5844a18de221c1295a99dd116dca8499f6f41ddf94cd4fa87185b70e5ff05d24` |
| [02_Agence_Ecarts_Securite/show/show_line_1.txt](02_Agence_Ecarts_Securite/show/show_line_1.txt) | `a27efe385a620e06725287d72cb30e131d92c6076e798d8b37e6bf7fd4a9338e` |
| [03_AAA_RADIUS_VRF/running-config-all.txt](03_AAA_RADIUS_VRF/running-config-all.txt) | `e5a64392f1870de1724d66a3ef0b63789d013a8b0da3ce7ed9b4fbee7b7898d8` |
| [03_AAA_RADIUS_VRF/show/show_version.txt](03_AAA_RADIUS_VRF/show/show_version.txt) | `510769ce717566303eee62bc1bcc04a00d0c8037bfb2aea17402545bc7400a8f` |
| [03_AAA_RADIUS_VRF/show/show_ip_ssh.txt](03_AAA_RADIUS_VRF/show/show_ip_ssh.txt) | `10a4a6dc1c2303e896a8a7df05563f5cfe84a31485be5a9e9d140a45731923e7` |
| [03_AAA_RADIUS_VRF/show/show_crypto_key_mypubkey_rsa.txt](03_AAA_RADIUS_VRF/show/show_crypto_key_mypubkey_rsa.txt) | `948e2ccc2bd58def08395bab1b2d1478a2054dff8207c344de2dae59bff52de7` |
| [03_AAA_RADIUS_VRF/show/show_ip_http_server_status.txt](03_AAA_RADIUS_VRF/show/show_ip_http_server_status.txt) | `a67ac241a4d632348cdacab10d7cd3311895a1eb27e186cbd620716ad25ee1e4` |
| [03_AAA_RADIUS_VRF/show/show_ip_http_server_secure_status.txt](03_AAA_RADIUS_VRF/show/show_ip_http_server_secure_status.txt) | `7680562931ae1c64c5837dd25f6673f51fa1ed5240a8432dac86e79984cd1fe3` |
| [03_AAA_RADIUS_VRF/show/show_logging.txt](03_AAA_RADIUS_VRF/show/show_logging.txt) | `8e4f3cc80898aa0b36216a77037a17d057d6aee3702730a7db286d674cc3afd3` |
| [03_AAA_RADIUS_VRF/show/show_cdp.txt](03_AAA_RADIUS_VRF/show/show_cdp.txt) | `cb12cca4f09b4264db5e7621ca016ac36a0930d97f3310da761d7edef0190f81` |
| [03_AAA_RADIUS_VRF/show/show_ntp_associations.txt](03_AAA_RADIUS_VRF/show/show_ntp_associations.txt) | `b9896e513621447bd89c5ba7fd40e25ba08d639e75a6ade713a30981450487fe` |
| [03_AAA_RADIUS_VRF/show/show_ip_interface_brief.txt](03_AAA_RADIUS_VRF/show/show_ip_interface_brief.txt) | `977abae382114a3df46670094a0b8e83586688e77ced2d0964f409dab776f57d` |
| [03_AAA_RADIUS_VRF/show/show_line_0.txt](03_AAA_RADIUS_VRF/show/show_line_0.txt) | `85912e4459c8ea533d890e63764b8b39223864efbfb935a45566344d33c00ae5` |
| [03_AAA_RADIUS_VRF/show/show_snmp.txt](03_AAA_RADIUS_VRF/show/show_snmp.txt) | `875d89a092d0b2382dea3273be16ff8e2e38abf95f28cfdf61036228ab20d3f4` |
| [03_AAA_RADIUS_VRF/show/show_line.txt](03_AAA_RADIUS_VRF/show/show_line.txt) | `108139cab1b230f40e17d51cc4c4952e0c2d63df65023c2512838465ce1e95d5` |
| [03_AAA_RADIUS_VRF/show/show_snmp_community.txt](03_AAA_RADIUS_VRF/show/show_snmp_community.txt) | `9133819e6aa355b705798a5594f9b65fe656f738b6c6d6c728dfacedc06716ef` |
| [04_VPN_IKEv2_Hub/running-config-all.txt](04_VPN_IKEv2_Hub/running-config-all.txt) | `31e79fa1585a69d3541bcbd8d77413cc8171e53b3a0f7bf078184ce4a5e2f836` |
| [04_VPN_IKEv2_Hub/show/show_version.txt](04_VPN_IKEv2_Hub/show/show_version.txt) | `49e4e0a3395e891cf5f37e5087dcdfb3242d2bf02ed7f8913f81f2a9b084d2d4` |
| [04_VPN_IKEv2_Hub/show/show_ip_ssh.txt](04_VPN_IKEv2_Hub/show/show_ip_ssh.txt) | `82355953531c8aa33b666f4b634be69c931dcc125deee6fde4c21ffbac5af494` |
| [04_VPN_IKEv2_Hub/show/show_crypto_key_mypubkey_rsa.txt](04_VPN_IKEv2_Hub/show/show_crypto_key_mypubkey_rsa.txt) | `4bbc397fa9f70fd35d6d65fb91c62dbc4fd16b9169dbf9e1536853d33f630096` |
| [04_VPN_IKEv2_Hub/show/show_ip_http_server_status.txt](04_VPN_IKEv2_Hub/show/show_ip_http_server_status.txt) | `2bd11700214316cef9ac9c04c0d6ca4eed8d52ce431b9f285cba1fb91e2accc9` |
| [04_VPN_IKEv2_Hub/show/show_ip_http_server_secure_status.txt](04_VPN_IKEv2_Hub/show/show_ip_http_server_secure_status.txt) | `897b8485303353994247419d3aa1decaf3eb9770e45c1ad3f9e6bbd5b75d8e0f` |
| [04_VPN_IKEv2_Hub/show/show_logging.txt](04_VPN_IKEv2_Hub/show/show_logging.txt) | `0552863d4df52d315a0cba72ee782ff1007be7ba2ad3d3b128cd82bfaf350ed6` |
| [04_VPN_IKEv2_Hub/show/show_cdp.txt](04_VPN_IKEv2_Hub/show/show_cdp.txt) | `79a201cd1020b9d144f5fddf5c0f03b9c4156e1b414648ae1d5db0080f4f1802` |
| [04_VPN_IKEv2_Hub/show/show_ntp_associations.txt](04_VPN_IKEv2_Hub/show/show_ntp_associations.txt) | `c5e36232407e394d136a0d4552fc96737054666eced7a00a30cc48d428e2675e` |
| [04_VPN_IKEv2_Hub/show/show_ip_interface_brief.txt](04_VPN_IKEv2_Hub/show/show_ip_interface_brief.txt) | `d53b96ed7b9c0e0971465165a5da07d9e6bcdbd9550c994e227f5977763e7871` |
| [04_VPN_IKEv2_Hub/show/show_line_0.txt](04_VPN_IKEv2_Hub/show/show_line_0.txt) | `8418d15da0cdb335a0bad0174af4ddf75d6fbd6812107f8c5c0a016208d7f900` |
| [04_VPN_IKEv2_Hub/show/show_snmp.txt](04_VPN_IKEv2_Hub/show/show_snmp.txt) | `ac50d1880c57995086063ed39c2446d42522f0d3df323bc0ba3ea739ed837a4d` |
| [04_VPN_IKEv2_Hub/show/show_line.txt](04_VPN_IKEv2_Hub/show/show_line.txt) | `ea827dadd1a6d4421434079f3fa8f36388a1605d39079266275605b109cd1f87` |
| [04_VPN_IKEv2_Hub/show/show_snmp_community.txt](04_VPN_IKEv2_Hub/show/show_snmp_community.txt) | `63b0180a23dca1f98dd6a472f87ab5d46ffaf89135b889783ffb84dd15dba3f3` |
| [04_VPN_IKEv2_Hub/show/show_ip_interface_Tunnel41.txt](04_VPN_IKEv2_Hub/show/show_ip_interface_Tunnel41.txt) | `86aad467971e50640d804b4f38d94fee6252b22bbd0a180959352d42ff1ae88e` |
| [04_VPN_IKEv2_Hub/show/show_ip_interface_Tunnel42.txt](04_VPN_IKEv2_Hub/show/show_ip_interface_Tunnel42.txt) | `ed7542bbdbd239bceea279d97f6f71769b2aed9b2a1af4e284fb28b82319ea07` |
| [05_Dual_Stack_SNMPv3/running-config-all.txt](05_Dual_Stack_SNMPv3/running-config-all.txt) | `5f549ae8b352ba9eb8802b2c544b226fafddae390ad31a0a2b2dfc2d7c863ac2` |
| [05_Dual_Stack_SNMPv3/show/show_version.txt](05_Dual_Stack_SNMPv3/show/show_version.txt) | `e625f43e99b7cfc2822b6df51c99c832acdd0a4a73097b09b52ab591cce821cf` |
| [05_Dual_Stack_SNMPv3/show/show_ip_ssh.txt](05_Dual_Stack_SNMPv3/show/show_ip_ssh.txt) | `536ed2451e3cb48c85372edb112cb6d8f89662b5226496e3b07b5ae9c9119017` |
| [05_Dual_Stack_SNMPv3/show/show_crypto_key_mypubkey_rsa.txt](05_Dual_Stack_SNMPv3/show/show_crypto_key_mypubkey_rsa.txt) | `2a5afbbaa24727b1dd31ed7f306c28e18b14c5f546bf5da1f388d58118db8845` |
| [05_Dual_Stack_SNMPv3/show/show_ip_http_server_status.txt](05_Dual_Stack_SNMPv3/show/show_ip_http_server_status.txt) | `7cd974163b9712981c15c879e2dc0763b35086eefca5c46ca39909f5e4f10096` |
| [05_Dual_Stack_SNMPv3/show/show_ip_http_server_secure_status.txt](05_Dual_Stack_SNMPv3/show/show_ip_http_server_secure_status.txt) | `66236f1fa054ce1f568509aa18681e9979f698e40009d2394912a0bb168fa6be` |
| [05_Dual_Stack_SNMPv3/show/show_logging.txt](05_Dual_Stack_SNMPv3/show/show_logging.txt) | `8793ec86e20df93008b0cf41eac1fc41ffb015f0b55809b7f86577ed494998fa` |
| [05_Dual_Stack_SNMPv3/show/show_cdp.txt](05_Dual_Stack_SNMPv3/show/show_cdp.txt) | `50769091271d345a7fe085f9039e947cfb8be73fbb70db9cd44853d19bd1094c` |
| [05_Dual_Stack_SNMPv3/show/show_ntp_associations.txt](05_Dual_Stack_SNMPv3/show/show_ntp_associations.txt) | `5f96d12a278898e6064da9ba23fdc6536b0a97be6ab473b1382238a06b9cbac4` |
| [05_Dual_Stack_SNMPv3/show/show_line_0.txt](05_Dual_Stack_SNMPv3/show/show_line_0.txt) | `6d186f863105f836bfbdfe87f532e6c06eca9c99b95f0bd51a365670e1d4d795` |
| [05_Dual_Stack_SNMPv3/show/show_snmp_group.txt](05_Dual_Stack_SNMPv3/show/show_snmp_group.txt) | `95a2c015dacc400ce119748c10ff175c416e03c0590c705465861909f5b06e02` |
| [05_Dual_Stack_SNMPv3/show/show_snmp_user.txt](05_Dual_Stack_SNMPv3/show/show_snmp_user.txt) | `6b142684522d6060af3415d09b0d6a8664646a19db883761b1a54c0c1703a925` |
| [05_Dual_Stack_SNMPv3/show/show_snmp_engineid.txt](05_Dual_Stack_SNMPv3/show/show_snmp_engineid.txt) | `7be0315e907ce4581a57fb0869a44152154258841537a5402a6680f49ecf3443` |
| [05_Dual_Stack_SNMPv3/show/show_snmp_community.txt](05_Dual_Stack_SNMPv3/show/show_snmp_community.txt) | `dc1d956dfbc22c96c051bac5ce23cdd3820aec7759b1fa56131bf921c0938e15` |
| [05_Dual_Stack_SNMPv3/show/show_line.txt](05_Dual_Stack_SNMPv3/show/show_line.txt) | `218c02149e7b0965c1cbfba03af596334ecbecc2e4359dce722523c0bb3e0b01` |
| [05_Dual_Stack_SNMPv3/show/show_snmp.txt](05_Dual_Stack_SNMPv3/show/show_snmp.txt) | `e7bcbc6fadeba6f8e3fa8a9a65224c674528c038e75bf132084338fed75b43eb` |
| [05_Dual_Stack_SNMPv3/show/show_snmp_host.txt](05_Dual_Stack_SNMPv3/show/show_snmp_host.txt) | `a108fcc8d454ce599aa315e6018ecbae0dadf55c63cd996b3ebc2b8e395f734c` |
