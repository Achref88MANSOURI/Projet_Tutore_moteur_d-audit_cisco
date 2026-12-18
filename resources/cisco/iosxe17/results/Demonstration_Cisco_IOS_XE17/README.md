# Démonstration — moteur d’audit Cisco IOS XE 17

Cette campagne illustre le parsing TTP, la normalisation `RouterContractV1` et l’audit CIS d’un équipement isolé, à partir de `show running-config all` et de captures `show` complémentaires facultatives.

**Référentiel :** CIS Cisco IOS XE 17.x Benchmark v2.2.2, Level 1 + Level 2 (84 contrôles : 51 Automated et 33 Manual).

**Origine des données :** configurations de laboratoire reconstituées et observations modélisées ; aucune capture d’un routeur physique. Les identifiants, mots de passe et clés présents dans les entrées sont destinés au laboratoire selon la documentation du corpus. Ne pas réutiliser ces valeurs ni publier de secrets réels.

## Scénarios disponibles

| Scénario | Plateforme | IOS XE | Captures | Rapport final |
|---|---|---|---:|---|
| [Routeur de distribution OSPF multi-aires](#01-ospf-multi-aires) | C8000V | 17.12.04 | 13 | [HTML](01_OSPF_Multi_Aires/report.html) |
| [Agence double WAN — écarts de sécurité volontaires](#02-agence-ecarts-securite) | ISR4431/K9 | 17.09.04a | 15 | [HTML](02_Agence_Ecarts_Securite/report.html) |
| [Administration centralisée et accounting séparés](#03-aaa-radius-vrf) | C8300 | 17.09.04a | 13 | [HTML](03_AAA_RADIUS_VRF/report.html) |
| [Hub VPN IPsec — deux sites distants](#04-vpn-ikev2-hub) | C8000V | 17.12.04 | 15 | [HTML](04_VPN_IKEv2_Hub/report.html) |
| [Supervision dual-stack — politique mixte](#05-dual-stack-snmpv3) | C8000V | 17.12.04 | 16 | [HTML](05_Dual_Stack_SNMPv3/report.html) |

<a id="01-ospf-multi-aires"></a>
## 01_OSPF_Multi_Aires

**Routeur de distribution OSPF multi-aires** — `R-OSPF-AREA-BORDER-11` (C8000V, IOS XE 17.12.04).

C8000V — liaison entre le backbone et une aire de distribution ; administration durcie et redondance NTP.

- OSPF 211, aires 0 et 20 ; GigabitEthernet1 et 2 non passives avec authentification MD5, LAN et Loopback7 passifs.
- AAA locale, SSH v2, timeout 30 s et 2 tentatives ; ACL ADMIN-11 appliquée aux VTY.
- Syslog distant et deux associations NTP authentifiées ; HTTP/HTTPS et agent SNMP désactivés.

**Entrées :** [configuration](01_OSPF_Multi_Aires/running-config-all.txt) · [captures show](01_OSPF_Multi_Aires/show/).

**Résultats finaux :** [rapport HTML](01_OSPF_Multi_Aires/report.html) · [JSON normalisé](01_OSPF_Multi_Aires/normalized.json) · [audit JSON](01_OSPF_Multi_Aires/audit.json) · [preuves opérationnelles](01_OSPF_Multi_Aires/operational_evidence.json).

**Limites spécifiques :** Les adjacences OSPF et la correspondance des clés distantes ne sont pas démontrées. Le MD5 est ici un mécanisme historique vérifié, pas une recommandation cryptographique générale.

<a id="02-agence-ecarts-securite"></a>
## 02_Agence_Ecarts_Securite

**Agence double WAN — écarts de sécurité volontaires** — `XE17-LAB-08` (ISR4431/K9, IOS XE 17.09.04a).

ISR4431/K9 — deux accès WAN, route statique flottante et DHCP local pour le réseau bureautique.

- Route primaire via 192.0.2.34 et route flottante via 198.51.100.34 (distance 200).
- DHCP OFFICE sur 10.18.8.0/24, adresses réservées .1 à .30.
- AAA désactivé, Telnet et SSH autorisés, délais EXEC nuls, timeout SSH 90 s et 5 tentatives.
- HTTP actif avec authentification enable, 8 connexions, communautés SNMP public RW et private RO ; CDP actif, Proxy ARP actif sur deux interfaces.

**Entrées :** [configuration](02_Agence_Ecarts_Securite/running-config-all.txt) · [captures show](02_Agence_Ecarts_Securite/show/).

**Résultats finaux :** [rapport HTML](02_Agence_Ecarts_Securite/report.html) · [JSON normalisé](02_Agence_Ecarts_Securite/normalized.json) · [audit JSON](02_Agence_Ecarts_Securite/audit.json) · [preuves opérationnelles](02_Agence_Ecarts_Securite/operational_evidence.json).

**Limites spécifiques :** Ne jamais déployer cette configuration hors laboratoire. La route flottante ne prouve pas un basculement réel ; le DHCP peut être légitime. Les mots de passe sont fictifs et volontairement faibles.

<a id="03-aaa-radius-vrf"></a>
## 03_AAA_RADIUS_VRF

**Administration centralisée et accounting séparés** — `R-AAA-DUAL-VRF-12` (C8300, IOS XE 17.09.04a).

C8300 — réseau de gestion séparant le trafic d’authentification et la journalisation AAA.

- VRF OPS : GigabitEthernet0/0/1, serveur OPS-RAD 172.23.12.10, groupe OPERATORS.
- VRF SECLOG : GigabitEthernet0/0/2, serveur LOG-RAD 172.24.12.10, groupe ACCOUNTING.
- Authentification login RADIUS avec secours local ; accounting commands 15, connection, exec, network et system.
- SSH v2, timeout 60 s et 3 tentatives ; Syslog/NTP via Loopback7 ; HTTP/HTTPS et SNMP désactivés.

**Entrées :** [configuration](03_AAA_RADIUS_VRF/running-config-all.txt) · [captures show](03_AAA_RADIUS_VRF/show/).

**Résultats finaux :** [rapport HTML](03_AAA_RADIUS_VRF/report.html) · [JSON normalisé](03_AAA_RADIUS_VRF/normalized.json) · [audit JSON](03_AAA_RADIUS_VRF/audit.json) · [preuves opérationnelles](03_AAA_RADIUS_VRF/operational_evidence.json).

**Limites spécifiques :** La présence des VRF, des groupes et des serveurs ne prouve ni l’authentification distante ni la livraison de l’accounting. Le NTP de ce cas est global, pas dans une VRF.

<a id="04-vpn-ikev2-hub"></a>
## 04_VPN_IKEv2_Hub

**Hub VPN IPsec — deux sites distants** — `R-IKEV2-DUAL-SPOKE-13` (C8000V, IOS XE 17.12.04).

C8000V — hub à deux VTI statiques, avec un keyring partagé et deux profils IKEv2.

- Proposition HUB-PROP : AES-CBC-256, SHA-256, PRF SHA-256 et DH14 ; politique HUB-POL.
- Keyring HUB-KEYRING : deux peers 203.0.113.83 et .84 ; PSK locales et distantes distinctes.
- Deux profils IKEv2 avec authentification locale et distante pre-share ; deux profils IPsec, transform-set HUB-TS et PFS group14.
- Tunnel41 et Tunnel42 vers les deux sites ; routes statiques vers les LAN distants. SSH v2, timeout 55 s.

**Entrées :** [configuration](04_VPN_IKEv2_Hub/running-config-all.txt) · [captures show](04_VPN_IKEv2_Hub/show/).

**Résultats finaux :** [rapport HTML](04_VPN_IKEv2_Hub/report.html) · [JSON normalisé](04_VPN_IKEv2_Hub/normalized.json) · [audit JSON](04_VPN_IKEv2_Hub/audit.json) · [preuves opérationnelles](04_VPN_IKEv2_Hub/operational_evidence.json).

**Limites spécifiques :** Vérifier dans le JSON les méthodes local_authentication et remote_authentication et les credentials des deux peers (présence/direction seulement). Aucune SA IKE/IPsec, négociation ou connectivité de bout en bout n’est prouvée ; les états de tunnel sont simulés.

<a id="05-dual-stack-snmpv3"></a>
## 05_Dual_Stack_SNMPv3

**Supervision dual-stack — politique mixte** — `R-DUAL-STACK-MONITOR-14` (C8000V, IOS XE 17.12.04).

C8000V — routeur IPv4/IPv6 avec administration HTTPS, filtrage VTY et supervision SNMP.

- ACL IPv4 ADMIN-14 et IPv6 V6-ADMIN-14 associées aux deux plages VTY ; routage IPv6 et route par défaut.
- HTTPS actif, authentification locale, limite de 4 connexions ; SSH v2, timeout 75 s et 4 tentatives.
- Communauté RO non standard ; groupe SECURE14 v3 priv et groupe LEGACY14 v3 auth sans confidentialité.
- Inventaires SNMP reconstitués : utilisateur SHA/AES128 et utilisateur SHA sans chiffrement ; engine ID et communauté associés.

**Entrées :** [configuration](05_Dual_Stack_SNMPv3/running-config-all.txt) · [captures show](05_Dual_Stack_SNMPv3/show/).

**Résultats finaux :** [rapport HTML](05_Dual_Stack_SNMPv3/report.html) · [JSON normalisé](05_Dual_Stack_SNMPv3/normalized.json) · [audit JSON](05_Dual_Stack_SNMPv3/audit.json) · [preuves opérationnelles](05_Dual_Stack_SNMPv3/operational_evidence.json).

**Limites spécifiques :** Le verdict IPv4 ne démontre pas à lui seul l’effectivité du filtrage IPv6. Les inventaires SNMP sont complets uniquement dans le scénario reconstitué ; aucun accès réseau réel n’est vérifié.

## Organisation du dossier

Chaque scénario conserve les entrées originales (`running-config-all.txt`, `show/`) et quatre exports finaux (`report.html`, `normalized.json`, `audit.json`, `operational_evidence.json`). Le rapport HTML est autonome : le télécharger et l’ouvrir dans un navigateur pour profiter des filtres et de la navigation. GitHub n’exécute pas le rapport directement.

Les résultats de la campagne, la méthodologie, les assertions et les limites sont décrits dans [TESTS.md](TESTS.md). Les résultats archivés ne constituent ni une certification CIS ni une validation sur matériel réel.
