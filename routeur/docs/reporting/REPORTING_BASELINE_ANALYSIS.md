# Diagnostic avant intervention · 17 décembre 2026

Le dépôt local fait foi. Les cinq dossiers de Demonstration_Cisco_IOS_XE17 contiennent une configuration, des sorties show, un document normalisé, un audit détaillé, des observations et le HTML autonome. Le relevé structurel porte sur 84 contrôles par cas.

| Scénario | PASS | FAIL | Revue | N/A | Captures |
|---|---:|---:|---:|---:|---:|
| OSPF | 38 | 5 | 36 | 5 | 13 |
| Agence | 9 | 37 | 37 | 1 | 15 |
| AAA | 43 | 0 | 36 | 5 | 13 |
| VPN | 38 | 5 | 36 | 5 | 15 |
| Dual Stack | 35 | 10 | 37 | 2 | 16 |

La recherche incluant les fichiers ignorés retrouve outputs/cis-html/ios15.html. Aucun jeu de six rapports HTML identifié LAB A à F. Les dossiers test/cases locaux portent sur XE05 à XE10.

| Parcours | Données utiles et écarts | Export initial |
|---|---|---|
| Cisco | AuditReport, portée, résultat technique distinct du verdict officiel, origines liées au document par cis_operation et audit/provenance. Le dashboard regroupe par objet, indexe les écarts, relie les captures et ouvre les détails à l’impression. | web/index.html génère le rapport détaillé. audit_export réduit coexiste avec audit détaillé. CLI simplifié. |
| Juniper | J13, J13.2, J14.2 et VMX J14, jusqu’à 178 décisions dont 30 manuelles. Les pointeurs /facts ne nomment pas les objets. Les mêmes faits reviennent entre contrôles. Les chemins sont reconstruits. | AuditReport et catalogue CIS partagés au dashboard, HTML CLI simplifié, observations optionnelles en ZIP. |
| Huawei | Dernier lot 20261215T144732_968277Z, 10 cas V2, 69 contrôles. UNKNOWN conserve son sens. Une erreur peut laisser un contrôle sans verdict. Explications répétées sur les VTY et résolutions sérialisées. | Le worker appelle le HTML CLI dans une iframe. Le lot contrôle les attributs HTML et extrait trois fichiers. |
| Nokia | Dernier lot 20261216_020534_084060, 13 cas V1.6. Les 63 prédicats incluent des politiques locales. Les origines YANG, motifs et preuves sont enfouis dans des blocs JSON. | Générateur Python commun HTTP et CLI, seconde présentation dans le dashboard. Le lot vérifie le manifest natif complet. |

Le modèle de lecture doit conserver l’applicabilité et l’exécution séparément, isoler le bilan académique Nokia, dédupliquer les preuves Junos et afficher les résultats Huawei par objet. Les contrats natifs restent la base des comparaisons et des scripts.
