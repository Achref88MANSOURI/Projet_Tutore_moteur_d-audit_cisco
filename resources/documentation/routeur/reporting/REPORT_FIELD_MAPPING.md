# Correspondance des champs

[Schéma JSON 2020-12](REPORT_JSON_CONTRACT.schema.json) · [Adaptateurs](../../reporting/model.py)

| Champ de restitution | Origine et interprétation |
|---|---|
| metadata | Constructeur, OS, profil, mode, source et version du moteur. Nom extrait de l’identité publique. Version Junos issue du fichier déclarée, version Huawei observée dans parsed.observed_release, versions Nokia cible, supposée et observée distinctes. Les valeurs absentes ou nulles restent indisponibles. |
| benchmark | Identifiant et nom du profil. Les sources DISA fournissent les dénominateurs Nokia. |
| scope.total | Taille du profil sélectionné. Huawei inclut les contrôles examinés restés sans verdict. scope.execution conserve les compteurs d’exécution transmis. |
| summary.counts | Verdicts natifs du périmètre. summary.without_verdict compte les contrôles sans décision. Les erreurs peuvent aussi concerner un contrôle avec une décision indépendante. |
| summary.compliance | Numérateur PASS et dénominateur PASS + FAIL. Zéro au dénominateur donne « Indéterminé ». |
| summary.coverage | Junos mesure la sélection du profil sur les 178 recommandations. Huawei V2 conserve les verdicts conclusifs sur les contrôles examinés. Nokia compte 50 sous-critères retenus sur 132 exigences DISA. Chaque base est indiquée dans coverage_basis. |
| families, sources | Compteurs des décisions par famille. Nokia présente aussi la ventilation par origine normative. |
| findings | check_id, title, status, applicability et, selon disponibilité, execution_status, severity, reason, objets, preuves, références et remédiation. review_categories est une aide de lecture. Le statut natif fait foi. |
| diagnostics, limitations | Incidents techniques, réserves sur la qualification des faits, restrictions et hypothèses, séparés des verdicts. Les diagnostics apparentés sont regroupés dans le HTML. |

## Juniper

Le premier composant de l’identifiant CIS indique la famille selon le catalogue du dashboard. Le catalogue local apporte les conditions attendues, le type Manual ou Automated, les références et limites. Le champ severity reprend la valeur du moteur. La classification d’exécution reste indépendante du verdict. Les contrôles hors profil apparaissent dans scope.excluded.

Les pointeurs de findings[].evidence ciblent le registre evidence en racine. Chaque chemin est reconstruit à partir de la liste de composants du fait public. Les lignes, l’activité, la provenance et le groupe hérité restent associés au fait. Les identifiants opérationnels renvoient aux observations publiques de la même opération. L’avertissement sur la cryptographie historique accompagne le bilan.

## Huawei

Les préfixes MP, CP, DP distinguent les trois plans V2. Les profils historiques conservent security_plane et NOT_VERIFIABLE. La projection conserve requirement sous criterion, aggregation_logic et les objets avec observed, expected, lines, origin, resolution et missing_external. Les objets ayant la même comparaison, le même statut et les mêmes motifs partagent une ligne. Les détails individuels conservent les lignes et résolutions. Les plages VTY nécessitent une suite contiguë. Les preuves de déclaration conservent pointeur, ligne, origine, valeur résolue et lien vers le fait. Les identifiants de syntaxe restent dans audit.json.

## Nokia

Dans la V1.6, scope.native_total vaut 63. Le bilan académique comprend 50 prédicats DISA_STIG et 8 LOCAL_HARDENING. Les exclusions demandées sont CFG-782, CFG-842, CFG-869, CFG-912 et NOK-HARD-BGP-DEFAULT-REJECT. Leurs résultats figurent dans l’audit natif. Les 78 exigences sans prédicat sont distinctes des quatre sous-critères DISA écartés. Un PASS qualifie le prédicat statique. Le statut STIG demeure NOT_EVALUATED.

Le champ id devient check_id. Les checks deviennent objects, avec la propriété, la portée, les chemins, la référence normative, les valeurs et les qualifications de résolution. Les détails dépliables évitent de répéter à l’écran une origine, un motif ou un chemin déjà affiché. La valeur local est un marqueur de politique locale. Les références globales sans lien direct avec une décision restent consultables dans audit.json.
