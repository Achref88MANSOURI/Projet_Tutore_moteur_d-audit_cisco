# Architecture Huawei VRP 8

Le pipeline `huawei_vrp8` charge ses 11 templates dans `templates/huawei_vrp8/`. Python conserve les positions LF/CRLF et prépare des lignes avec un identifiant physique et un contexte candidat. TTP 0.10.1 extrait les arguments avec des groupes `method="table"` et une borne de fin de ligne. Le parseur vérifie ensuite le contexte réel, les types, les limites et les collisions. Le catalogue Python contient les métadonnées des signatures, et les motifs de reconnaissance résident dans les templates.

Le moteur compile une instance TTP par fichier de template utilisé dans l'opération. Il présente les lots de 4 096 lignes contextualisées comme des entrées distinctes. Chaque lot est associé à sa liste de couples ligne et contexte autorisés. Le cache de processus conserve le manifeste et les textes des templates. Un redémarrage recharge les fichiers. Une règle absente du template empêche son extraction et un fichier manquant produit `TTP_TEMPLATE_LOAD_FAILED`.

Les déclarations et les faits natifs sortent dans une enveloppe Huawei versionnée. Le champ `common` contient la projection partielle validée avec `RouterContractV1` et le JSON Schema livré dans le dépôt. Il vaut `null` si les conditions de projection ou la validation du contrat échouent. `normalized.json` regroupe les deux représentations et les diagnostics. Les API Cisco et Junos gardent leurs propres résultats. Le chargeur Cisco résout exclusivement le sous-répertoire `cisco_ios`.

## Provenance et confidentialité

Chaque déclaration référence sa ligne physique et ses ancêtres par numéro. Chaque fait référence une ou plusieurs déclarations. Une résolution ajoute les lignes des cibles et conserve l'état du lien. Cette provenance de configuration est intégrée à l'enveloppe Huawei. Le `SourceMap` scellé de `normalize_with_provenance()` reste celui du pipeline Cisco.

Le texte et les captures TTP vivent pendant la transaction locale. Les valeurs de credentials reconnus sont retirées des captures. Un répertoire de recherche local repère aussi les réemplois dans les arguments et métadonnées, y compris à partir de certains emplacements dans les commandes opaques. Une déclaration contaminée garde sa position, son statut `protected` et son identifiant de signature. Ses arguments sont omis, ses descendants sont isolés et la projection est suspendue. Les diagnostics émettent des codes et des positions. Les fichiers livrés utilisent uniquement des données synthétiques.

Les exportations persistées contiennent des faits déclarés et les limites de leur qualification. L'interface d'audit continue de proposer uniquement les référentiels Cisco et Junos.
