# Checkpoint Huawei — 12 décembre 2026

Les phases H15 à H26 ont livré l'intégration locale de `huawei_vrp8`. Les fichiers sont disponibles dans le dossier `routeur`. Le contrat commun, le chargeur Cisco et le pipeline Junos ont été vérifiés dans la validation de non-régression. Les résultats détaillés et les commandes sont dans le [rapport](VALIDATION_REPORT.md).

Le périmètre confirmé repose sur des configurations synthétiques, des formes documentées et des références logicielles locales. Une campagne sur équipement requiert des exports appariés `display current-configuration` et `display current-configuration include-default`, un `display version` de la même source et un inventaire des commandes par variante. Ces preuves sont nécessaires pour attribuer les valeurs par défaut, qualifier l'héritage et étendre la couverture au NE40E. Le périmètre du présent lot s'arrête à la normalisation.
