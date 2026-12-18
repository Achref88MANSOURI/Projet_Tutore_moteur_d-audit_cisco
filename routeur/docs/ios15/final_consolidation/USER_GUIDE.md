# Utiliser la politique étendue

1. Depuis routeur, lancer `.\.venv\Scripts\python.exe webapp.py`. Ouvrir l'adresse locale indiquée. Sélectionner Cisco IOS 15 et charger le running-config. Déclarer la complétude réelle.
2. Consulter les 90 résultats et leurs diagnostics. Importer les sorties show du même équipement avec invite et commande. Signaler tout inventaire incomplet. Supprimer ou remplacer une observation périmée avant la nouvelle analyse.
3. Renseigner les besoins métier. Cocher « Politique de sécurité organisationnelle » et, pour le nouveau calcul, « Analyse étendue 1.1 ». Le mode de base conserve le contrat 1.0.0. Classer toutes les interfaces pertinentes et confirmer seulement si l'inventaire est complet.
4. Saisir les préfixes internes protégés et les sources approuvées, en IPv4 simple ou CIDR canonique. Saisir les destinations et les catégories exigées. Une liste partielle contient seulement les valeurs confirmées. « Non fourni / Retirer » efface le champ. Une liste complète vide est une déclaration explicite.
5. Actualiser. Lire séparément les huit fiches, leurs témoins, les pointeurs et les besoins. Pour une liste VTY nommée, joindre une version qualifiée et un résumé show line complet qui indique la liste entrante de chaque VTY. Pour les principaux v3, importer show snmp user et show snmp engineid. Le sélecteur de commandes permet l'ajout volontaire de captures. L'absence de valeur dans la colonne ou la sortie maintient la revue.
6. Télécharger le JSON d'audit, le rapport HTML et le ZIP après actualisation. Toute modification invalide l'export précédent. Les fichiers contiennent la politique et les adresses déclarées. Les conserver dans le périmètre local.

## Format des destinations

En 1.1, `192.0.2.10` équivaut à `192.0.2.10|-|162|traps`. Autres formes possibles, `nms.example|MGMT|162|informs` et `2001:db8::1|-|1162|traps`. Les listes acceptent au plus 128 clés distinctes. Ne pas saisir de communauté, de mot de passe ou de clé.

Pour l'API locale, ajouter par exemple cet objet dans security_policy, avec audit_mode enriched, une security_context liée à l'empreinte SHA-256 du texte et le référentiel CIS_IOS15_V4_1_1.

```json
{"version":"1.1.0","approved_snmp_destinations":{"values":["nms.example|MGMT|162|informs"],"complete":true}}
```

Le champ version de la politique d'entrée active la nouvelle sémantique. L'enveloppe de réponse conserve sa version de structure. Les huit résultats ne participent pas au score CIS.
