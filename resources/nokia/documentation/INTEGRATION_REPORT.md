# Intégration Nokia Audit V1.1

Le moteur actif est `routeur/nokia/`. L’archive autonome d’origine reste à la racine. Les modules importés sont `__init__.py`, `__main__.py`, `core.py`, `inventory.py`, `semantic.py`, `query.py`, `audit.py` et `audit_extension.py`, avec les deux fichiers STIG dans `catalog/`. Les documents d’origine, le registre des sources, la matrice de couverture et le schéma ont été repris dans ce dossier. Les exemples natifs repris servent de fixtures.

Les 42 prédicats sont enregistrés dans le manifest. Ils se répartissent en 21 Management, 15 Control et 6 Data Plane. Les sévérités sont celles des sources DISA. Le catalogue contient 37 exigences Device Management et 95 exigences Router. Les 90 entrées sans prédicat sont accessibles séparément.

L’adaptation comprend l’orchestration, la restitution des statistiques et diagnostics, le catalogue unifié, les exports, la détection et la validation de la famille. La validation structurelle du décodeur a été étendue aux sous-arbres masqués et rejette les substituts Unicode isolés. Le rejet des alias ambigus en détection automatique est propre à l’intégration. Le parcours explicite conserve leur diagnostic et la décision V1.1. Les règles, leurs critères, leurs preuves et leurs motifs ont été conservés.

Les points d’entrée partagés modifiés sont `platforms.py`, `cli.py`, `audit_cli.py`, `web_analysis.py`, `webapp.py` et `web/index.html`. Les adaptateurs dédiés ajoutés sont `operation.py`, `catalogue.py`, `report.py` et `web.py`. Voir [la validation](VALIDATION.md) pour les résultats et [les limites](LIMITATIONS.md) pour la portée.
