# Audit Nokia V1.1 — chaîne autonome

## Exécution de bout en bout

```powershell
python -m nokia_sros.audit examples/audit_input.json -o audit.json --normalized-output normalized.json
python -m unittest discover -s tests -v
```

Une seule entrée obligatoire : le JSON natif détaillé Nokia SR OS 25.7. Aucun accès au routeur, aucune commande show supplémentaire, aucune dépendance runtime externe. Les sorties ne remplacent pas les fichiers existants. Le rapport contient les 42 prédicats, leurs preuves JSON Pointer, critères et références de remédiation STIG (syntaxe source, non exécutée). PASS/FAIL portent uniquement sur le prédicat de configuration observé; NEEDS_REVIEW signifie données insuffisantes ou ambiguës. Les 90 autres exigences sont inventoriées mais non implémentées, non qualifiées individuellement. Voir docs/CATALOG_STATUS.csv. 48 tests unittest réussis, comprenant 42 sous-cas de mutation et une fixture synthétique positive pour chaque prédicat. Les 8 candidats restants ne sont pas intégrés.

# Nokia SR OS — normalisation JSON autonome

## Objet

Paquet Python indépendant, hors ligne, sans dépendance d'exécution externe, pour l'entrée native JSON de la région `configure` Nokia SR OS. Référence documentaire : SR OS 25.7. Il conserve toute l'arborescence JSON analysée (sauf masquage ciblé des secrets), indexe les faits de tous les plans, identifie des listes YANG et produit des vues sémantiques documentées. Il expose une API de requête pour écrire ultérieurement des contrôles d'audit.

**Statut honnête :** chaîne autonome exécutable de lecture, normalisation structurelle et interrogation. La couverture sémantique YANG n'est pas exhaustive ; la validation intégrale du modèle Nokia, la résolution de l'héritage, l'évaluation des défauts dynamiques, le mapping exhaustif vers RouterContractV1 et la qualification sur exports complets de production ne sont pas démontrés. Un moteur de 42 prédicats de configuration dérivés des STIG est inclus. Aucun verdict STIG intégral, CIS ou Tenable n’est revendiqué.

## 1. Entrée unique

Exporter la région `configure` avec MD-CLI, sans filtre et en JSON détaillé :

```text
admin show configuration detail json
```

Les options `detail` et `json` sont documentées pour 25.7. L'exécution sur un équipement réel n'a pas été testée ici. Enregistrer uniquement l'objet JSON (de la première accolade de l'objet à sa dernière accolade), sans invite CLI, code fence, message d'accueil ou pagination. Format attendu :

```json
{"nokia-conf:configure":{"system":{"name":"R1"}}}
```

L'entrée peut avoir des valeurs par défaut affichées et des éléments explicitement configurés. Le contenu JSON seul ne prouve pas le mode d'export, l'origine exacte des valeurs, la release, ni la complétude. `info full-context json` d'un sous-arbre peut produire la même racine. Le moteur n'exige aucun fichier supplémentaire, aucune connexion SSH/NETCONF, aucune déclaration de modèle/version de l'utilisateur et aucun accès réseau.

Région `bof`, état opérationnel `nokia-state`, debug, LI, Classic CLI, texte MD-CLI, XML, SR Linux et OpenConfig en tant que racine : hors périmètre. Un fichier contenant d'autres régions en plus de configure est rejeté.

## 2. Exécution

Python >= 3.10. Aucun `pip install` nécessaire pour la CLI. Depuis le dossier extrait :

```powershell
python -m nokia_sros examples/router_all_planes.json -o resultat.json
```

Remplacer `examples/router_all_planes.json` par le chemin de l'export. Si `-o` est omis, la sortie est envoyée sur stdout. `-o` ne remplace pas un fichier existant (protection de la source et des résultats). Code de sortie 2 en cas d'erreur.

### API Python

```python
from nokia_sros import normalize_file, observed_value, find_entities, find_facts, lookup

result = normalize_file('configuration.json')
print(observed_value(result, 'system/security/ssh/server-admin-state'))
for entity in find_entities(result, 'router/interface', identity={'interface-name':'WAN'}):
    print(observed_value(result, 'router/interface/ipv4/primary/address', within=entity['source']))
for fact in find_facts(result, domain='control'):
    print(fact['path'], fact['semantic_validation'])
```

Ne pas interpréter les sorties comme état opérationnel. Les données sont sensibles : garder les fichiers et résultats localement. Le masquage est ciblé, il ne garantit pas la suppression de secrets présents dans une description ou un champ inconnu. Les fixtures distribuées sont synthétiques.

## 3. Architecture

```text
Un fichier JSON natif
  → Décodage strict (UTF-8, racine Nokia, doublons, profondeur, valeurs finies)
  → Arbre natif préservé / masquage ciblé des secrets
  → Index de faits typés + chemins JSON Pointer RFC 6901
  → Inventaire de toutes les collections + identités documentées YANG
  → Vues management / control / data et objets spécialisés
  → Références candidates et diagnostics
  → Enveloppe JSON contractuelle + API de requêtes
```

Aucun parsing de CLI ni aucune dépendance au dépôt Cisco. Le schéma de sortie autonome est `docs/normalized.schema.json`. Il ne prétend pas être RouterContractV1.

## 4. Sorties

| Champ | Fonction |
|---|---|
| `source` | SHA-256, format, release cible (pas observée), origine/complétude inconnues |
| `native` | Arbre Nokia conservé, hors données masquées |
| `facts` | Feuilles et objets/listes vides avec pointeurs exacts et type JSON |
| `inventory` | Toutes sections, collections et entrées objets ; identités lorsque reconnues |
| `common` | Projections sémantiques indépendantes des trois plans, et objets supplémentaires |
| `documented_defaults` | Extrait de valeurs YANG documentées ; non appliquées automatiquement |
| `diagnostics` | Erreurs/ambiguïtés, héritage non résolu et restrictions |
| `statistics` | Compteurs de structure et de mappings, pas un taux de fiabilité constructeur |

La classification par plan est heuristique et non exclusive ; un fait peut être indexé dans plusieurs domaines. Les sections non classées apparaissent dans `other`. Une collection vide de la vue sémantique ne prouve pas l'absence de configurations ; consulter le natif et la complétude.

## 5. Tests

```powershell
python -m unittest discover -s tests -v
```

Tests de contrat JSON Schema exécutables aussi si `jsonschema` est installé (dépendance de validation optionnelle). Voir `docs/TEST_RESULTS.txt` et `docs/VALIDATION.md`. L'exemple distribué est construit pour exercer les trois plans, pas un export réel de routeur. `examples/router_all_planes.normalized.json` est produit par le programme.

## 6. API de données pour étendre l’audit

Consommer les données normalisées, pas les lignes CLI. `find_facts`/`find_entities` permettent de rechercher des propriétés par chemin YANG et scope natif. `observed_value` renvoie `present`, `unknown`, `ambiguous` ou `redacted` avec des chemins de preuve. Une valeur observée n'est pas nécessairement effective. Les groupes restent non résolus et exclus de `find_facts` par défaut. Les valeurs absentes ne sont jamais transformées automatiquement en désactivation, en PASS ou en absence qualifiée. Les prédicats devront explicitement qualifier leurs exigences, leur contexte et leurs preuves.

## 7. Ressources

- `docs/RESEARCH.md` : étude des exports, choix de l'architecture, modèles et limites.
- `docs/SOURCES.tsv` : ressources et SHA de blobs YANG inspectés.
- `docs/COVERAGE.md` : couverture structurelle et sémantique séparées.
- `docs/VALIDATION.md` : conditions de validation et limites.
- `docs/normalized.schema.json` : contrat de sortie autonome.
