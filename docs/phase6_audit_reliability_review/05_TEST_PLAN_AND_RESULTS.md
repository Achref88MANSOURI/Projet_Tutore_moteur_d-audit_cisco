# Phase 6 — Plan et résultats de tests

## Commandes

```text
.\.venv\Scripts\python.exe -m pytest --collect-only -q
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q audit cis_operation.py web_analysis.py webapp.py tests
```

La syntaxe JavaScript embarquée est aussi extraite de `web/index.html` et
vérifiée avec `node --check --input-type=commonjs`.

## Matrice couverte

### NTP

- 6/6/6 cohérent ;
- 6/6/7, clé définie mais non trusted, et deux serveurs mixtes ;
- entrée partielle sans faux INCONSISTENT ;
- suppressions/réintroductions ;
- syntaxe de clé non reconnue qui révoque la qualification ;
- intégration scellée : 88 CIS inchangés et NTP-REL-01 séparé ;
- absence du secret dans la réponse publique.

### OSPF

- area MD5 + clé ;
- override local null avec clé encore déclarée ;
- clé sans activation et activation sans clé ;
- réactivation locale ;
- plusieurs interfaces avec une violation certaine ;
- configuration partielle ;
- suppression/réintroduction de clé ;
- plusieurs areas/processus et permutation de l'ordre.

### ACL VTY

- ACL numérotée valide ;
- ACL nommée qualifiée en REVIEW ;
- ACL absente, vide, sortante uniquement, mauvaise famille ;
- plusieurs plages VTY avec une plage non protégée ;
- ACL permissive : association reconnue sans certification de politique sûre.

### API, dashboard et sécurité

- pointeurs de diagnostic validés contre RouterContractV1 ;
- aucun pointeur secret/credential/password ;
- rendu par `textContent`, HTML échappé ;
- diagnostics exclus des comptes CIS et ajoutés aux exports globaux ;
- projection JSON des findings toujours limitée aux quatre champs contractuels.

## Résultat

```text
..........................                                               [100%]
26 passed in 24.47s
```

- PASS : 26
- FAIL : 0
- SKIP : 0

`compileall` et la vérification de syntaxe JavaScript se terminent sans erreur.
Aucun test de la campagne `level2(4).zip` n'est compté, car l'archive est absente.

## Limite de l'oracle

Ces tests synthétiques valident les branches de code et les invariants de
sécurité. Ils ne prouvent pas qu'une syntaxe serait acceptée par une image Cisco
réelle, ni la synchronisation NTP ou une adjacence OSPF opérationnelle.
