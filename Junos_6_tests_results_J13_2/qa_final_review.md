# J13.2 — Revue QA adversariale finale

Revue indépendante ciblée de `routeur/tests/test_juniper_consolidation.py` et des correctifs XML, Syslog, services et BGP. Les attentes ci-dessous suivent les critères de `normative_review.md` : un sélecteur positif ambigu ou une structure XML influente inconnue ne permet pas un PASS; le quorum Syslog compte des destinations externes distinctes après exclusions; les paramètres BGP restent dans leur portée et suivent voisin → groupe → protocole; l'absence d'une directive interdite ne passe qu'avec une configuration committed complète.

Ajout de `routeur/tests/test_juniper_j132_adversarial.py` avec dix cas paramétrés couvrant : restriction XML inconnue accolée à un sélecteur valide, rejet de réponses RPC contenant `rpc-error`, `any any` et seuils concurrents, facility exclue et quorum de destinations, alias IPv6 dupliqués, priorité/provenance des valeurs BGP au voisin, isolation d'un groupe identique entre global et VRF, secret BGP absent de l'export, et absence Telnet/FTP en candidate ou en source partielle.

Commande ciblée exécutée depuis `routeur/` :

```powershell
.\.venv\Scripts\python.exe -m pytest -q --tb=short --basetemp='..\tmp\workspace\j132-qa-final' tests\test_juniper_j132_adversarial.py
```

Résultat : **10 passed en 1,14 s**. Ces adversaires n'ont révélé aucun nouveau faux PASS sur les scénarios testés. La suite complète n'a pas été relancée. Les comportements de Syslog dépendant d'une précédence Junos historique non qualifiée restent volontairement `NEEDS_REVIEW`; cette revue ne certifie pas le schéma matériel Junos ni la réception réelle des journaux.
