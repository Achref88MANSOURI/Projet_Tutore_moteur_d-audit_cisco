# Publication partielle et provenance

Les trois sondes sont conservées dans initial et isolated. Les requêtes originales sont identiques dans les deux séries.

|Entrée|Avant|Après|Élément non exploitable|
|---|---|---|---|
|opaque|400|200|Clause non interprétée|
|duplicate|400|200|Priorité non unique|
|dynamic|400|200|État d'ouverture dynamique absent|

La projection configurée écarte la définition entière. Le rejet initial venait ensuite du contrôle des références survivantes de normalizer/common/validation.py. La chaîne d'exception est enregistrée dans BASELINE_REPORT.md. Un champ facultatif de Security, withheld_ingress_acls, identifie les définitions IPv4 retenues à la publication. Le moteur dérive cette liste de l'intersection entre objets bloqués et références entrantes. L'invariant vérifie que chaque nom était défini, a disparu de la projection et reste attaché. Le schéma publié a été régénéré. Aucun contenu d'ACE partiel n'est réinséré.

Le comportement est borné à la normalisation IOS enrichie avec collecte de provenance et faits internes. Le défaut de scellement provoque un refus. Les références de routage, les sorties, la QoS et la normalisation simple restent protégées par le contrôle antérieur. La couverture globale demeure déficiente pour les consommateurs historiques. Seul le résolveur supplémentaire utilise la partition acl_gap_withheld lorsqu'aucune autre lacune ACL n'existe. La liste retenue reste impossible à résoudre. Les deux contrôles frontaliers demandent une revue, la liste 12 indépendante reste calculable. Le contrat indique l'indisponibilité de la définition, sans reconstituer une cause plus précise à partir d'un nom.

Pour lever la revue, fournir une liste statique complète, sans collision de séquence, ou une preuve de la propriété dynamique et du moment d'application. Le système ne reconstruit pas l'état d'une session. La compatibilité des consommateurs stricts du schéma précédent requiert une mise à jour s'ils reçoivent cette nouvelle forme de réponse, autrefois rejetée.
