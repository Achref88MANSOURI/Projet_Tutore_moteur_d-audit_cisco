# Non-régression et performances

Les lots complets sont disjoints. TEST_COMPARISON.csv rapproche les identifiants et durées de chaque test. Les 1615 succès antérieurs sont conservés. Les quatre échecs historiques et quatre des cinq ignorés passent. Les 60 nouveaux tests comprennent 57 cas de consolidation et trois rejets de sélection incompatible. Sur 1684 cas, 1683 réussissent, aucun n'échoue et un reste ignoré. Les assertions négatives, les vérifications de compteurs et les mutations des preuves ont été exécutées.

|Sous-ensemble par nom de module|Avant|Après|
|---|---:|---:|
|Juniper|403|403|
|Huawei|553|553|
|Nokia|163|163|
|IOS 15|42|99|
|IOS XE 17|15|15|
|Opérationnel|169|173|

Les sous-ensembles ne sont pas additifs. Le ZIP PHASE4_EXEMPLES_RSA_SSH.zip manque. Sa recherche portable est active. Les exemples Phase 4 G–L ne le remplacent pas.

Les campagnes avant et après donnent les mêmes 528 couples LAB A–F, 7200 couples sur les 80 entrées fixes, 45 assertions P1, 224 P2 et six empreintes XE. Les scripts historiques confirment 121 statuts, 118 applicabilités notées, 15 comparaisons et 47 revues structurées. L'identité des 148 fichiers de cas a été revérifiée. Les 128 lignes de requêtes dédiées et les deux conflits D12 et E12 ont été rapprochés un à un. Les six paires et les treize mutations historiques sont conservées. Les onze paires supplémentaires ont modifié seulement les statuts supplémentaires attendus. Leur contrôle est dans ADDITIONAL_PAIRS.csv.

## Mesures de temps

Les campagnes globales ont partagé le poste avec d'autres essais. Le lot pytest le plus long, pilote inclus, passe de 378,99 à 579,23 secondes. La médiane HTTP du pilote PRO passe de 5,134 à 6,350 secondes. Cette hausse est observée et n'est pas attribuable à un seul changement dans ce protocole. La campagne PRO historique n'active pas les cubes. Il faudrait des essais séquentiels à charge contrôlée pour conclure sur l'origine de ce ralentissement.

Micro-mesures locales sur les mêmes objets, 101 répétitions par point. L'ancien chemin rendait immédiatement UNSUPPORTED dans les trois cas.

|Cas|Médiane ancienne, ms|Médiane étendue, ms|P95 étendu, ms|Décision étendue|
|---|---:|---:|---:|---|
|Masque discontinu|0,0416|0,4498|1,8598|BLOCKED|
|TCP établi avec ports|0,0146|13,7006|17,7341|SPOOF|
|Règle masquée|0,0470|0,3925|1,3782|BLOCKED|

## Provenance

Le commit de comparaison du pilote externe est 6e8b2dc746be5739b59086d41a8d7a819df59318. Les deux états locaux sont issus de 4cc5c4ec30d0c64647bff445122a26f617e18aef. Le candidat se distingue par ses modifications locales inventoriées. Le pilote externe conserve accepted_reference=false et accepted=false. La comparaison locale de provenance distingue la stabilité du runtime, la concordance du corpus, le HEAD, les SHA-256 des fichiers et le booléen fonctionnel. Le résultat positif du candidat ne lui attribue jamais l'identité de l'ancien commit.
