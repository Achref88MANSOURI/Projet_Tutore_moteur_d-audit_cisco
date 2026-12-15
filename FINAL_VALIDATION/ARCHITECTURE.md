# Architecture du profil autonome

## Transaction de production

1. `routeur/huawei/__init__.py` sélectionne V2 par défaut. Le fichier brut est l’unique source d’observation. Les profils antérieurs conservent leur propre catalogue et leur contrat de décision.
2. `parser.py` conserve les lignes physiques, l’indentation, les vues et les marqueurs. `ttp_engine.py` charge les templates du manifeste, les formes de `v1_syntax.py` et les extensions bornées de `v2_syntax.py` uniquement dans la transaction V2. Les préfixes publics des lignes opaques qualifient leur impact, sans produire de capture de secours.
3. `catalog.py` et `v2_syntax.py` valident les captures et les domaines. `normalize.py` type les faits, conserve leur portée, rapproche les identités et détecte les collisions. Les champs secrets sont supprimés avant export. Une définition existante établit une relation, elle ne démontre pas la qualité du filtre.
4. `audit_v2/groups.py` projette les membres pris en charge d’un groupe appliqué vers une interface nommée ou un sélecteur borné. Chaque fait hérité cite le membre, le groupe, le sélecteur, l’interface et l’application. Les expressions importées ne sont jamais exécutées comme code. Les cas non résolus sont signalés.
5. `resolution.py` réutilise les index par clé, vue et ligne de `FactIndex`. Les méthodes V1 exigeant une déclaration unique ne gouvernent plus la résolution V2. Les états conservent leur origine explicite, native, déduite, héritée, absente ou conflictuelle. Le champ `default` renvoie à une entrée du registre, distincte de la valeur usine. Un conflit ne permet pas d’appliquer un défaut. L’enveloppe native est enrichie à la sortie V2 sans étendre RouterContractV1.
6. `management.py`, `control.py` et `forwarding.py` parcourent les inventaires et interrogent les faits typés. Aucun de ces évaluateurs ne lit le texte CLI. Le catalogue fixe les exigences, la nature des dépendances externes et le quantificateur. Les conditions détaillées sont dans la [matrice CSV](CONTROL_DECISION_MATRIX.csv).
7. `decision.py` agrège, conserve les objets, relie chaque preuve à `/parsed/statements/<index>` et sépare les erreurs. `routeur/audit_cli.py` produit les trois exports. Les deux lanceurs batch, le serveur local et le sélecteur Web utilisent le même identifiant.

## Relations et portée

- Les consoles et les VTY découlent de la capacité et du shell, avant la recherche de AAA, du protocole, du timeout ou de l’ACL. Les plages superposées sont ambiguës. Un utilisateur USM prime sur l’utilisateur local homonyme. Les contrôles de secrets portent sur les algorithmes ou paramètres déclarés.
- Les adresses locales et distantes sont rapprochées dans leur VPN. Les chemins NETCONF et les ACL SSH sont distingués par famille. Un port personnalisé ne change pas le critère. NTP distingue l’état serveur, l’écoute, les associations, la clé et la confiance. Une destination DNS syntaxiquement acceptable n’est pas une résolution DNS.
- `acl.py` représente les adresses par des bits fixes et libres. La soustraction dans l’ordre des règles identifie les autorisations masquées et les couvertures cumulées, y compris les masques non contigus. La partition est bornée à 8 192 fragments pour limiter le coût, avec erreur technique en cas de dépassement. L’accès direct demande une autorisation ciblée atteignable et un refus terminal. Les sélecteurs CPU, de routage et de classification sont évalués selon leur usage. Un refus ACL de classification ne vaut pas action de rejet du behavior.
- Le processus, la famille active et l’adresse identifient le pair BGP. Une définition de politique CPU n’atteste ni son rattachement ni son exécution. Les flux restent indexés dans leur politique. La chaîne de trafic interprète les priorités, les références et les actions. Une intersection AND non démontrée reste une erreur technique.
- Les protections ND et les options IPv6 retiennent la valeur locale avant la globale. Pour ARP, les limites en concurrence se combinent au minimum. Une directive ND opaque peut empêcher de vérifier ND sans remettre en cause l’adresse de DP-14.

## Décisions et mesures

Les exigences universelles donnent priorité à FAIL, puis UNKNOWN, PASS et NOT_APPLICABLE. Les exigences existentielles MP-19 et MP-30 donnent priorité à PASS. Une erreur locale invalide les preuves concernées. Un témoin décisif indépendant reste visible, sinon le contrôle peut être sans verdict avec un diagnostic explicite. Le total des diagnostics n’est donc pas nécessairement le nombre de contrôles sans verdict.

UNKNOWN exige un champ externe non vide du catalogue. L’explication, les observations et les lignes restent disponibles par objet. Une erreur d’entrée interrompt l’analyse avant la production de verdicts. Aucune donnée de politique n’est créée.

- Conformité = PASS / (PASS + FAIL).
- Couverture de décision = (PASS + FAIL) / contrôles examinés.
- Les comparaisons par objet comptent les objets PASS ou FAIL, y compris lorsque le résultat agrégé dépend encore du contexte.
- L’exactitude des essais se mesure uniquement sur des attentes indépendantes identifiées.
