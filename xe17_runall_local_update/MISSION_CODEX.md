# MISSION CODEX — Audit local IOS XE 17 à partir de show running-config all

Agis comme ingénieur Python senior et ingénieur réseau Cisco/CIS. Inspecte, corrige et intègre réellement le package préparé, sans supposer qu'il fonctionne tel quel.

## Workspace et base

`C:\Users\achre\tutoré\network-config-normalizer-ttp`

Package : `C:\Users\achre\tutoré\network-config-normalizer-ttp\xe17_runall_local_update`

Base inspectée : `9b6be0a820f6847fa78cb1343b198467e4e66247`. Vérifie le HEAD et `git status --short`. Lis AGENTS.md, DEVELOPMENT_STATE, rapport CIS XE17, README du package, control_scope.csv, apply_update.py et tout l'overlay. Les ancres ne sont prévues que pour cette base; si le code a évolué, intègre manuellement les changements pertinents. Ne force jamais le script ni ne remplace le travail local.

## Périmètre

Flux principal XE17 : une seule capture `show running-config all` non filtrée, sélection du système, import et analyse directe. Pas d'obligation de show supplémentaires, de topologie ni de contexte métier. Conserve IOS15 historique, le profil cumulatif, les 84 contrôles XE17, leurs classifications 51 Automated/33 Manual, provenance et exports. Ne confonds pas une déclaration de source avec une authentification ou une preuve exhaustive. Ne fais pas de CLI parsing dans l'audit.

## Travaux

1. Intègre le préflight run-all et sa propagation dans le pipeline et le rapport. Vérifie que les enveloppes CLI sont traitées sans déplacer les numéros de ligne; les bannières/PKI restent opaques. Rejette les captures filtrées, paginées ou concaténées. Une fin absente dégrade la complétude. Une capture sans echo reste déclarée seulement. Ne prétends pas connaître l'origine explicite/par défaut d'une ligne affichée. Revois les templates existants à partir des syntaxes documentées et couvre les lacunes réellement démontrées. Le package traite les 4 variantes d'autorisation HTTP AAA (EXEC / commandes / no), les sépare de la liste login, étend le modèle et la provenance. Vérifie leur sémantique de réécriture/suppression et la couverture, régénère le schéma. Ne relâche pas les bornes CLI sans documentation spécifique.
2. Vérifie la matrice des 84 recommandations du PDF v2.2.2. Intègre la politique `audit/local_scope.py` : topologie inconnue (3.1.4, 3.2.1, 3.2.2) = NEEDS_REVIEW; écart constaté pouvant être légitime faute de contexte (DHCP, CDP, SNMP, tunnels, loopbacks, politique ACL, etc.) = NEEDS_REVIEW, motif et preuves conservés. Ne déclare pas une exception approuvée ni ne reclassifie les contrôles Manual. Les contrôles locaux sans dépendance pertinente restent évalués normalement. Les ambiguïtés CIS restent en revue.
3. Vérifie le registre facultatif XE17 et l'utilisation des 12 adaptateurs IOS15 existants. Ne change pas les gardes IOS15 ni les verdicts historiques. Ne donne pas une confiance opérationnelle XE17 à un parseur simplement parce qu'il reconnaît un champ. Les observations doivent provenir d'une transaction scellée, avec limites, identité et version qualifiées.
4. Intègre les nouveaux adaptateurs candidats HTTP/HTTPS, NTP, WebAuth, IPv4 interface brief, interface détaillée, ACL. Valide les modèles Pydantic et les champs. L'aperçu ACL ne prouve pas la sémantique des ACE, WebAuth ne prouve pas l'association effective, NTP ne prouve pas les clés. Ne publie pas de données brutes ni de secrets. Les commandes non encore supportées restent explicites. Ne les affiche pas dans le flux web XE17 à cette phase.
5. Intègre le résolveur facultatif de comparaison. Il dégrade en NEEDS_REVIEW en cas de contradiction qualifiée, conserve le résultat configuré distinct et rattache les captures candidates à la revue. Il ne promeut aucun verdict. Ne transforme pas des observations partielles, des données de machines différentes ou des sorties non reconnues en conclusions. L'entrée principale reste configuration_only. Ne pas activer le mode enrichi XE17 dans l'API. Si une étape reste incomplète, documente-la précisément au lieu de prétendre qu'elle est validée.

## Vérifications techniques uniquement

Utilise `.venv` existant. Vérifie la compilation Python, les imports et le chargement des deux catalogues et registres, la cohérence des modèles Pydantic et du schéma JSON régénéré, la syntaxe JavaScript, le démarrage de l'application réelle, les endpoints santé/catalogue/manifeste, la propagation du paramètre de source, l'état du formulaire et la logique des exports par inspection. Vérifie `git diff --check`. Corrige les erreurs techniques reproductibles. Si un test de raccordement nécessite une configuration, laisse-le à l'équipe.

Interdictions : aucun fichier de configuration synthétique, aucun exemple de test, aucun mock ou simulation, aucun nouveau scénario ou oracle, aucune campagne sur les fichiers de configuration, aucune modification des fixtures/résultats attendus, aucune suite exhaustive, aucun commit/push. Notre équipe réalise elle-même la validation fonctionnelle et normative sur de vraies captures.

## Livrables

Code réellement intégré, rapport concis `docs/IOS_XE17_RUN_ALL_LOCAL_SCOPE.md` et mise à jour `docs/DEVELOPMENT_STATE.md` : modifications, références, classification, limites des variantes supportées, commandes réellement vérifiées, résultats techniques, points à vérifier manuellement et instructions de lancement. Distingue explicitement le code compilé, le code intégré et les résultats sur équipement non testés. Le critère de fin est une intégration technique prête pour la validation manuelle, pas une certification CIS.
