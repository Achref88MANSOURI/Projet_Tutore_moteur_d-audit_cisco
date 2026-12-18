# Mapping Junos et compatibilité

Le contrat Junos est `juniper.models.JunosConfiguration`, enveloppe 1.0.0. `common` reste un document RouterContractV1 valide, sans nouvelle propriété dans ce contrat. Les données non équivalentes restent des faits Junos typés; leur absence dans `common` n'est pas une preuve d'absence réseau.

| Donnée | Représentation | Origine et limites |
| --- | --- | --- |
| Constructeur/famille/version | vendor=juniper, os_family=junos, software_version; `common.device` | Version explicite de configuration distincte d'une observation show version. Un modèle absent reste inconnu. |
| Nom d'hôte | `common.system.identity.hostname` et fait system/host-name | Aucune déduction de rôle métier depuis le nom. |
| Interfaces et unités | Identifiants natifs, parent/index et kind dans common.interfaces | Les familles et adresses restent sous les faits natifs; les adresses statiques valides sont aussi projetées dans ipv4/ipv6 du cœur commun. Pas d'état administratif true synthétique depuis une omission. |
| Services, login classes, protocoles, routing instances, filtres, clés | `facts` : chemins hiérarchiques, activité, annotations et source | Les noms et positions sont structurés avant audit, sans réanalyse du texte CLI. Les termes conservent leur ordre. Les logical systems et routing instances gardent leur contexte. |
| Configuration originale | `declarations` | Déclarations numérotées, y compris inactives et groupes non appliqués, avec secrets masqués. Ce ne sont pas automatiquement des faits effectifs. |
| Héritage littéral résolu | Source inherited, inherited_from, lignes de déclaration/application | Local prime sur groupe; ordre apply-groups et exclusions conservés. Conditions, cycles ou constructions non qualifiées produisent des issues par portée. |
| Inconnu/ambigu | `issues` et test `covered(prefix)` | La complétude exige source committed et portée complète déclarées, ainsi que l'absence d'une issue affectant le prédicat. Un simple pourcentage de lignes reconnues ne suffit pas. |
| Défaut | Prédicat explicite et source normative/version dans les exigences | Pas de défaut injecté dans la configuration. Les omissions SSH/FTP/Telnet ambiguës restent en revue; les défauts historiques ne s'appliquent qu'après qualification. |
| Métier/topologie | BusinessContext séparé | Services requis, interfaces OOB/externes, préfixes, usages de filtres et exceptions sont déclarés. Une exception n'écrase pas un écart CIS. |
| Opérationnel | JunosOperationalEvidenceV1 séparé | Voir OPERATIONAL_EVIDENCE.md. La valeur observée ne remplace pas silencieusement une valeur configurée. |

Chaque fait porte source_kind, fichier, lignes physiques, inherited_from et device_scope. Les positions de valeurs citées distinguent les chaînes littérales des directives. Les options NTP et AAA cumulées sont décomposées en propriétés sœurs avant évaluation. Les identifiants d'utilisateurs/communautés sont pseudonymisés; la classification des cinq communautés interdites et du compte remote est conservée en annotations. Secrets, hashes, clés et URI avec identifiants sont masqués; seuls présence, format utile et schéma de transfert restent exploitables.

Le sceau de production est privé au processus et lie tout le document. Importer un JSON normalisé ou modifier un modèle invalide sa qualité de preuve; réanalyser la source brute. Le document_id public est une empreinte, pas une authentification du routeur. Les sources et la fraîcheur des fichiers manuels ne sont pas certifiées.
