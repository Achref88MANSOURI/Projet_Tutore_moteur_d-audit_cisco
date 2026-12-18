# Nokia SR OS 25.7 V1.4

Statut `NOKIA_V1_4_PARTIAL`. Le moteur exécute huit nouveaux contrôles dans le profil actif. Douze candidats prioritaires et huit familles conditionnelles restent hors manifest. [Matrice de qualification](NEW_CONTROL_QUALIFICATION_V1_4.csv)

## Catalogue actif

| Plan | V1.3 | Nouveaux DISA | Nouveaux locaux | V1.4 |
| --- | ---: | ---: | ---: | ---: |
| Management | 21 | 3 | 3 | 27 |
| Control | 15 | 1 | 1 | 17 |
| Data | 6 | 0 | 0 | 6 |
| **Total** | **42** | **4** | **4** | **50** |

46 exigences sur 132 disposent d’un sous-critère statique, soit 34,85 %. Les exigences conservent `stig_status = NOT_EVALUATED` pour la conformité intégrale. Les quatre contrôles locaux sont enregistrés sous `NOK-HARD-*` avec la source `LOCAL_HARDENING`.

## Contrôles activés

| Candidat | Contrôle | Applicabilité et preuve |
| --- | --- | --- |
| M01 | CFG-761 | Comptes locaux avec accès administratif configuré. Résolution des membres vers les profils locaux présents. L’affectation implicite du compte admin peut demander une revue. |
| M03 | CFG-766 | Comptes locaux éligibles à un accès fichier par CLI ou transfert. Valeur explicite, héritée ou par défaut de `restricted-to-home`. |
| M04 | CFG-799 | Configuration d’une méthode interactive distante. L’ordre, l’état et les serveurs déterminent le périmètre global RADIUS/TACACS+. |
| M05 | NOK-HARD-SSH-EMPTY | Serveur SSH actif. La valeur effective doit interdire les mots de passe vides. |
| M06 | NOK-HARD-AAA-ACCOUNTING | Même sélection AAA que M04. Le booléen RADIUS ou le conteneur de présence TACACS+ détermine l’activation comptable. |
| M07 | NOK-HARD-AAA-AUTHORIZATION | Même sélection AAA que M04. Le booléen RADIUS ou le conteneur de présence TACACS+ détermine l’activation de l’autorisation. |
| C04 | CFG-901 | VPRN et IP-VPN MPLS actifs. Format et présence du RD explicite. La génération via `auto-rd` reste à revoir. |
| C06 | NOK-HARD-BGP-DEFAULT-REJECT | Voisins eBGP actifs en Base ou VPRN. Résolution de la hiérarchie BGP et vérification séparée des deux sens du contexte explicite. Un sens omis peut dépendre de l’origine de la configuration. |

`audit_v14.py` réutilise la lecture des feuilles et listes, les références et les preuves de `resolution.py`. L’inventaire qualifie des conteneurs supplémentaires. `config_groups.py` résout les nouveaux scalaires pris en charge, tout en conservant le blocage des héritages qui demandent une sémantique de présence ou de liste supplémentaire. `bgp_resolution.py` partage la résolution voisin/groupe/instance et la relation AS avec les prédicats historiques. M04, M06 et M07 mutualisent la sélection des méthodes globales. CFG-785 conserve son critère de redondance du serveur primaire.

La documentation Nokia confirme que les profils `administrative` et `default` issus de l’initialisation sont supprimables et visibles tant qu’ils existent. Pour eBGP, Nokia distingue le défaut selon le mode, le canal de création et l’historique de la configuration. L’omission seule ne permet donc pas d’attribuer systématiquement PASS dans ce contrôle. [Objets préprovisionnés SR OS 25.7](https://documentation.nokia.com/sr/25-7/7x50-shared/system-management/model-driven-management-interfaces.html#system-provisioned-configuration-objects) · [Guide BGP SR OS 25.7](https://documentation.nokia.com/sr/25-7/7x50-shared/unicast-routing-protocols/bgp.html) · [Registre des défauts](YANG_DEFAULTS_REGISTER.json)

## Intégration et validation

`audit.py`, `audit_scope.py`, `catalogue.py` et `operation.py` alimentent les parcours existants. Le catalogue expose les contrôles locaux séparément, le manifest contient les résultats attendus du profil, et le JSON donne les compteurs par source. `report.py` et `web/index.html` affichent la source dans les rapports et le dashboard. `run_nokia_batch.py` valide les identifiants, les doublons et les trois rapports requis. Les tests Nokia et Edge couvrent l’import, le traitement, l’affichage et les exports.

La suite de référence a réussi 89 tests. La suite V1.4 a réussi 130 tests, dont 41 cas nouveaux, et les tests ciblés des composants partagés ont réussi 8 cas. Un scénario Edge a validé les filtres, les preuves et les quatre téléchargements. La campagne externe ne faisait pas partie de la validation exécutée. [Résultats et mutations](VALIDATION_V1_4.md)

## Qualification restante

- **M02 et M08 à M12** demandent respectivement la preuve d’un filtrage effectif de management, la résolution de l’accès et des vues SNMP dans les portées pertinentes, et la qualification d’un profil TLS Syslog lié et utilisable. CFG-841, CFG-891, CFG-780 et CFG-784 fournissent des éléments réutilisables.
- **C01 à C03 et C05** demandent une résolution complète des policers DCP et de leurs attachements, des politiques Route Target, des interfaces IGP/LDP et de leur mécanisme de synchronisation, ou des méthodes d’authentification pour tous les protocoles applicables. CFG-874 et CFG-878 couvrent déjà des sous-ensembles.
- **D01 et D02** demandent le périmètre mesh effectivement requis et, pour la protection broadcast, la résolution de la chaîne classification, queue ou policer, attachement SAP et taux après surcharge.
- **X01 à X08** demandent les rôles d’interface, les exceptions ou les sémantiques de filtrage et de durée précisés dans la matrice. Les valeurs observables sont insuffisantes pour déduire ces conditions.

Les deux pièces techniques ont été lues et les clauses DISA correspondantes se trouvent dans les catalogues locaux. La qualification a utilisé les guides officiels 25.7 accessibles, notamment la référence système, le guide de gestion, le guide BGP et la référence RD. La récupération directe des blobs YANG a échoué dans cet environnement. Les empreintes historiques de `SOURCES.tsv` et les lignes citées dans la recherche identifient des références à revoir, sans constituer une nouvelle inspection des modules ou de toutes leurs contraintes. [Matrice](NEW_CONTROL_QUALIFICATION_V1_4.csv) · [Limites](LIMITATIONS.md) · [Registre des sources](SOURCES.tsv)

## Campagne manuelle

Depuis la racine du dépôt, avec l’environnement Python local et les JSON natifs Nokia dans `02_adapted` :

```powershell
.\.venv\Scripts\python.exe .\run_nokia_batch.py --input-dir .\02_adapted --benchmark DISA_NOKIA_SR_OS_25X_V1R1
```

Le manifest actuel attend **50 contrôles par configuration**. Le script écrit dans un nouveau répertoire `nokia_batch_results/<horodatage>`. Chaque entrée traitée doit produire `normalized.json`, `audit.json` et `report.html` avec l’ensemble exact des identifiants attendus dans le rapport d’audit. `summary.csv` et `summary.json` donnent le résultat du lot.

La campagne externe n’a pas été exécutée pendant la mission.
