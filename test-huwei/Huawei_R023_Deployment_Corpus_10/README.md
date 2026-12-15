# Huawei NetEngine 8000 — corpus de déploiements synthétiques R023 (10 fichiers)

## Nature et limites

Cible : NetEngine 8000 M4/M8/M14, VRP V800R023C00SPC500, mode routeur. Les dix fichiers sont des **reconstitutions synthétiques du corps d'un export** de `display current-configuration include-default`, enrichies en paramètres d'usine documentés et en configurations d'exploitation. Ils représentent des scénarios indépendants, pas un réseau unique. Ce ne sont ni des captures de matériel, ni des exports exhaustifs de tous les défauts VRP, ni des fichiers certifiés importables. Aucun numéro de série, en-tête logiciel ou timestamp de capture n'a été inventé. Les valeurs REDACTED-LAB sont des substituts opaques non utilisables, pas des mots de passe ni des ciphertexts valides. Les peer devices, équipements de supervision, clefs et éventuels certificats sont supposés provisionnés hors fichier. Les cartes et interfaces effectivement disponibles, licences et fonctionnalités (notamment L2, MPLS, crypto et services historiques) ne sont pas vérifiées sur matériel. Le cas historique 10 suppose les fonctionnalités anciennes disponibles et ne doit pas être déployé. Les politiques TLS sont représentées par leur liaison et leur nom, pas par un magasin de confiance réellement installé. La politique CPU est définie, mais son attachement aux cartes n'est pas attesté. Le corpus ne prétend pas couvrir chaque fonction Huawei.

La présence d'un paramètre par défaut dans un fichier d'usine n'est pas la preuve que toutes les valeurs par défaut sont affichées par la commande include-default sur toutes les cartes et variantes. `DEFAULTS_PROVENANCE.csv` répertorie uniquement les déclarations d'usine retenues et leur emplacement. D'autres valeurs sont explicitement choisies pour les scénarios. Aucun défaut inconnu n'a été rempli artificiellement. Le corpus inclut volontairement des écarts de sécurité, mais pas d'altération des fichiers de la campagne précédente.

## Utilisation

Extraire le ZIP dans `C:\Users\achre\tutoré\network-config-normalizer-ttp\test-huawei-rich` (ou tout dossier distinct). Depuis le workspace, lancer :

```powershell
.\.venv\Scripts\python.exe .\run_huawei_batch.py --input .\test-huawei-rich\configs --output .\huawei_batch_results
```

Le batch doit sélectionner le benchmark `huawei-netengine-v1.1` (vérifier son aide/configuration locale). Si le dossier d'extraction inclut un niveau `Huawei_R023_Deployment_Corpus_10`, adapter le chemin `--input`. Ne pas fournir de politique ou métadonnées pour cette campagne. Ne pas scanner le dossier du corpus ancien en même temps.

## Livrables et interprétation

- `configs/` : 10 configurations à auditer.
- `MANIFEST.csv` et `.json` : rôle, hypothèses, métriques et SHA-256.
- `DEFAULTS_PROVENANCE.csv` : provenance des déclarations d'usine sélectionnées.
- `SELECTED_EXPECTATIONS.csv` : oracles partiels de propriétés de sécurité, établis à partir des déclarations et des exigences V1.1, non à partir d'une exécution du moteur. Ne pas traiter ces oracles comme une preuve de syntaxe ou de fonctionnement matériel. Les divergences doivent être analysées, en particulier les redactions, la qualification des formes ACL et les portées.
- `STRUCTURAL_CHECKS.csv` : contrôles Python du corpus (structure, VTY, références sélectionnées, adressage IPv4 et next-hop directs). Ce n'est pas un test TTP/VRP.
- `SOURCES.md` : documentation consultée et limites.
- `STATISTICS.json` : mesures du corpus.

Une déclaration présente n'est pas une preuve de disponibilité du service, d'efficacité du filtrage, ni de conformité au plan métier. Un PASS de liaison ACL ou VRF ne signifie pas un PASS de politique de flux. Le moteur n'a pas été exécuté dans cette session. Les 69 contrôles ne sont pas supposés tous applicables sur chaque routeur. Ce lot vise d'abord à mesurer la chaîne statique avec des entrées riches, puis à identifier les blocages résiduels. Il ne remplace pas une campagne de captures réelles include-default.
