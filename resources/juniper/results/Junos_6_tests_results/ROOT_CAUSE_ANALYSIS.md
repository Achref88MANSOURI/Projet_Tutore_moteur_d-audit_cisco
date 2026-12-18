# J13.1 — Analyse des causes racines

Diagnostic uniquement. Les originaux sont protégés par empreinte; toutes les corrections ci-dessous sont proposées pour une mission distincte J13.2.

## J13-001 — P0 — Une valeur secrète répétée survit dans une autre catégorie

- LAB-06; aucun identifiant CIS supplémentaire n'est compté comme faux PASS.
- Configuration : ligne 5 (identité), ligne 101 (communauté), dont les valeurs sont identiques. La valeur n'est jamais reproduite ici.
- Attendu : le littéral d'une communauté n'apparaît nulle part dans un export public.
- Observé : la communauté SNMP est pseudonymisée sur son propre chemin, tandis que le nom d'hôte et des observed_value dérivés contiennent encore la même chaîne. secret_masking_diagnosis.json donne les pointeurs et le nombre d'occurrences obtenus en mémoire.
- Cause : _redact, routeur/juniper/normalize.py, traite le rôle du segment courant, sans corrélation des valeurs sensibles répétées ailleurs. analyze_request exporte ensuite l'identité et les preuves dérivées.
- Catégories : EVIDENCE_ERROR, NORMALIZATION_ERROR. Impact : confidentialité des sorties, y compris quand les verdicts CIS concordent.
- Proposition : une politique d'export transversale utilisant les secrets identifiés en mémoire; appliquer des alias cohérents au DTO après résolution interne, conserver les classifications non sensibles, maintenir les preuves associées. Éviter de modifier l'identité interne avant la qualification des observations.
- Régression : réutiliser un secret fictif dans hostname/description/bannière; vérifier son absence dans la réponse entière, la cohérence des alias et l'invariance des verdicts. Ne pas ajouter l'oracle aux entrées du moteur.
- Reproduction : secret_masking_probe.py utilise uniquement le LAB original et la transaction publique. Le harnais masque désormais ses propres copies, sans corriger l'application. Le défaut est démontré avec une donnée synthétique, sans fuite de véritable credential.

## J13-002 — P1 — XML natif correct, chemin sémantique non consommable

- LAB-06, contrôles annotés 6.12.1 et 6.12.2. Impact supplémentaire reproduit sur 5.4, hors oracle/score.
- Configuration : lignes 25–45 (sélecteurs Syslog), 105–114 (liste SNMP). Chemins et lignes complets dans xml_diagnosis.json.
- Attendu : un hôte any/info, un hôte any/warning. 6.12.1 PASS, 6.12.2 FAIL pour seulement un hôte qualifiant.
- Observé : system/syslog/host/<hôte>/contents/any/info est conservé; _syslog_hosts interroge system/syslog/host/<hôte>/any/info. Le résultat effectif du comptage consommé est zéro, d'où un faux FAIL et une concordance de verdict sur une mauvaise base. Les faits de client-list conservent de même client-address-list.
- Chaîne : parser._xml.visit (ligne 168) préserve fidèlement les enveloppes; normalize (ligne 129) ne les projette pas; issues reste vide; View.covered autorise une conclusion d'absence; rules._syslog_hosts (ligne 1158) conclut sur un chemin incompatible. La syntaxe et la valeur ne sont pas perdues : c'est un défaut de contrat sémantique entre producteurs/consommateurs.
- Catégories : NORMALIZATION_ERROR et EVIDENCE_ERROR, pas CORPUS_ERROR. La représentation est corroborée par les exemples Juniper; la qualification exacte du schéma historique reste non vérifiée.
- Proposition : projection XML explicitement supportée en normalisation avec provenance/littéralité et déclarations conservées. Pour une forme inconnue, issue de portée puis NEEDS_REVIEW plutôt que faux inventaire vide.
- Régressions : XML/set équivalents, compte exact d'un hôte qualifiant, niveaux info/warning, namespaces, services/familles/instances, inactifs, membres restrict/allowed; invariance des lignes physiques et de la séparation définition/attachement. Ne pas généraliser un nom de conteneur sans sa portée.
- Reproduction en mémoire XML/set déjà exécutée par le spécialiste; détails dans xml_diagnosis.json. Le comparateur ne réécrit aucun chemin du document pour satisfaire ces tests.

## J13-003 — P2 — Audit statique couplé à une exigence d'état effectif

- LAB-01/03/04/05/06, 6.10.6 et 6.10.8 : dix écarts PASS → NEEDS_REVIEW, zéro faux FAIL binaire sur ces contrôles.
- Configuration : blocs services lignes 16–21 dans LAB-01/03/05, 19–24 en XML; groupes et deactivate aux lignes 2–16 du LAB-04. FTP reste seulement dans un groupe non appliqué; les mots de bannière ne sont pas des services.
- Attendu statique : zéro déclaration active après résolution, dans un snapshot committed complet, satisfait les procédures CIS pp.427/431 imprimées.
- Observé : _listener_state (rules.py:124) reçoit default=None, renvoie None pour absence prouvée; _listener_prohibited (:134) produit la revue. Les dispatchs :1378/:1380 ne distinguent pas l'objectif statique de l'arrêt d'un listener.
- Catégorie principale SCOPE_ERROR; secondaires AUDIT_RULE_ERROR/DEFAULT_VALUE_ERROR. Pas d'erreur de mapping d'entrée observée.
- Nuance : la page CIS 432 et les défauts généraux Juniper divergent pour FTP. La configuration usine DHCP est aussi une réserve d'état effectif. Les cinq FTP PASS sont donc conservés pour l'audit statique et isolés dans l'analyse de sensibilité, sans réécrire l'oracle.
- Proposition : expliciter la portée du verdict, traiter l'absence active qualifiée dans la portée statique, conserver les exigences opérationnelles distinctes; ne jamais injecter un défaut historique non vérifié.
- Régressions : committed complet versus candidate/partial, service actif, deactivate, priorité locale, groupe appliqué/non appliqué et bannière; les affirmations d'écoute réelle restent inconnues sans preuve.

## Limites légitimes et cas sans défaut démontré

6.7.3/LAB-01 et LAB-06 : LEGITIMATE_UNKNOWN. La présence du boot-server n'est pas une trace de résolution DNS/joignabilité OOB au démarrage. Les quatre absences de boot-server attendues FAIL concordent.

BGP/LAB-03 : six propriétés effectives ne sont pas matérialisées dans le contrat normalisé. L'adaptateur ne les résout pas lui-même. La trace d'audit observe le véritable code de résolution, 14 attributs concordants, deux clés effectives et un pair non protégé; le FAIL agrégé est justifié.

Trois labels de communautés sont descriptifs et non des identifiants de schéma. Les attributs sont comparés seulement quand la classe common/other identifie un objet unique, jamais par position ni par sa valeur attendue. Ces labels ne participent pas au dénominateur des faits comparables.

Aucune erreur certaine du corpus, de détection de format, de priorité des groupes, d'agrégation BGP ni de frontière IPv4/IPv6/instance n'est démontrée sur les cas ciblés. L'absence de commit check et de schéma 18.3R1.9 n'est pas transformée en preuve de validité de production. Les secrets sont volontairement fictifs; la réutilisation communauté/hostname est un piège de confidentialité utile, pas un motif pour invalider toutes les attentes CIS.
