# 4C — Audit CIS

## Référentiel et dépendances

Le PDF local CIS_NGINX_Benchmark_v3.1.0_(DEU_GER).pdf a été retrouvé dans Downloads
après les recherches initiales. SHA-256 :
`cd9485b2220c7420a0b83604612a24be65581421d55e9442d5da6a5a07ae9692`.
Consultation en lecture seule avec pypdf, sans copie du PDF ni export de son texte
dans le dépôt. Cible et profils relus pages imprimées 8 et 13–14 ; procédures des
40 contrôles relues entre les pages 17 et 146 ; descriptions TLS et délais relues
sur les pages pertinentes. Les rapports et CSV sont des synthèses originales.

Le catalogue conserve les 40 contrôles (36 L1, 4 L2), tous Manual.
CONTROL_DEPENDENCIES.csv décrit pour chacun les données normalisées, contextes,
applicabilité, critères statiques, incertitudes et preuves complémentaires.
audit/dependencies.py pilote effectivement les suspensions par dépendance.

## Corrections

Le blocage global « proxy HTTP simple sans aucune lacune » devient une décision
par constat. Une destination dynamique ne bloque plus keepalive_timeout ; un
cache inconnu ne bloque plus les paramètres core. Un include manquant reste
visible dans le constat de sa location et le verdict agrégé. Version 1.28.x,
complétude, références, parentés, cycles, métadonnées de défauts et groupes
d'écoute restent contrôlés. Les contrats invalides sont refusés.

Les délais, ACL, limites et logs HTTP sont évaluables pour gRPC. Les contrôles
2.5.4, 3.4, 4.1.9 et 4.1.10 fondés sur ngx_http_proxy_module ajoutent REVIEW sur
les autres modules, avec provenance du target. proxy_* ne prouve pas grpc_*.
Le TLS grpcs reste non qualifié ; une configuration mixte ne masque pas ce manque.

### TLS

- **4.1.4** vise bien les liaisons client et upstream dans le PDF. TLS 1.3 exclusif
  est vérifié sur ssl_protocols et proxy_ssl_protocols des routes HTTPS. Les
  destinations dynamiques/grpcs non qualifiées restent en revue.
- **4.1.5** : procédure centrée sur TLS 1.3 exclusif entrant ; description demandant
  aussi une préférence serveur désactivée. Le défaut officiel off est distingué
  d'un on explicite. ssl_ciphers ne sélectionne pas les suites TLS 1.3 ; aucune
  liste proxy_ssl_ciphers arbitraire n'est ajoutée. L'examen upstream relève
  notamment de 4.1.4 et des preuves opérationnelles.
- **4.1.6** : NA seulement pour les liaisons TLS qualifiées exclusivement TLS 1.3,
  ou pour une absence de TLS établie. Aucun fichier DH n'est lu.
- Les désaccords de virtual hosts/sessions restent en revue. Un ancien contrat
  sans groupes ne prouve pas la sélection sur un port partagé, même si un seul
  serveur porte ssl.
- **4.1.9/4.1.10** : paire client ou CA/nom dynamiques donnent REVIEW. L'absence
  d'une directive requise, verify off ou un upstream HTTP clair conserve un FAIL
  statique. Une paire statique ou une CA/identité déclarée satisfaisante ne prouve
  pas leur acceptation réelle par le backend : verdict final REVIEW.

Certains défauts décrits dans le benchmark divergent de NGINX 1.28, notamment
keepalive et protocoles. Les exigences CIS sont conservées ; les défauts techniques
proviennent des documents/sources NGINX de la version cible.

### Autres critères révisés

3.1 exige les six variables de la procédure et un format actif unique ; time_local
ou méthode/URI ne remplacent pas les champs requis. 3.2 ne transforme plus une
exception locale de logs sans criticité connue en FAIL ; la désactivation héritée
de http/server sur une route reste signalée. 3.3 réserve son indicateur positif
info aux destinations locales statiques. 3.4 garde les valeurs IP dynamiques non
qualifiées en revue. 5.1.1 ne prouve pas une fermeture IP avec satisfy any. Les
zones limit_req/limit_conn répétées ne donnent plus PASS par écrasement dans
un dictionnaire. Seuils métier, méthodes et contrôles système restent manuels.

## Validation

Suite finale : **222 réussites, aucun échec ni ignoré** ; 23 tests HTTP inclus.
Attentes indépendantes conformes/non conformes/incomplètes/ambiguës/NA, surcharges,
inconnues sans impact, valeurs dynamiques et contrats historiques. Mutations de
délais, protocoles entrants/upstream, préférence, identité/vérification, HSTS, ACL,
zones et dry-run. Les références normalisées corrompues restent refusées.

810 contrats et 810 audits de 40 contrôles, 810 parités ; aucune exception,
inconnue ou diagnostic sur ce corpus. Verdicts finaux : 1350 PASS, 5229 FAIL,
23796 REVIEW, 2025 NA, soit 32400 décisions. La baseline ne produisait que
729 audits (29160 décisions) : ces totaux ne sont pas des taux de conformité.
La hausse des NA provient d'une absence de TLS démontrée sur des sockets/routes
explicites ; elle ne sécurise pas le transport clair.

PASS final reste limité aux critères de délais et tampons déjà bornés. Les autres
indices positifs restent REVIEW sans preuve externe. Aucun verdict n'est inventé
par l'interface. NGINX natif, négociations TLS et validation sur production restent
non vérifiés : voir REMAINING_LIMITATIONS.md.
