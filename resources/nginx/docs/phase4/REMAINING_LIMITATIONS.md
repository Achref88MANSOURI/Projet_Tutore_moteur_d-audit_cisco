# Limites restantes

- **NGINX 1.28.x natif non vérifié.** 810 fichiers traités, sans prétendre qu'ils
  ont tous été validés nativement sous cette version. Aucun serveur démarré.
- **Corpus synthétique.** Oracles manuels indépendants du générateur/backend,
  sans corpus de production ni mesure générale de précision.
- **Syntaxe et registre partiels.** Les contextes des familles projetées, des ajouts
  et de certaines directives réseau/proxy sont vérifiés, sans validation native
  exhaustive des arguments ou modules. Zéro inconnue ici ne couvre pas tout NGINX.
- **Données dynamiques.** map/geo/types inventoriés sans résolution de variables
  ou regex. Valeurs map/geo hors liste sûre masquées avec état redacted : ordre
  et provenance conservés, export intégral des valeurs non revendiqué.
- **Incertitude.** Le ciblage des namespaces standard suppose leur sémantique
  NGINX documentée ; extension non classifiable large dans son contexte et
  descendants, load_module global. Anciens diagnostics sans scope globaux.
  Complétude déclarée et absence de capture ne prouvent jamais une absence réelle.
- **Héritage.** Groupes explicitement recensés seulement. if/stream/mail/
  split_clients, modules tiers et sélection complète des locations non qualifiés.
- **TLS.** Sockets numériques exacts, ordre et defaults conservés ; hostname
  d'écoute, wildcard/adresse, port absent, divergences et bibliothèque inconnue
  restent prudents. Un serveur lié à plusieurs sockets peut recevoir une
  projection plus prudente qu'une analyse par connexion. Les suites réellement
  négociées ne sont pas prouvées par ssl_ciphers.
- **Modules upstream.** Vérifications HTTP communes possibles sur gRPC ; critères
  spécifiques proxy HTTP non transposés à grpc/fastcgi/etc. grpcs reste à qualifier.
- **Opérationnel exclu.** Aucun certificat/clé référencé ouvert, aucune permission,
  identité Linux, chaîne CA, OCSP, mTLS, compilation ou transaction inspectée.
  Politiques CIDR/méthodes/seuils, criticité et exceptions locales restent manuelles.
  Un PASS statique n'est jamais une certification opérationnelle.
- **Contrat.** Anciens JSON lisibles ; anciens lecteurs stricts à mettre à jour
  pour Issue/Effective/listener_groups. Contrat non signé, attendu d'un normaliseur
  de confiance. Intégrité relationnelle ne prouve pas vérité ou authenticité.
- **Secrets.** Masquage par minimisation, sans détecteur exhaustif. Fournir des
  configurations autorisées et assainies ; les sorties peuvent contenir chemins,
  noms et URI sensibles. Les campagnes n'exportent que compteurs et empreintes
  du corpus synthétique, pas ses arguments de configuration.
- **Interface.** 23 tests HTTP réussis, test navigateur bloqué faute de Playwright.
  Aucun succès visuel revendiqué. Encodages Windows hors UTF-8 non corrigés ;
  la qualification utilise explicitement UTF-8. Aucune persistance des imports ajoutée.

PDF CIS consulté localement sans redistribution. Aucun original du corpus ni
fichier routeur/ modifié, aucun push et aucune collecte opérationnelle développée.
