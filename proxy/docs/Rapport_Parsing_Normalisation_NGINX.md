# Parsing et normalisation des configurations NGINX

**Projet tutoré — Audit et analyse de configuration de routeurs, proxies et SD-WAN**  
**Périmètre :** reverse proxy HTTP/HTTPS NGINX — version cible 1.28.x

## 1. Présentation de NGINX

NGINX est un logiciel pouvant jouer plusieurs rôles : serveur web, reverse proxy et répartiteur de charge (*load balancer*). Dans le cadre de ce projet, l'étude se concentre sur son utilisation en tant que reverse proxy HTTP/HTTPS.

Un reverse proxy reçoit les requêtes des clients, sélectionne le serveur applicatif auquel les transmettre, puis retourne les réponses aux clients. Il permet notamment de centraliser la gestion des connexions, le chiffrement TLS, la distribution du trafic et certaines mesures de sécurité.

```mermaid
flowchart LR
    A[Clients] --> B[Reverse proxy NGINX]
    B --> C[Serveur applicatif 1]
    B --> D[Serveur applicatif 2]
```

La configuration de NGINX décrit les services exposés, les règles de transmission du trafic et les paramètres de fonctionnement du proxy.

## 2. Familles de paramètres de configuration

Les directives NGINX sont regroupées par domaine fonctionnel afin de faciliter leur extraction et leur normalisation. Le tableau suivant reprend les dix familles retenues dans le projet, avec des exemples représentatifs.

| Famille | Éléments généralement configurés | Exemples de directives |
|---|---|---|
| Système (`system`) | Compte de service, processus et ressources | `user`, `worker_processes`, `worker_connections`, `load_module` |
| Réseau (`network`) | Adresses et ports d'écoute, noms de domaine, résolution DNS | `listen`, `server_name`, `resolver`, `http2` |
| Routage HTTP (`routing`) | Redirections, réécriture des URI et traitement des ressources | `return`, `rewrite`, `try_files`, `error_page` |
| Serveurs backend (`upstream`) | Groupes de serveurs, répartition de charge et disponibilité | `server`, `least_conn`, `ip_hash`, `keepalive` |
| Proxy (`proxy`) | Destination des requêtes, en-têtes transmis, cache et temporisations backend | `proxy_pass`, `proxy_set_header`, `proxy_cache`, `proxy_read_timeout` |
| Chiffrement (`tls`) | Protocoles TLS, certificats, clés et vérification des serveurs backend | `ssl_protocols`, `ssl_certificate`, `ssl_certificate_key`, `proxy_ssl_verify` |
| Journalisation (`logging`) | Journaux d'accès et d'erreurs, format des événements | `access_log`, `error_log`, `log_format` |
| Contrôle d'accès (`access`) | Restrictions par adresse IP et authentification | `allow`, `deny`, `auth_basic`, `auth_request` |
| Limites de trafic (`limits`) | Taille des requêtes, délais, nombre de connexions et débit de requêtes | `client_max_body_size`, `keepalive_timeout`, `limit_conn`, `limit_req` |
| En-têtes HTTP (`headers`) | En-têtes de réponse et exposition des informations du serveur | `add_header`, `server_tokens` |

Ces familles correspondent à l'organisation du registre du normaliseur (`registry.py`). Elles ne constituent pas une liste exhaustive de toutes les directives NGINX. Par exemple, le bloc `limit_except` permet également de restreindre certaines méthodes HTTP ; il est identifié structurellement par le projet.

## 3. Structure des fichiers de configuration

### 3.1. Organisation des fichiers

NGINX dispose d'un fichier de configuration principal, généralement situé dans `/etc/nginx/nginx.conf` sous Linux. Celui-ci peut inclure des fichiers secondaires à l'aide de la directive `include`.

Exemple d'organisation possible (les chemins varient selon l'installation) :

```text
/etc/nginx/
├── nginx.conf                 # Configuration principale
├── conf.d/
│   ├── app.conf               # Configuration d'un service
│   └── api.conf               # Configuration d'une API
├── sites-enabled/             # Virtual hosts, selon la distribution
├── snippets/                  # Paramètres réutilisables
└── mime.types                 # Correspondances de types de contenu
```

L'export suivant rassemble dans un seul document texte les fichiers de configuration lus par NGINX lors de la vérification :

```bash
sudo nginx -T > nginx-full-config.txt
```

Cette commande conserve les chemins des fichiers sources dans des marqueurs de section. Elle constitue une source adaptée à la collecte pour le normaliseur. Elle reflète les fichiers relus sur disque, et non nécessairement la configuration déjà chargée par les processus en cours d'exécution.

Le projet accepte trois formats d'entrée : un fichier texte unique, un ensemble de fichiers avec leurs chemins relatifs, ou une sortie `nginx -T`.

### 3.2. Organisation hiérarchique des directives

La configuration NGINX repose sur des directives simples, terminées par un point-virgule, et des blocs délimités par des accolades. Les blocs définissent les contextes dans lesquels les directives s'appliquent.

```text
main (contexte global)
├── events
└── http
    ├── upstream
    │   └── Serveurs backend
    └── server (virtual host)
        ├── location /
        └── location /internal/
```

| Contexte | Rôle |
|---|---|
| `main` | Paramètres généraux du processus NGINX. |
| `events` | Gestion des connexions. |
| `http` | Paramètres communs aux services HTTP/HTTPS. |
| `upstream` | Définition d'un groupe de serveurs backend. |
| `server` | Définition d'un hôte virtuel et de ses points d'écoute. |
| `location` | Traitement des requêtes selon leur URI. |

Exemple simplifié de configuration :

```nginx
worker_processes 1;
events {
    worker_connections 256;
}
http {
    keepalive_timeout 10s;

    upstream backend {
        server 127.0.0.1:9001;
        server 127.0.0.1:9002;
    }

    server {
        listen 8080;
        server_name app.example.test;

        location / {
            proxy_pass http://backend;
        }

        location /internal/ {
            allow 192.0.2.0/24;
            deny all;
            proxy_pass http://backend;
        }
    }
}
```

Cet exemple montre que la signification d'une directive dépend de son contexte. Certaines directives peuvent être héritées d'un bloc parent ou redéfinies dans un bloc enfant. L'ordre de certaines directives, notamment les règles `allow` et `deny`, doit également être conservé.

## 4. Méthodologie de parsing et de normalisation

L'approche retenue repose sur une chaîne de traitement hybride combinant Python et la bibliothèque TTP (*Template Text Parser*).

```mermaid
flowchart TD
    A[Fichiers NGINX ou export nginx -T] --> B[Analyse structurelle Python]
    B --> C[Extraction TTP par famille]
    C --> D[Normalisation des paramètres]
    D --> E[Validation du contrat ProxyContractV1]
    E --> F[Fichier JSON normalisé]
```

| Étape | Fonctionnement général |
|---|---|
| 1. Analyse structurelle | Identifier les directives, leurs arguments et les blocs imbriqués. Résoudre les inclusions à partir des fichiers fournis et conserver les positions sources. |
| 2. Parsing TTP | Appliquer les templates spécialisés aux directives préalablement délimitées par Python et extraire les paramètres reconnus par famille. |
| 3. Normalisation | Organiser les informations dans une représentation commune, convertir certaines valeurs en types standardisés, relier les éléments de configuration et traiter les héritages pris en charge. |
| 4. Validation et export | Vérifier la structure des données avec Pydantic selon le contrat `ProxyContractV1`, puis produire un fichier JSON. |

TTP n'est pas utilisé seul pour interpréter la syntaxe NGINX. La reconnaissance des accolades, des contextes et des inclusions est assurée par Python. Un backend Python de référence est également disponible pour tester la chaîne indépendamment de TTP.

## 5. Hiérarchie du code développé

La structure ci-dessous reprend les fichiers réellement présents dans le dépôt. Seuls les composants liés au parsing et à la normalisation sont représentés.

```text
nginx-proxy-normalizer/
├── nginx_proxy/
│   ├── __init__.py               # Point d'accès au moteur
│   ├── __main__.py               # Lecture des entrées et export JSON
│   ├── syntax.py                 # Analyse structurelle et inclusions
│   ├── extraction.py             # Extraction des directives avec TTP
│   ├── registry.py               # Familles, directives et règles d'héritage
│   ├── templates/
│   │   ├── system.ttp
│   │   ├── network.ttp
│   │   ├── routing.ttp
│   │   ├── upstream.ttp
│   │   ├── proxy.ttp
│   │   ├── tls.ttp
│   │   ├── logging.ttp
│   │   ├── access.ttp
│   │   ├── limits.ttp
│   │   └── headers.ttp
│   ├── engine.py                 # Moteur de normalisation
│   └── models.py                 # Contrat ProxyContractV1 (Pydantic)
├── schemas/
│   └── proxy_contract_v1.schema.json
├── corpus/
│   ├── synthetic/                # Configurations de test
│   └── SOURCES.md                # Sources d'inspiration
├── examples/                     # Exemples de JSON normalisés
├── tests/
│   └── test_normalizer.py         # Tests du parsing et de la normalisation
├── docs/
│   └── VALIDATION.md
└── requirements.txt
```

Le fichier `registry.py` centralise les directives prises en charge et leur association aux familles. Chaque famille possède un template TTP. Le fichier `engine.py` rassemble ensuite les informations extraites dans le modèle de données défini par `models.py`.

## 6. Structure du JSON normalisé

Le contrat `ProxyContractV1` fournit une représentation structurée de la configuration, en conservant les relations entre ses différentes parties.

| Élément | Contenu |
|---|---|
| `scopes` | Contextes de configuration et relations parent-enfant. |
| `facts` | Directives reconnues, famille, arguments et valeurs normalisées. |
| `effective` | Références vers les valeurs explicites ou héritées, au sein des contextes. |
| `includes` | Fichiers inclus et résultats de leur résolution. |
| `unknown` | Directives non reconnues, sans export de leurs arguments. |
| `diagnostics` | Informations sur les lacunes et les difficultés de traitement. |

Par exemple, la directive `keepalive_timeout 10s;` devient un fait rattaché à son contexte HTTP, avec une durée exprimée en millisecondes. L'extrait suivant est tiré de `examples/multifile.normalized.json` (champs sélectionnés) :

```json
{
  "id": "d6",
  "scope_id": "s2",
  "domain": "limits",
  "directive": "keepalive_timeout",
  "source": {
    "file": "/etc/nginx/nginx.conf",
    "line": 7
  },
  "args": ["10s"],
  "milliseconds": 10000
}
```

Cette représentation permet d'accéder directement aux données structurées, tout en conservant leur origine. Une valeur inconnue ou un héritage non résolu n'est pas remplacé arbitrairement par une valeur par défaut.

## 7. Corpus et validation

Un corpus indépendant du dépôt principal contient 810 configurations synthétiques de laboratoire, réparties en dix architectures : reverse proxy classique, load balancing, WebSocket, API Gateway, hôtes virtuels multiples, SPA et API, upstream TLS/mTLS, gRPC, caching et accès administratif restreint. Chaque architecture comprend 81 variantes.

| Vérification | Résultat consigné |
|---|---:|
| Configurations du corpus | 810 |
| Validation syntaxique native `nginx -t` | 810/810 |
| Exécution du parsing et de la normalisation | 810/810 |
| Configurations contenant des directives non reconnues | 162 |
| Configurations comportant des diagnostics de normalisation | 81 |

Les tests natifs ont utilisé NGINX 1.26.3, après adaptation des chemins et des certificats pour le laboratoire. La campagne de normalisation a utilisé le backend `python-reference`. La validation de TTP et la qualification sur NGINX 1.28.x restent à réaliser.

Le corpus représente des scénarios réalistes générés pour les tests, et non des captures de production. Les résultats attestent l'exécution de la chaîne de traitement sans exception sur ces entrées ; ils ne démontrent pas encore la fidélité exhaustive de l'extraction ni de la normalisation.

## 8. Limites et perspectives

Les principaux axes d'amélioration concernent la prise en charge des directives non reconnues, l'interprétation des blocs complexes (`map`, `if`, etc.), les règles d'héritage propres à chaque module et les valeurs par défaut dépendantes de la version. Une campagne sur des configurations publiques indépendantes et une comparaison des résultats TTP avec des données de référence permettront de mieux évaluer la fidélité du normaliseur.

## Références

- Documentation NGINX : [Structure et gestion des fichiers de configuration](https://docs.nginx.com/nginx/admin-guide/basic-functionality/managing-configuration-files/), [Reverse proxy](https://docs.nginx.com/nginx/admin-guide/web-server/reverse-proxy/) et [Options de ligne de commande](https://nginx.org/en/docs/switches.html).
- Documentation TTP : <https://ttp.readthedocs.io/en/latest/>.
- Dépôt local `nginx-proxy-normalizer-phase3-ui.zip` : `nginx_proxy/`, `schemas/`, `examples/multifile.normalized.json`, `docs/VALIDATION.md` et `corpus/SOURCES.md`.
- Corpus `nginx-corpus-810.zip` : `README.md`, `manifest.csv`, `validation.csv` et `validation_summary.json`.
