# Arborescence finale à trois niveaux

Dossiers de travail visibles au 18 décembre 2026, avec les fichiers de la racine. Git, les caches et les dépendances installées sont laissés en place. Les contenus privés et temporaires ne sont pas développés.

~~~text
network-config-normalizer-ttp/
├── .codex/
│   └── agents/
├── .gitignore
├── .pytest_cache/
├── .venv/
├── __pycache__/
├── AGENTS.md
├── proxy/
│   ├── .phase4-tools/
│   ├── .pytest_cache/
│   ├── __pycache__/
│   ├── nginx_proxy/
│   │   ├── __pycache__/
│   │   ├── audit/
│   │   └── templates/
│   ├── schemas/
│   └── web/
├── README.md
├── resources/
│   ├── cisco/
│   │   ├── ios15/
│   │   └── iosxe17/
│   ├── codex/
│   ├── documentation/
│   │   ├── proxy/
│   │   └── routeur/
│   ├── huawei/
│   │   ├── corpora/
│   │   ├── documentation/
│   │   ├── integration_packages/
│   │   ├── results/
│   │   └── validation/
│   ├── juniper/
│   │   ├── corpora/
│   │   ├── documentation/
│   │   ├── references/
│   │   └── results/
│   ├── manifests/
│   ├── nginx/
│   │   ├── corpus/
│   │   ├── docs/
│   │   ├── examples/
│   │   └── scripts/
│   ├── nokia/
│   │   ├── corpora/
│   │   ├── documentation/
│   │   ├── integration_packages/
│   │   └── results/
│   ├── private/
│   ├── tests/
│   │   ├── proxy/
│   │   └── routeur/
│   └── tools/
├── routeur/
│   ├── .codex/
│   │   └── agents/
│   ├── .pytest_cache/
│   ├── .venv/
│   ├── __pycache__/
│   ├── audit/
│   │   ├── __pycache__/
│   │   ├── catalog/
│   │   ├── mappings/
│   │   ├── resolvers/
│   │   └── rules/
│   ├── huawei/
│   │   ├── __pycache__/
│   │   ├── audit_v1/
│   │   ├── audit_v2/
│   │   └── data/
│   ├── juniper/
│   │   ├── __pycache__/
│   │   └── data/
│   ├── nokia/
│   │   ├── __pycache__/
│   │   └── catalog/
│   ├── normalizer/
│   │   ├── __pycache__/
│   │   ├── common/
│   │   └── domains/
│   ├── parser/
│   │   └── __pycache__/
│   ├── reporting/
│   │   └── __pycache__/
│   ├── schemas/
│   │   └── __pycache__/
│   ├── show_parsers/
│   │   └── __pycache__/
│   ├── templates/
│   │   ├── cisco_ios/
│   │   ├── huawei_vrp8/
│   │   └── upstream/
│   ├── web/
│   └── wheelhouse/
└── tmp/
    └── j132-baseline/
        └── source/
~~~

Les fichiers détaillés figurent dans REPOSITORY_INVENTORY.csv et les déplacements dans MIGRATION_MAP.csv. Le chemin résiduel tmp/j132-baseline/source/routeur/.venv est conservé pour ne pas déplacer un environnement Python existant.
