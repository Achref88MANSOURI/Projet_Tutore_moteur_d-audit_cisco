# Livraison complète — NGINX Proxy Normalizer

Base : Phase 3 (parsing, normalisation, audit CIS et interface Config Studio). Tous les fichiers de la Phase 3 sont conservés à l'identique.

Ajouts : `corpus/validation-810/` contient les 810 scénarios synthétiques, les scripts de génération, collecte et validation, ainsi que les résultats de la campagne précédente. `docs/Rapport_Parsing_Normalisation_NGINX.md` contient le rapport académique.

## Démarrage Windows

Dans le dossier extrait `nginx-proxy-normalizer` :

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe webapp.py --port 8001
```

Ouvrir http://127.0.0.1:8001/. Voir README.md pour les autres commandes.

## Limites

Les résultats de validation inclus sont historiques, pas une nouvelle campagne. TTP et les interactions navigateur restent à qualifier ; validation native sur NGINX 1.26.3, non 1.28.x. Le corpus de 810 fichiers est synthétique. Aucune modification des moteurs, aucun PDF CIS ni environnement virtuel embarqué.
