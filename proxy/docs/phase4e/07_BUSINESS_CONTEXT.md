# ProxyAuditContextV1

Le modèle et son schéma JSON sont indépendants de ProxyContractV1. Les champs sont facultatifs. Une liste explicitement vide exprime une politique vide. Les ports, adresses numériques, CIDR, méthodes, unités, bornes et dates sont validés. Les clés du dictionnaire `scopes` désignent les identifiants du contrat normalisé courant et doivent être reliées au bon export. Après modification structurelle de la configuration, vérifier les identifiants avant de réutiliser le contexte. `frontend_tls` s'applique aux scopes server.

```json
{
  "schema_version": "1.0",
  "approved_listeners": [{"address":"192.0.2.10","port":443,"transport":"tcp"}],
  "scopes": {
    "s3": {"frontend_tls":"nginx"},
    "s4": {
      "critical_logging":true,
      "allowed_methods":["GET","HEAD"],
      "max_body_bytes":1048576,
      "rate_limit":{"requests":10,"period":"second","max_burst":20}
    }
  }
}
```

API Python `audit_normalized(normalized, context=policy, level=2)`. `policy` peut être un modèle validé, un dictionnaire ou du JSON. La CLI lit un éventuel fichier fourni explicitement.

```powershell
python -m nginx_proxy.audit normalized.json --context approbations.json --output audit.json
```

Le modèle couvre aussi les modules nécessaires, la topologie TLS et le transport upstream, la chaîne Real IP, les réseaux ACL, les niveaux de logs, les plages de délais en ms, et les seuils de connexions. Les comparaisons bornées figurent dans `business_policy.checks`. Les critères CIS utilisent les approbations uniquement quand elles correspondent à un besoin explicite du contrôle.

Une exception nécessite identifiant CIS, scope, justification et période de validité ainsi qu'une date `as_of` explicite. La sortie expose la période et son état. La justification reste dans le fichier métier d'origine pour limiter l'export de texte libre. Les exceptions ne remplacent pas les verdicts CIS. Aucun changement d'interface requis.
