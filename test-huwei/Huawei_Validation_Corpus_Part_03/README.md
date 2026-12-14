# Partie 3 — Forwarding Plane (provisoire)

Cinq snapshots synthétiques partiels, ciblant R023, sans en-tête de version inventé. Non destinés au déploiement. Les politiques et prédicats locaux ne correspondent pas encore au schéma du moteur. Ne pas interpréter les résultats comme une validation des 69 règles.

- CFG-11: Bordure IPv4 avec politique anti-usurpation ciblée et voisin statique
- CFG-12: IPv6 : transit sans RA, LAN avec RA, DAD désactivé volontairement sur un troisième lien
- CFG-13: Deux VRF distinctes, politique de trafic liée à TENANT-A
- CFG-14: Routeur multiservice L2/L3 avec VLAN, STP et interface volontairement exclue de STP
- CFG-15: Bordure mixte : Syslog/NTP, eBGP et politique de trafic trop permissive

Inventaire source repris de la partie 2, non recompté.
