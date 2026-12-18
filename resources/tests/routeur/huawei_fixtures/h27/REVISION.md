# Revue H27 — révision 2.0

Corrections et améliorations des scénarios (sans modifier le parseur) :
- 01 : liste de chiffrements SSH alignée sur l’exemple usine, maximum VTY 15 et intervalle 0–14 cohérents.
- 02 : liaison du schéma AAA OPS au domaine default_admin, déclaration explicite de l’utilisateur SSH, NTP configuré en client sans service serveur.
- 03 : ajout de la source FTP et du répertoire autorisé ; combinaison des services Telnet/FTP conservée comme hypothèse à confirmer à l’export. Le scénario reste intentionnellement faible.
- 04 : ajout du réseau de transit à OSPF et d’une annonce BGP du LAN (forme BGP à confirmer).
- 05 : ajout des familles BGP propres aux deux VPN et de l’import des routes connectées, afin de représenter l’annonce des préfixes clients.
- 06 : nombre de VTY explicite. La syntaxe VRRP/VLAN a été rapprochée des exemples R023.
- Tous : privilège console 3 documenté, maximum VTY explicite et oracles recalés.

Les améliorations de scénario ne constituent pas toutes des corrections de syntaxe invalide : elles rendent les intentions plus cohérentes. Les chemins, cartes, licences, secrets factices, voisinages et accessibilité externe restent non validés. La configuration ne peut pas être considérée comme importable sur un routeur. Aucun export réel ni test TTP n’a été exécuté. Les marques de défaut à l’export restent inconnues. L’exhaustivité n’est pas revendiquée.

Vérifications locales : hashes des configs et oracles, nombre de lignes, couverture des commandes non structurelles et parenté exacte des oracles. 464 lignes, 343 assertions, 78 occurrences étiquetées défaut documenté à rendu synthétique.
