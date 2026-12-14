# Arbitrages documentaires

| Sujet | Constat | Traitement V1 |
|---|---|---|
| Profil de démarrage et défauts | Les variantes usine et hors usine de W0 divergent pour Telnet et les VTY. | Seules les directives explicites reconnues sont évaluées. Aucune inversion automatique de disable et enable. |
| Indices de transcription | EV-001 et les anciennes références n’utilisent pas toujours les mêmes numéros L. | Chercher la directive dans la section ou la page indiquée du volume. Les numéros de ligne sont propres à la transcription. |
| Authentification et confidentialité | Un groupe privacy n’atteste ni la méthode d’un utilisateur ni l’exclusivité de v3. | MP-12 à MP-14 sont distincts. Les versions actives et la couverture exhaustive des identités restent différées. |
| Valeurs par défaut SNMP | Le blocage par défaut est décrit dans M p. 542. | MP-32 et MP-33 exigent une preuve d’activation et distinguent fenêtre, nombre d’échecs et durée de blocage. |
| NETCONF | Les ports 22 et 830 peuvent coexister selon M p. 638. | Conserver les deux chemins. Un accès autorisé ne neutralise pas un second accès interdit. |
| Filtre de routes | I p. 223–224 distingue ACL inexistante, vide et options non prises en charge. | CP-23 et CP-24 ne valident jamais une référence manquante, vide ou ambiguë. Une ACL non résolue donne NV et ne démontre pas le rejet des routes. |
| Exemple du guide I p. 214 | La politique déclarée est nommée example et la référence entrante est P. Le comportement illustré porte notamment sur le marquage. | Interdire toute jointure par proximité. DP-03 exige un chemin dont les noms correspondent. Aucun verdict sur le rejet du trafic. |
| MBGP | W3 p. 419 distingue maintien de session et refus de routes supplémentaires avec alert-only. Les exemples AR ne déterminent pas le comportement unicast de la cible. | CP-03 vérifie uniquement le seuil MBGP, sans extrapolation. |
| Priorité locale | I p. 61 applique le minimum des plafonds ARP. I p. 634 donne priorité à la vue interface pour les extensions IPv6. | Ne pas utiliser une règle universelle de priorité. DP-04 vise la consigne globale. DP-20 à DP-22 résolvent la vue locale en premier. |
| Validation des sources | I p. 578–579 décrit un contrôle de validité de source. La preuve URPF concerne une autre gamme. | Aucun verdict URPF sur la base de ip verify source-address. |
| DAD, RA et ND | La reprise après conflit, le DAD initial, le Hop Limit et RA Guard portent sur des mécanismes différents. | Ne pas les fusionner. Les seuils d’attaque ND restent par type de message. |
| Sources de durcissement | Les recommandations R022 et DoD ne définissent pas à elles seules les commandes ni la politique du site. | Les preuves techniques doivent toutes viser la release R023. Les seuils locaux restent des paramètres. |
