# Validation documentaire et structurelle

Les configurations sont synthétiques. Contrôles programmatiques effectués: adresses IP, masques, marqueurs de début/fin, références ACL, classificateur, comportement, politique, VRF et interface source. Aucun test TTP, VRP ou moteur. Les interfaces physiques, valeurs limites, variantes de syntaxe et valeurs par défaut restent à vérifier.

- CFG-11: 38 lignes, 5 prédicats, références ACL/classificateur/comportement/politique/VRF/interface vérifiées lorsque présentes.
- CFG-12: 39 lignes, 5 prédicats, références ACL/classificateur/comportement/politique/VRF/interface vérifiées lorsque présentes.
- CFG-13: 47 lignes, 4 prédicats, références ACL/classificateur/comportement/politique/VRF/interface vérifiées lorsque présentes.
- CFG-14: 41 lignes, 5 prédicats, références ACL/classificateur/comportement/politique/VRF/interface vérifiées lorsque présentes.
- CFG-15: 68 lignes, 7 prédicats, références ACL/classificateur/comportement/politique/VRF/interface vérifiées lorsque présentes.

Sources R023 consultées (copies tierces) :
- https://www.scribd.com/document/736040080/ — R023 Basic Configuration
- https://www.scribd.com/document/736040114/ — R023 System Management
- https://www.scribd.com/document/736277582/ — R023 IP Services
- https://www.scribd.com/document/736277708/ — R023 LAN Access and MAN Access

IP Services: sections ARP statique, proxy ARP, vieillissement ARP, ND/RA (pp. 137–139), limites ND, ACL et classification (pp. 214–215), exemples VRF. LAN Access: exemples VLAN et STP pp. 240–242, 258. Ne pas confondre référence résolue avec efficacité du filtrage. DAD désactivé est volontaire, hors VRRP. Vérification des valeurs par défaut impossible.
