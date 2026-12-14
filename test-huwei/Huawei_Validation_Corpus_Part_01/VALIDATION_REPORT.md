# Validation documentaire et logique — provisoire

- ZIP source CRC réussi. Inventaire des fichiers, empreintes SHA-256 et classification des candidats. Les fichiers Git et données opérationnelles ne sont pas des configurations validées.
- 29 cfg/conf examinés; setup.cfg Python exclu; NAPALM contient des mocks Cisco. R012 vrp-ir et eNSP hors cible. Les scripts NE40E et HTML M1A ne sont pas des exports R023.
- Références : Basic Configuration R023 (copie Scribd, scripts CLI login/SSH/default config, table 1-27) ; System Management R023 (extraits NTP, SNMP p.554, NETCONF pp.637-638, Syslog pp.738-739). Les références sont consignées par ligne. Les syntaxes exportées et celles de procédure ne sont pas toujours identiques.
- Vérifications Python exécutées : IPv4 et masques, existence des interfaces source et des ACL référencées, partition des plages VTY, structure début/fin; réussies sur les cinq fichiers. Cela ne prouve pas la validité CLI exhaustive.
- Les scénarios sont partiels : aucun mot de passe, clé chiffrée ou valeur par défaut fabriquée. La variante legacy peut nécessiter WEAKEA; aucun package, matériel ou licence simulé. Les comptes et SNMPv3 ne sont pas démontrés utilisables. Le groupe SNMP et les destinations de logs ne prouvent pas authPriv ni réception.
- Aucun test TTP, moteur, matériel ni comparaison au catalogue. Le statut de chaque règle V1 reste non mappé. Les verdicts locaux ne valent pas verdicts V1.
