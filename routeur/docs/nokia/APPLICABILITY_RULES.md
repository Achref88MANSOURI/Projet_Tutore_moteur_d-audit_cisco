# Applicabilité des prédicats Nokia

Les obligations globales de management restent applicables en l’absence de configuration, notamment la bannière, la journalisation, l’authentification distante et NTP. Les sous-critères liés à un objet ont un périmètre propre. Le format temporel Syslog exige une destination et le format horaire des journaux exige une politique dans leurs périmètres statiques respectifs. Les algorithmes SSH sans liste explicite exigent l’ensemble effectif d’algorithmes et le contexte FIPS.

Les contrôles BGP distinguent les pairs iBGP et eBGP selon leurs AS, le groupe et les surcharges. Le moteur traite un pair explicitement désactivé dans la hiérarchie BGP comme hors périmètre de session. Les cas dynamiques ou de confédération restent couverts par un diagnostic lorsqu’ils ne peuvent pas être qualifiés.

Les contrôles VPLS suivent l’inventaire des domaines. La FDB exige une limite configurée. Le sous-critère du catalogue portant sur les deux familles de snooping reste strict. Le LDP lié aux SDP peut rendre la source et l’authentification requises même si la configuration LDP de Base n’est pas présente.

L’absence confirmée de pair MSDP, de RA Base, de PIM, d’interface IGMP/MLD, de RSVP ou d’adresse IPv6 permet une inapplicabilité dans le sous-critère correspondant. Les conditions d’exploitation telles que le rôle du DR, la présence d’ASM ou l’appartenance au DODIN restent des informations externes lorsqu’elles sont nécessaires.

Un blocage structurel, une référence ambiguë ou un héritage non résolu sur une dépendance empêche la conclusion. Un défaut d’inventaire dans un autre domaine n’empêche pas un verdict indépendant. [Matrice des 42 règles](CONTROL_QUALIFICATION.csv)
