# Oracle IOS 15 v4.1.1 • phase 1

Version établie avant modification des règles. Pages imprimées du PDF local, décalage physique de +1. Chaque décision vise le prédicat indiqué. Le profil enrichi confronte configuration et observations. Le profil historique à 88 résultats juge exclusivement les déclarations persistantes avec preuve scellée. Un PASS sur cet ensemble n'établit pas l'absence de communautés implicites sur l'équipement.

## Qualification et portée

Un témoin positif exige une ligne typée ou un fait configuré qualifié. Un inventaire exhaustif opérationnel exige commande unique, identité sans contradiction, résultat exploitable sans diagnostic, déclaration complète et parseur exhaustif. Une ligne partielle peut prouver une violation explicite. Une réponse vide non reconnue, une déclaration seule, une ligne de compteurs ou un agent arrêté ne prouvent aucune suppression. Le parseur actuel ne certifie pas d'inventaire opérationnel vide. Un inventaire de configuration exige texte complet, transaction valide et couverture de la famille. Une preuve adverse sur le même objet suspend la conclusion. Un autre défaut autonome subsiste. Les dates sont déclaratives, sans arbitrage par la plus récente.

Dans la table, R désigne NEEDS_REVIEW. Une cible établie donne APPLICABLE même en R. Sinon la portée reste APPLICABILITY_UNKNOWN sauf exclusion démontrée. N/A donne NOT_APPLICABLE. Les commandes indiquent les sources admissibles, jamais des expressions à analyser dans une règle.

| CIS et page | Portée et prédicat | PASS | FAIL | N/A | R, conflits et limites |
|---|---|---|---|---|---|
| 1.5.1 p.69 | Désactiver le service inutile, selon besoin global. État typé de show snmp ou show snmp community | Inutile et arrêt observé | Inutile et activité observée | Besoin établi | Besoin inconnu, conflit ou état manquant. Besoin établi ne prouve pas disponibilité |
| 1.5.2 p.71 | Absence de la catégorie interdite du titre dans show snmp community. L'introduction de l'audit confond les deux noms, la vérification et la remédiation lèvent le doute | Inventaire qualifié sans la catégorie | Présence même inactive, ou déclaration scellée | Jamais | Inventaire insuffisant ou contradiction directe. Aucun nom restitué |
| 1.5.3 p.73 | Même test sur la seconde catégorie | Même preuve | Même témoin | Jamais | Même règle, indépendante de l'agent |
| 1.5.4 p.75 | Permissions des déclarations de communautés persistantes | Inventaire configuré qualifié sans RW | RW explicite | Jamais | Accès inconnu, couverture incomplète. Le stockage opérationnel ne dit rien des permissions |
| 1.5.5 p.77 | ACL pour chaque communauté, définition unique et peuplée | Liens résolus pour l'inventaire qualifié | Absence explicite de restriction ou violation configurée | Aucun objet dans le périmètre configuré qualifié et aucun témoin contraire | Lien, famille ou inventaire incomplet. Le contrôle de définition dépasse la vérification visuelle CIS |
| 1.5.6 p.79 | Si usage technique, ACL appropriée identifiable | Définition peuplée liée à SNMP via configuration ou groupe/communauté observé | Absence qualifiée de définition malgré usage | Désactivation établie | Conflit d'agent, usage ou attribution indéterminés. La politique de sources autorisées reste à vérifier |
| 1.5.7 p.81 | Si notifications nécessaires, présence de destination littérale distante traps/informs documentée, version et identité présentes, niveau explicite en v3 | Témoin configuré ou show snmp host qualifié et cohérent | Pas de FAIL par simple omission | Notifications déclarées inutiles | Besoin inconnu, agent arrêté malgré besoin, absence non concluante, conflit de destination, type, version, port explicite, niveau ou identité v3 comparable. Ne certifie ni autorisation ni livraison |
| 1.5.8 p.83 | Usage technique, activation des types SNMP génériques configurés | Type attendu activé | Désactivation explicite ou absence qualifiée selon règle existante | Désactivation du service établie | Conflit, usage ou couverture incertains. La destination ne prouve pas l'activation |
| 1.5.9 p.85 | Groupes v3, niveau priv, show snmp group ou périmètre des déclarations qualifiées | Tous les groupes concernés utilisent priv | Groupe faible non contredit | Inventaire qualifié sans groupe v3 | Conflit de groupe, niveau ou couverture inconnus. Ne prouve pas AES |
| 1.5.10 p.87 | Utilisateurs v3, identité par moteur et show snmp user | Inventaire exhaustif, tous AES128 ou supérieur | Témoin faible indépendant | Agent arrêté sans cible v3 contraire | Utilisateur persistant potentiellement omis, moteur ou algorithme incertain. Pas de déduction depuis le groupe |
| 3.1.4 p.156 | Interfaces IPv4 externes ou à risque, rx configuré | Cible connue et toutes les cibles rx avec classification complète ou sur-ensemble entièrement rx | Cible connue sans rx, absence qualifiée ou any, même classification partielle | Déclaration exhaustive vide sur inventaire éligible non vide et qualifié | Voir ci-dessous. Ni routage effectif ni état physique certifiés |

## Neuf déclarations SNMP

Chaque cellule indique la portée de 1.5.1 puis celle de 1.5.7. A signifie applicable, ? demande une clarification. La seconde question porte sur les notifications seules. La première englobe toutes les fonctions.

| Global / notifications | oui | non | inconnu |
|---|---|---|---|
| oui | N/A, A | N/A, N/A | N/A, ? |
| non | ?, ? contradiction | A, N/A | A, ? |
| inconnu | N/A déduit, A | ?, N/A | ?, ? |

Le couple historique non/oui reste transportable. Les deux contrôles demandent une clarification explicite, sans réinterpréter un ancien client qui aurait répondu pour le polling seul. Inconnu/oui implique un besoin, mentionné dans le motif, sans changer le JSON déclaré. T04 reste applicable et R, car aucun test de disponibilité métier ne peut être substitué à la preuve de destination. Les états contradictoires bloquent 1.5.6 et 1.5.8, jamais une violation RW autonome.

## Qualification uRPF

IOS 15 et version configurée cohérente, absence de conflit observé, couverture d'adressage puis de mode selon le prédicat. Référence à show version uniquement si décisif. Hors loopback, adresse IPv4, DHCP ou référence unnumbered. Un marqueur other ou static isolé ne suffit pas. Sous-interfaces et VRF sont conservées, y compris shutdown pour la politique persistante. Aucune déduction depuis NAT ou les adresses. Les noms sont natifs, exacts et uniques. L'union déduplique un chevauchement. Une sélection existante inéligible est non probante et demande correction. Une interface inconnue, une identité ambiguë ou une sélection non liée sont refusées.

T07b cible connue et R. T08 reste R, le vide ne prouve pas la topologie et le formulaire ne peut confirmer ce cas. T09 FAIL si absence qualifiée. T10a/b R sur conflit. T11 R, T12 FAIL, T13 R, T14 N/A, T15 et T16 R. T27/28 R sans rejeu de commandes. Sans aucune cible connue, le sur-ensemble rx n'établit qu'une propriété conditionnelle. En enrichi, R de portée inconnue jusqu’à déclaration. Le mode historique conserve son prédicat de couverture configurée sur un inventaire non vide qualifié. Un conflit pertinent interdit PASS dans les deux parcours.

## Motifs et références

CONTEXT_REQUIRED pour une déclaration accessible, CAPTURE_REQUIRED pour une observation manquante ou remplaçable, SOURCE_CONFLICT pour faits contradictoires, INVENTORY_INCOMPLETE pour défaut de couverture, EVIDENCE_INSUFFICIENT pour limite intrinsèque, RESOURCE_LIMIT à saturation. Les trois manuels restent MANUAL_CONTROL. Un instantané lie le texte sans authentification ni garantie de fraîcheur.

Cisco IOS 15M&T, [Configuring SNMP Support](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/snmp/configuration/15-mt/snmp-15-mt-book/nm-snmp-cfg-snmp-support.html), sections SNMP Notifications et Configuring the Device to Send SNMP Notifications, distingue destinataire et types activés. [Unicast RPF](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_urpf/configuration/15-mt/sec-data-urpf-15-mt-book.pdf#page=9), How Unicast RPF Works, décrit la consultation inverse de la FIB et CEF. Aucun modèle matériel précis n'est déduit.
