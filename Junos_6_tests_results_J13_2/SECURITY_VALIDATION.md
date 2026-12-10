# J13.2 — confidentialité et confiance

La reproduction pré-correction a mesuré 21 occurrences résiduelles du credential
synthétique LAB-06 dans une véritable transaction. Après correction, le probe
mesure **zéro occurrence dans le DTO entier**, avant toute protection du harnais.
Les public_response.json J13.2 sont les réponses du moteur, sans masquage ajouté.
Les sorties comparatives parsing/oracle conservent le masquage propre au harnais
historique, car elles observent volontairement des objets internes.

La découverte est sémantique : mots structurels et rôles littéraux sont distingués;
un nom de groupe ntp n'est pas l'ancêtre system/ntp; ascii-text/hexadecimal sont
des formes lexicales d'une clé. Les credentials sont identifiés avant résolution,
y compris dans les groupes non appliqués et déclarations inactives. Les URL sont
masquées, et leur mot de passe encodé/décodé est reconnu s'il est réutilisé ailleurs.

L'évaluation et la corrélation des observations utilisent l'identité interne.
La sérialisation publique protège les chemins/fichiers/identités/métadonnées;
les preuves pointent les chemins effectivement exportés. Le sceau producteur
couvre aussi la politique privée. Un document JSON importé ou une politique
retirée ne permet pas de lancer l'audit de confiance.

Les pseudonymes de communauté, compte et URI utilisent HMAC-SHA256 tronqué à
96 bits avec clé aléatoire de processus. Aucune clé n'est persistée ou ajoutée à
Git. Ils sont cohérents dans le processus/rapport; deux processus peuvent donner
des alias différents. La reproductibilité se mesure donc par faits/relations/
verdicts, pas par identité des octets d'alias après redémarrage. Les empreintes de
document restent des identifiants d'intégrité historiques, pas du chiffrement.

Les secrets courts ne déclenchent pas une substitution de lettres dans les clés
JSON ou la syntaxe. Les valeurs opaques contenant un secret court sans frontière
sont pseudonymisées en entier. Les marqueurs de présence, identifiants CIS,
classes de mot de passe et mots-clés restent structurels. Si un credential vaut
exactement un mot public Junos tel qu'une sévérité, son emploi structurel peut
rester lisible : ce n'est pas une occurrence dans un rôle de donnée secrète. Une
promesse d'absence de chaque caractère d'un secret d'un seul caractère serait
incompatible avec un JSON et une grammaire utilisables.

Vérifications : réutilisation hostname/description/bannière/compte/version/listes;
credentials multiples et courts/longs/spéciaux; classification SHA256/SHA512;
intégrité des pointeurs; invariance des verdicts quand seul le formatage d'export
est neutralisé; API Python, worker HTTP, DTO dashboard, CLI normalisation/audit,
HTML et contenu/noms des archives ZIP. Les erreurs de requête restent de type
ValidationError mais ne réimpriment pas l'entrée ni les noms de champs inconnus;
les commandes non supportées ne sont pas retournées telles quelles.

Un mutant désactivant la protection transversale est détecté. Les autres mutants
qualifient l'absence/complétude et le lien aux preuves. Aucun mécanisme ajouté ne
prétend authentifier l'origine ou la fraîcheur d'une capture manuelle.

Les objets syntaxiques et identités internes ne sont pas des DTO publics; aucun
nouveau journal/capture brute n'est persisté. Le contrôle visuel réel reste non
exécuté selon le choix utilisateur; le parcours JavaScript du dashboard et HTTP
est testé. Aucun credential réel n'a été envoyé à un service externe.
