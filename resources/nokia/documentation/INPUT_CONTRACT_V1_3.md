# Contrat d’entrée Nokia V1.3

Le moteur d’audit traite tout JSON natif Nokia accepté comme une configuration **complète de SR OS 25.7**. Le fichier reste l’unique entrée. Le document normalisé conserve la provenance observée et son empreinte SHA-256. L’audit ajoute `assumed_release = "25.7"`, `completeness = "assumed_complete"`, `completeness_basis = "input_contract"` et `operational_state_verified = false`. Le champ `observed_release` reste distinct.

Le décodeur exige la forme JSON native `nokia-conf:configure` et refuse les documents ambigus ou dont la racine appartient à un autre format. Les métadonnées libres de l’export, les noms de fichiers et les valeurs des descriptions ne servent pas à identifier une version. Les incompatibilités de forme ou de type qui n’affectent qu’une dépendance restent diagnostiquées localement.

Une propriété explicite obligatoire manque lorsqu’aucun niveau autorisé ne la fournit. Une propriété effective peut être fournie par le contexte de défaut 25.7 dûment qualifié. La complétude présumée permet aussi de conclure à l’absence de cibles dans le périmètre d’un contrôle conditionnel.

Pour la campagne de validation, le contrat s’applique aux configurations SPLab issues de 26.3.R2 et aux fragments VPLS. Cette hypothèse expérimentale vaut uniquement pour leur évaluation dans le moteur. Les résultats restent des verdicts de configuration.
