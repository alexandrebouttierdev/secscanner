# Spécifications fonctionnelles et techniques

## Scanner DevSecOps multiplateforme en Go

**Document de référence pour démarrer le projet avec Claude Code**\
**Version :** 0.1 --- conception initiale\
**Date :** 9 décembre 2026\
**Statut :** spécifications de conception --- certains points restent à
arbitrer

------------------------------------------------------------------------

## 1. Objectif du projet

Développer une application locale de scan de sécurité DevSecOps,
multiplateforme, écrite principalement en **Go**, avec une interface
utilisateur en terminal (**TUI**) construite avec Bubble Tea.

L'application doit analyser un dépôt de code ou un projet local à l'aide
: - de moteurs intégrés développés en Go ; - d'outils spécialisés
externes installés localement ; - d'un modèle commun de résultats ; -
d'un historique persistant ; - d'une comparaison des scans dans le temps
; - d'un suivi durable des vulnérabilités.

Le produit vise à fournir une expérience unifiée pour lancer les
analyses, consulter les résultats, suivre les vulnérabilités et mesurer
leur évolution.

### Principes directeurs

1.  **Local-first** : les analyses et les données restent sur la machine
    de l'utilisateur.
2.  **Multiplateforme** : Linux, Windows et macOS dès le MVP.
3.  **Sécurité par défaut** : pas d'exécution du dépôt analysé, pas de
    shell, pas d'élévation de privilèges, pas de secrets dans les logs.
4.  **Résilience** : un moteur indisponible ou défaillant ne doit pas
    faire perdre les résultats des autres moteurs.
5.  **Traçabilité** : conserver l'historique des scans et des
    changements de statut.
6.  **Extensibilité** : ajouter des moteurs, règles et formats de
    rapport sans réécrire le cœur.
7.  **Comparabilité honnête** : ne jamais déclarer une vulnérabilité
    corrigée si le moteur concerné n'a pas fourni un résultat fiable.

------------------------------------------------------------------------

## 2. Périmètre fonctionnel

### 2.1 Fonctionnalités prévues pour le MVP

-   Application Go multiplateforme.
-   Interface TUI avec Bubble Tea.
-   Dashboard d'accueil.
-   Détection des moteurs externes installés et de leurs versions.
-   Détection des technologies et éléments du dépôt.
-   Sélection des moteurs à exécuter.
-   Exécution asynchrone des analyses.
-   Annulation propre d'un scan.
-   Normalisation des résultats dans un modèle commun.
-   Conservation des résultats détaillés et des artefacts JSON assainis.
-   Persistance SQLite.
-   Historique complet des scans.
-   Comparaison automatique après chaque scan terminé, si une référence
    comparable existe.
-   Comparaison manuelle de deux scans.
-   Suivi des vulnérabilités et historique de leurs statuts.
-   Logs JSON locaux avec rotation.
-   Configuration YAML et écran Settings.
-   Détection et récupération des tâches de comparaison après
    redémarrage.
-   Verrouillage empêchant plusieurs instances simultanées.

### 2.2 Fonctionnalités envisagées ultérieurement

-   Sandbox renforcée des moteurs.
-   Installation ou mise à jour automatique des outils externes.
-   Coffre-fort applicatif de secrets.
-   Score de sécurité global.
-   Policy Engine et règles de conformité.
-   Rapports HTML/SARIF avancés.
-   Exécution distribuée ou serveur central.
-   Comptes utilisateurs et gestion multi-utilisateur.
-   Interface graphique web ou desktop.

Ne pas intégrer ces fonctionnalités au MVP sans décision explicite.

------------------------------------------------------------------------

## 3. Plateformes et environnements

### 3.1 Cibles

Prévoir des builds pour :

  Système   Architecture
  --------- --------------
  Windows   amd64
  Windows   arm64
  Linux     amd64
  Linux     arm64
  macOS     amd64
  macOS     arm64

Les moteurs externes peuvent avoir leurs propres limites de
compatibilité. La compatibilité de l'application ne garantit pas celle
de chaque moteur.

### 3.2 Règles multiplateformes

Utiliser les API standard Go : - `runtime.GOOS` et `runtime.GOARCH` ; -
`os/exec` ; - `os/LookPath` ; - `os.UserConfigDir` ; - `os.UserCacheDir`
si nécessaire ; - `filepath`.

Ne pas coder en dur les chemins Unix ou Windows. Centraliser les
différences de plateforme derrière des interfaces internes.

------------------------------------------------------------------------

## 4. Architecture générale

Architecture hybride : le cœur de l'application et certains
moteurs/règles sont développés en Go, tandis que des outils spécialisés
externes sont exécutés localement.

### 4.1 Couches principales

1.  **TUI**
    -   Bubble Tea, Lip Gloss, Bubbles.
    -   Présentation, navigation et interactions.
    -   Ne lance jamais directement les exécutables des moteurs.
2.  **Application Core**
    -   Cas d'usage : créer un scan, l'annuler, consulter les résultats,
        comparer deux scans.
    -   Coordination des services applicatifs.
3.  **Discovery**
    -   Détection du dépôt, des langages, frameworks, manifestes,
        fichiers IaC et autres éléments pertinents.
    -   Ne doit pas exécuter le code du dépôt.
4.  **Engine Registry / Manager**
    -   Liste des moteurs connus.
    -   Détection de présence.
    -   Détection de version.
    -   Compatibilité OS/architecture.
    -   Capacités et formats supportés.
    -   État de disponibilité.
5.  **Scan Coordinator**
    -   Préparation et orchestration d'un scan.
    -   Lancement des moteurs disponibles.
    -   Limitation de la concurrence.
    -   Suivi des statuts et des délais.
6.  **Executor**
    -   Exécution sécurisée des processus externes.
    -   Arguments séparés.
    -   Aucun shell.
    -   Timeout et annulation.
    -   Capture contrôlée de stdout/stderr.
7.  **Engines**
    -   Moteurs natifs Go.
    -   Adaptateurs pour les moteurs externes.
    -   Conversion de leurs résultats vers le modèle commun.
8.  **Finding Normalizer / Aggregator**
    -   Validation et normalisation.
    -   Déduplication technique au sein d'un scan.
    -   Regroupement éventuel des occurrences.
9.  **Comparison Service**
    -   Sélection des références.
    -   Comparaison des fingerprints.
    -   Calcul des changements.
    -   Persistance des résultats de comparaison.
10. **Vulnerability Service**
    -   Identité logique d'une vulnérabilité.
    -   Statuts et justifications.
    -   Historique des changements.
11. **Storage**
    -   SQLite pour les données structurées.
    -   Fichiers locaux pour les artefacts.
    -   Migrations de schéma.
12. **Reporting**
    -   Affichage TUI.
    -   Export JSON, HTML et SARIF selon le périmètre retenu.
13. **Configuration / Secrets**
    -   YAML.
    -   Validation stricte.
    -   Gestionnaire de secrets natif du système.
14. **Logging**
    -   Logs JSON avec `log/slog`.
    -   Rotation et rétention.

### 4.2 Flux principal d'un scan

1.  L'utilisateur choisit un projet et les moteurs.
2.  L'application vérifie le chemin cible et les paramètres.
3.  Le moteur Registry vérifie la présence, la version et la
    compatibilité des outils.
4.  Les moteurs disponibles sont lancés ; les absents sont signalés
    comme indisponibles.
5.  Le Scan Coordinator orchestre les exécutions.
6.  Les résultats sont validés, normalisés et assainis.
7.  Les résultats et métadonnées sont enregistrés de manière
    transactionnelle.
8.  Le scan reçoit son statut final.
9.  Si le scan est terminé (`completed` ou `completed_with_warnings`),
    une comparaison automatique est créée lorsque cela est pertinent.
10. La comparaison s'exécute en arrière-plan.
11. La TUI reçoit les événements et actualise le dashboard.

Un échec de comparaison ne doit jamais transformer un scan réussi en
scan échoué.

------------------------------------------------------------------------

## 5. Moteurs d'analyse

### 5.1 Moteurs externes ciblés

  ----------------------------------------------------------------------------------------------------------------
  Moteur                  Domaine principal       Documentation
  ----------------------- ----------------------- ----------------------------------------------------------------
  Gitleaks                Détection de secrets    https://github.com/gitleaks/gitleaks

  Trivy                   Vulnérabilités,         https://trivy.dev/
                          dépendances, images et  
                          configurations          

  Semgrep                 Analyse statique du     https://semgrep.dev/docs/
                          code (SAST)             

  Checkov                 Analyse de              https://www.checkov.io/2.Basics/CLI%20Command%20Reference.html
                          configurations          
                          Infrastructure as Code  
  ----------------------------------------------------------------------------------------------------------------

Les adaptateurs doivent isoler les particularités de chaque outil. Ne
pas disperser les commandes ou formats propres aux moteurs dans le reste
de l'application.

### 5.2 Installation et disponibilité

**Décision : installation locale obligatoire.**

-   Pas de téléchargement ou installation automatique dans le MVP.
-   Pas de conteneur Docker comme stratégie principale d'exécution des
    moteurs.
-   L'application détecte les outils installés.
-   Elle vérifie leur version et leur compatibilité.
-   Si un outil est absent, elle affiche des instructions
    d'installation.
-   Un moteur absent ne bloque pas les autres moteurs.

États possibles d'un moteur : - `available` - `unavailable` -
`unsupported` - `error` (échec de détection ou de vérification)

Pour un scan : - `pending` - `running` - `completed` -
`completed_with_warnings` - `failed` - `cancelled` - `skipped` -
`unavailable`

Les valeurs définitives devront être centralisées dans des constantes ou
types Go.

### 5.3 Moteurs disponibles et absents

**Décision : lancer les moteurs disponibles et signaler les absents.**

Exemple : si quatre moteurs sont sélectionnés et qu'un seul est absent,
les trois autres peuvent analyser le projet. Le scan pourra se terminer
avec des avertissements.

Le résultat doit clairement distinguer : - moteur non installé ; -
moteur incompatible avec la plateforme ; - moteur sélectionné mais non
lancé ; - moteur lancé puis échoué ; - moteur terminé correctement.

Ne jamais présenter un scan partiel comme une analyse exhaustive.

### 5.4 Gestion des erreurs de moteurs

**Décision : succès partiel avec avertissements.**

-   Les résultats des moteurs fonctionnels sont conservés.
-   Un moteur défaillant est signalé.
-   Le scan global passe à `completed_with_warnings` si au moins un
    moteur sélectionné est absent ou a échoué, mais qu'il existe des
    résultats exploitables.
-   La comparaison reste possible pour les moteurs ayant terminé de
    façon fiable.
-   Un moteur en échec ne doit pas produire de faux `not_observed` ou
    `resolved`.

Un échec empêchant de produire ou persister un résultat exploitable peut
conduire à `failed`.

### 5.5 Délais initiaux proposés

Valeurs de départ à valider par des tests réels :

  Moteur       Timeout initial
  ---------- -----------------
  Gitleaks           2 minutes
  Trivy             10 minutes
  Semgrep           15 minutes
  Checkov           10 minutes

Prévoir aussi un timeout global du scan, à définir.

Utiliser `context.WithTimeout` et `exec.CommandContext`. Le comportement
d'arrêt des processus descendants doit être traité explicitement selon
le système d'exploitation : l'annulation du processus parent ne garantit
pas toujours l'arrêt de toute sa descendance.

------------------------------------------------------------------------

## 6. Exécution et sécurité des processus

### 6.1 Règles impératives

-   Utiliser `os/exec`.
-   Ne jamais utiliser `sh -c`, `bash -c`, `cmd /c` ou PowerShell comme
    intermédiaire générique.
-   Passer les arguments dans une liste distincte.
-   Ne pas concaténer une commande complète depuis une entrée
    utilisateur.
-   Ne pas exécuter les scripts ou binaires présents dans le dépôt
    analysé.
-   Exécuter les moteurs avec les privilèges de l'utilisateur courant.
-   Ne pas demander d'élévation root/administrateur pour contourner les
    permissions.
-   Valider les chemins, options et formats.
-   Limiter la taille des sorties capturées.
-   Traiter stdout, stderr et les fichiers produits comme des données
    non fiables.

### 6.2 Annulation

**Décision : arrêt immédiat avec arrêt propre des processus.**

Lorsqu'un utilisateur annule : 1. arrêter la distribution de nouveaux
moteurs ; 2. annuler les contextes d'exécution ; 3. demander l'arrêt des
processus ; 4. attendre un délai de grâce ; 5. forcer l'arrêt si
nécessaire ; 6. conserver les résultats déjà produits ; 7. marquer
explicitement les résultats comme partiels/incomplets ; 8. marquer les
moteurs selon leur état réel.

Statuts indicatifs : - moteur terminé avant annulation : `completed` ; -
moteur interrompu : `cancelled` ; - moteur non démarré : `skipped`.

Le scan global passe à `cancelled`.

Les résultats partiels sont conservés, mais exclus des comparaisons
automatiques lorsqu'ils ne sont pas suffisamment fiables.

### 6.3 Sandbox

La sandbox renforcée est reportée après le MVP. En attendant : -
privilèges minimaux ; - aucun lancement du code analysé ; - délais
d'exécution ; - limites de sortie et de taille ; - validation des
fichiers et chemins ; - documentation des risques liés aux moteurs.

------------------------------------------------------------------------

## 7. Modèle commun de résultats : Finding

Chaque moteur produit des formats différents. L'application doit les
convertir vers un modèle commun `Finding`.

### 7.1 Informations envisagées

-   identifiant de l'observation ;
-   identifiant du scan ;
-   moteur/source ;
-   identifiant de règle ;
-   catégorie ;
-   sévérité normalisée ;
-   titre ;
-   description ;
-   chemin du fichier ;
-   ligne de début et de fin ;
-   fingerprint ;
-   références de sécurité (CVE, CWE, OWASP, etc.) ;
-   métadonnées spécifiques au moteur ;
-   indicateur de comparabilité ;
-   indicateur de complétude/provenance.

### 7.2 Sévérité

**Décision : une échelle standardisée de cinq niveaux.**

-   `Critical`
-   `High`
-   `Medium`
-   `Low`
-   `Info`

Ne pas conserver la sévérité d'origine comme champ métier distinct dans
le modèle principal.

La normalisation doit être propre à chaque moteur et, si nécessaire, à
chaque type de règle. Ne pas supposer que deux niveaux portant le même
nom ont exactement la même signification.

Si la sévérité source est absente ou impossible à mapper : - ne pas
inventer `Info` ; - conserver un état interne de qualité de donnée, par
exemple `unknown` ; - garder les cinq niveaux comme seule échelle métier
officielle.

### 7.3 Fingerprints

Le fingerprint sert à identifier une observation de manière stable entre
plusieurs scans.

Principes : - ne pas dépendre du numéro de ligne lorsque le déplacement
du code ne signifie pas une nouvelle vulnérabilité ; - prendre en compte
le moteur, la règle et le contexte pertinent ; - adapter la construction
au type de détection : secret, CVE/package, problème de code,
configuration IaC ; - ne pas fusionner des résultats provenant de
moteurs différents ; - ne pas considérer automatiquement deux
fingerprints identiques comme une preuve absolue d'identité métier.

Les résultats sans fingerprint fiable sont conservés mais marqués non
comparables automatiquement (`unmatchable`).

### 7.4 Déduplication

-   Déduplication technique au sein d'un scan, par moteur et contexte.
-   Ne jamais fusionner entre moteurs différents.
-   Distinguer déduplication réelle et regroupement visuel.
-   Si plusieurs occurrences sont regroupées, conserver leurs
    informations dans les métadonnées ou une structure dédiée.
-   Les fingerprints vides ou non fiables ne doivent pas entrer en
    collision dans les contraintes d'unicité.

------------------------------------------------------------------------

## 8. Suivi du cycle de vie des vulnérabilités

Les observations `findings` sont immuables et liées à un scan. Le statut
d'une vulnérabilité doit être stocké séparément afin de suivre son
évolution.

### 8.1 Statuts métier

**Décision : gestion complète des vulnérabilités.**

-   `Open`
-   `Accepted Risk`
-   `False Positive`
-   `Resolved`

### 8.2 Tables dédiées

`vulnerability_records` : - identifiant ; - projet ; - moteur ; -
fingerprint fiable ; - statut courant ; - justification ; - assignation
éventuelle ; - première détection ; - dernière observation ; - date de
résolution ; - date d'expiration éventuelle.

`vulnerability_history` : - vulnérabilité concernée ; - ancien statut
; - nouveau statut ; - justification ; - date ; - acteur (`user`,
`scanner`, `system`, etc.).

Conserver les liens vers les observations `findings` correspondantes.

L'identité logique d'une vulnérabilité doit inclure au minimum le
projet, le moteur et le fingerprint. Ne pas fusionner des vulnérabilités
de moteurs différents.

### 8.3 Résolution

Une disparition d'un finding ne signifie pas automatiquement que la
vulnérabilité est corrigée.

Distinguer : - résolution déclarée par l'utilisateur ; -
disparition/non-observation lors d'un scan ; - résolution confirmée par
un nouveau scan fiable.

Si le moteur a échoué ou si le périmètre n'est pas comparable, ne pas
confirmer la résolution.

------------------------------------------------------------------------

## 9. Comparaison des scans

La comparaison est une fonctionnalité prioritaire du MVP, avant le
Security Score et le Policy Engine.

### 9.1 Modes

**Décision : mode automatique par défaut et mode manuel.**

-   Automatique : rechercher les références pertinentes du même projet
    et d'un périmètre comparable.
-   Manuel : l'utilisateur choisit les scans à comparer.

Ne pas prendre aveuglément le dernier scan chronologique. La sélection
doit tenir compte du projet, du périmètre et de la disponibilité des
résultats par moteur.

### 9.2 Comparaison par moteur

Chaque moteur peut avoir son propre scan de référence.

Ne pas conclure à une résolution pour un moteur : - absent ; - non lancé
; - échoué ; - annulé ; - dont les résultats sont incomplets ou non
fiables.

### 9.3 Changements de contexte

-   Version de moteur différente : comparaison autorisée avec
    avertissement.
-   Version des règles différente : avertissement.
-   Configuration différente : avertissement.
-   Base de vulnérabilités différente : avertissement.
-   Branche Git différente : comparaison autorisée avec avertissement.
-   Périmètre différent : déterminer si la comparaison est possible ;
    avertir ou déclarer `not_comparable`.

Les différences de contexte peuvent modifier les résultats sans que le
code ait changé.

### 9.4 Correspondance

**Décision : correspondance stricte par fingerprint pour le MVP.**

Les détections sans fingerprint fiable restent visibles dans les
résultats, mais sont exclues de la correspondance automatique.

### 9.5 Résultats de comparaison

Séparer la présence et les changements de propriétés.

Valeurs de présence : - `new` - `persisting` - `not_observed` -
`reappeared`

Indicateurs de changement possibles : - `severity_increased` -
`severity_decreased` - `metadata_changed` - `unchanged`

Un finding peut être `persisting` et avoir simultanément une sévérité
modifiée.

`not_observed` signifie uniquement que le finding n'a pas été retrouvé
dans le scan actuel. Ce statut ne prouve pas une correction.

### 9.6 Comparabilité

Statuts par moteur : - `comparable` - `comparable_with_warnings` -
`not_comparable`

Statuts globaux de comparaison : - `pending` - `running` - `completed` -
`partial` - `failed` - `not_comparable`

Une comparaison partielle peut contenir des résultats fiables pour
certains moteurs et aucune conclusion pour d'autres.

### 9.7 Persistance des comparaisons

**Décisions :** - stocker chaque résultat détaillé ; - ne pas recalculer
la comparaison à chaque affichage ; - créer une nouvelle comparaison
pour chaque exécution, même si la paire de scans a déjà été comparée ; -
ne pas écraser les comparaisons précédentes ; - enregistrer la version
de l'algorithme de comparaison.

Tables envisagées :

`scan_comparisons` : - id ; - project_id ; - baseline_scan_id ; -
current_scan_id ; - comparison_mode (`automatic` / `manual`) ; - status
; - algorithm_version ; - warnings ; - attempt_count ; - max_attempts
; - last_attempt_at ; - next_retry_at ; - error_code ; - error_message
; - compteurs globaux ; - created_at, started_at, finished_at.

`scan_comparison_engines` : - comparison_id ; - engine_name ; -
référence de scan/moteur de base ; - référence de scan/moteur courant
; - comparability_status ; - versions et avertissements ; - compteurs
par état.

`scan_comparison_items` : - comparison_id ; - engine ; - fingerprint ; -
previous_finding_id nullable ; - current_finding_id nullable ; -
presence_status ; - change_flags ; - previous_severity ; -
current_severity ; - created_at.

Une contrainte d'unicité peut être utilisée pour les fingerprints
fiables, par exemple `(comparison_id, engine, fingerprint)`. Les
résultats non fingerprintés doivent être gérés séparément.

------------------------------------------------------------------------

## 10. Traitement asynchrone et workers

### 10.1 Comparaisons en arrière-plan

**Décision : pool de workers dès le MVP.**

-   Nombre de workers calculé automatiquement selon les CPU disponibles.
-   Minimum : 1.
-   Maximum : 4.
-   Exemple : 1 CPU → 1 worker ; 2 CPU → 2 workers ; 4 CPU ou plus → 4
    workers.

La valeur doit rester configurable ultérieurement, mais la politique
initiale est automatique.

### 10.2 File de tâches

Pour le MVP, `scan_comparisons` peut servir de file de tâches. Une table
jobs distincte n'est pas obligatoire.

Après persistance complète d'un scan : 1. créer la comparaison en
`pending` si une comparaison est possible ; 2. un worker réclame la
tâche ; 3. le worker passe atomiquement la tâche à `running` ; 4. le
calcul s'effectue sans transaction SQLite longue ; 5. les items et
résultats sont enregistrés dans une transaction ; 6. le statut final est
enregistré.

### 10.3 Protection contre les doubles traitements

Utiliser une transition atomique courte en SQLite pour réclamer une
tâche `pending` et la passer à `running`.

Ne pas conserver de transaction ouverte pendant le calcul.

### 10.4 Reprise après crash

**Décisions :** - une seule instance de l'application à la fois ; -
verrou système multiplateforme (OS-level lock) sur le répertoire de
données ; - les comparaisons interrompues par un crash recommencent
entièrement ; - les tâches encore `running` sont détectées au démarrage
et remises en attente si elles sont récupérables ; - le compteur de
tentatives est conservé ; - ne pas reprendre au milieu du calcul.

Ne pas utiliser uniquement un fichier de verrouillage susceptible de
devenir obsolète. Le verrou doit être libéré à la fermeture ou
automatiquement par le système après un crash.

Prévoir une abstraction Go dans `internal/instance`, avec
implémentations adaptées aux systèmes cibles.

### 10.5 Tentatives et erreurs

**Décision : trois tentatives automatiques maximum pour les erreurs
temporaires.**

-   Erreur temporaire : possibilité de nouvelle tentative.
-   Erreur définitive : échec immédiat.
-   Incompatibilité métier : `not_comparable`, pas `failed`.

Le nombre maximum est de 3. Les délais de backoff envisagés (immédiat,
puis 5 secondes, puis 15 secondes) restent à valider.

------------------------------------------------------------------------

## 11. Stockage et persistance

### 11.1 SQLite

**Décision : SQLite.**

Bibliothèque envisagée : `modernc.org/sqlite`, pilote sans CGO afin de
simplifier les builds multiplateformes.

Documentation : - https://pkg.go.dev/modernc.org/sqlite -
https://www.sqlite.org/foreignkeys.html -
https://www.sqlite.org/wal.html

Utiliser `database/sql`, des migrations versionnées et des transactions.

Paramètres à étudier : - `PRAGMA foreign_keys = ON` ; - mode WAL si
adapté ; - délais de busy/lock ; - nombre de connexions cohérent avec
SQLite ; - sauvegarde cohérente de la base.

### 11.2 Historique

**Décision : tout conserver.**

-   Chaque scan reste distinct.
-   Un finding observé dans plusieurs scans produit plusieurs
    observations liées à ces scans.
-   Les scans précédents ne sont jamais écrasés.
-   Les comparaisons précédentes ne sont jamais écrasées.
-   Les changements de statut de vulnérabilité sont historisés.

Prévoir ultérieurement une fonction explicite d'export, de sauvegarde et
de suppression contrôlée des données.

### 11.3 Tables principales envisagées

  Table                       Rôle
  --------------------------- -----------------------------------
  `schema_migrations`         Version du schéma
  `projects`                  Projets analysés
  `scans`                     Exécutions de scans
  `scan_engines`              Résultat et contexte par moteur
  `findings`                  Observations normalisées par scan
  `engine_artifacts`          Références aux artefacts produits
  `scan_metadata`             Métadonnées du scan
  `scan_comparisons`          Exécutions de comparaison
  `scan_comparison_engines`   Comparabilité par moteur
  `scan_comparison_items`     Résultats détaillés
  `vulnerability_records`     Identité et statut courant
  `vulnerability_history`     Historique des statuts

### 11.4 Relations

-   `projects` 1:N `scans`
-   `scans` 1:N `scan_engines`
-   `scans` 1:N `findings`
-   `scan_engines` 1:N `engine_artifacts`
-   `scans` 1:1 `scan_metadata` (optionnel)
-   `projects` 1:N `scan_comparisons`
-   `scan_comparisons` 1:N `scan_comparison_engines`
-   `scan_comparisons` 1:N `scan_comparison_items`
-   `projects` 1:N `vulnerability_records`
-   `vulnerability_records` 1:N `vulnerability_history`

### 11.5 Index et contraintes

Prévoir notamment des index sur : - `scans.project_id` -
`findings.scan_id` - `findings.severity` - `findings.fingerprint` -
`scan_comparisons.project_id` - `scan_comparisons.status` -
`vulnerability_records.project_id` - `vulnerability_records.fingerprint`

Pour les fingerprints fiables, une unicité partielle peut être utile,
par exemple `(scan_id, engine_name, fingerprint)` lorsque le fingerprint
n'est ni nul ni vide. Ne pas appliquer une unicité qui ferait entrer en
collision toutes les observations non fingerprintées.

Les suppressions en cascade doivent être décidées explicitement :
l'historique est important et une suppression de projet ne doit pas
effacer silencieusement des données utiles.

------------------------------------------------------------------------

## 12. Artefacts JSON et données sensibles

Les sorties des moteurs peuvent contenir : - secrets détectés ; -
extraits de code ; - chemins locaux et noms d'utilisateur ; -
informations internes du dépôt ; - métadonnées sensibles.

### 12.1 Décision de conservation

L'objectif est de conserver : 1. les résultats normalisés dans SQLite ;
2. les artefacts JSON des moteurs.

**Règle de sécurité à appliquer au MVP : conserver une copie JSON
assainie, pas l'original exact par défaut.**

Ne pas appeler « original brut » un fichier qui a été modifié ou
expurgé.

La conservation exacte des sorties originales, si elle est ajoutée
ultérieurement, doit être : - désactivée par défaut ; - activée par
consentement explicite ; - chiffrée ; - accompagnée d'une politique
claire de gestion des clés et de suppression.

### 12.2 Stockage des fichiers

Arborescence indicative :

``` text
<répertoire de configuration utilisateur>/
├── config.yaml
├── database/
│   └── devsecops.db
├── raw-results/
│   └── <scan-id>/
│       ├── trivy.sanitized.json
│       ├── gitleaks.sanitized.json
│       └── semgrep.sanitized.json
├── reports/
└── logs/
```

Le répertoire racine doit être obtenu avec les API de configuration du
système, pas construit en supposant `~/.devsecops`.

### 12.3 Règles de sécurité

-   Ne jamais persister de secret en clair dans SQLite, les logs, la TUI
    ou les rapports.
-   Assainir avant toute persistance.
-   Ne pas prétendre que l'assainissement détecte tous les secrets.
-   Calculer le SHA-256 du fichier effectivement stocké.
-   Vérifier les tailles et formats.
-   Traiter les JSON comme des entrées non fiables.
-   Empêcher les traversées de chemins (`../`) et contrôler les chemins
    d'artefacts.
-   Limiter la taille maximale des artefacts.
-   Gérer les erreurs d'écriture sans déclarer un scan entièrement
    réussi si sa persistance est incomplète.

------------------------------------------------------------------------

## 13. Configuration

### 13.1 Format et interface

**Décisions :** - configuration YAML ; - écran Settings dans la TUI ; -
validation stricte ; - application immédiate lorsque possible ; -
redémarrage nécessaire lorsque requis ; - snapshot de la configuration
effective pour chaque scan.

Chaque paramètre doit préciser sa politique d'application : -
`dynamic` - `next_scan` - `restart_required`

### 13.2 Validation et écriture

-   Valider la nouvelle configuration avant de l'activer.
-   Si elle est invalide, conserver la dernière configuration valide.
-   Distinguer configuration active, configuration persistée et
    configuration en attente de redémarrage.
-   Écrire le YAML de manière atomique (fichier temporaire puis
    remplacement).
-   Ne pas écraser une configuration valide par un contenu invalide.

### 13.3 Snapshot

Conserver avec chaque scan une représentation utile de la configuration
effective, expurgée des secrets. Le hash de configuration seul ne suffit
pas à expliquer les différences : garder aussi les paramètres non
sensibles nécessaires à l'analyse.

------------------------------------------------------------------------

## 14. Gestion des secrets

**Décision : utiliser le gestionnaire natif du système.**

  Système   Gestionnaire
  --------- ----------------------------
  Windows   Windows Credential Manager
  macOS     Keychain
  Linux     Secret Service

Fallback par variables d'environnement uniquement s'il est explicitement
configuré.

Si le gestionnaire natif est indisponible : - essayer le fallback
uniquement si l'utilisateur l'a autorisé ; - sinon retourner une erreur
explicite ; - ne jamais stocker le secret en clair comme solution de
secours.

### Transmission aux moteurs

-   `stdin` prioritaire si le moteur le prend en charge ;
-   variables d'environnement propres au processus comme alternative si
    nécessaire ;
-   jamais de secret dans les arguments CLI ;
-   vérifier le support moteur par moteur ;
-   éviter toute journalisation ;
-   réduire autant que possible la durée de vie des secrets en mémoire
    et dans l'environnement du processus.

Pas de coffre-fort chiffré maison dans le MVP.

------------------------------------------------------------------------

## 15. Logs et observabilité

**Décisions :** - logs locaux en fichiers ; - format JSON structuré ; -
bibliothèque standard `log/slog` ; - rotation automatique.

Paramètres initiaux : - taille maximale d'un fichier : 10 Mo ; -
rétention : 30 jours ; - maximum : 10 archives ; - compression activée.

`slog` ne fournit pas la rotation nativement : intégrer un composant
complémentaire adapté.

Ne jamais écrire dans les logs : - secrets ; - tokens ; - contenus
sensibles détectés ; - extraits de code inutiles ; - sorties brutes non
filtrées.

Les logs doivent aider au diagnostic sans exposer les données analysées.

------------------------------------------------------------------------

## 16. Interface TUI

### 16.1 Bibliothèques

-   Bubble Tea : https://github.com/charmbracelet/bubbletea
-   Lip Gloss : https://github.com/charmbracelet/lipgloss
-   Bubbles : https://github.com/charmbracelet/bubbles

La TUI suit The Elm Architecture : - `Model` - `Update` - `View`

Les traitements longs ne doivent jamais bloquer `Update` ou `View`.
Utiliser des commandes et messages Bubble Tea pour déclencher les
traitements et notifier leur progression.

### 16.2 Écran initial

**Décision : Dashboard en premier.**

Le dashboard doit présenter : - statistiques globales ; - scans récents
; - vulnérabilités par sévérité ; - évolutions récentes ; - état des
moteurs ; - tâches de comparaison en attente/en cours ; - navigation
vers les autres écrans.

### 16.3 Écrans envisagés

-   Dashboard
-   New Scan
-   Scan Progress
-   Findings
-   Scan History
-   Scan Comparison
-   Vulnerability Details
-   Settings
-   Engine Status

### 16.4 Navigation

Raccourcis envisagés : - flèches haut/bas ; - `Enter` ; - `Esc` ; -
`Tab` ; - `q` ; - `/` pour recherche si retenu.

La navigation définitive sera validée lors du prototypage TUI.

### 16.5 Responsabilités

La TUI : - affiche les données ; - collecte les choix ; - déclenche les
cas d'usage applicatifs ; - reçoit les événements de progression.

Elle ne doit pas : - exécuter elle-même Trivy/Gitleaks/Semgrep/Checkov
; - accéder directement à la base dans chaque composant d'écran ; -
contenir la logique métier de comparaison.

------------------------------------------------------------------------

## 17. Organisation de code proposée

Arborescence indicative à ajuster pendant l'initialisation :

``` text
.
├── cmd/
│   └── devsecops/
│       └── main.go
├── internal/
│   ├── app/
│   ├── config/
│   ├── discovery/
│   ├── engine/
│   │   ├── registry/
│   │   ├── executor/
│   │   ├── gitleaks/
│   │   ├── trivy/
│   │   ├── semgrep/
│   │   └── checkov/
│   ├── finding/
│   ├── scan/
│   ├── comparison/
│   ├── vulnerability/
│   ├── storage/
│   │   ├── sqlite/
│   │   └── migrations/
│   ├── artifact/
│   ├── secrets/
│   ├── logging/
│   ├── instance/
│   └── platform/
├── tui/
│   ├── model/
│   ├── screens/
│   ├── components/
│   └── styles/
├── docs/
├── testdata/
├── scripts/
├── go.mod
├── go.sum
├── README.md
└── SPECIFICATIONS.md
```

Principes : - privilégier des packages cohérents et faiblement couplés
; - éviter les packages fourre-tout ; - garder les interfaces proches de
leurs consommateurs lorsque cela améliore la lisibilité ; - ne pas créer
d'abstractions prématurées ; - tester les règles métier sans dépendre de
la TUI ou des outils réels.

------------------------------------------------------------------------

## 18. Qualité, tests et critères d'acceptation

### 18.1 Tests

Prévoir : - tests unitaires des normaliseurs ; - tests unitaires de
génération de fingerprints ; - tests des règles de comparaison ; - tests
de transitions de statuts ; - tests de validation de configuration ; -
tests de migrations SQLite ; - tests de récupération des tâches ; -
tests des timeouts et annulations ; - tests multiplateformes des chemins
et du verrouillage ; - tests d'intégration avec sorties moteur simulées
; - tests avec outils réellement installés dans un environnement de
laboratoire.

Ne pas dépendre de la présence des quatre moteurs dans les tests
unitaires.

### 18.2 Scénarios d'acceptation essentiels

1.  Un moteur absent n'empêche pas les moteurs disponibles de
    fonctionner.
2.  Un moteur en échec ne fait pas perdre les résultats des autres
    moteurs.
3.  Le scan est `completed_with_warnings` si l'analyse est partielle
    mais exploitable.
4.  Une annulation conserve les résultats déjà produits et marque le
    scan `cancelled`.
5.  Un moteur en échec ne provoque jamais une fausse résolution dans une
    comparaison.
6.  Deux scans sont conservés indépendamment.
7.  Un finding stable est rapproché par fingerprint strict.
8.  Un finding sans fingerprint fiable est conservé mais non comparé
    automatiquement.
9.  Une vulnérabilité disparue est `not_observed`, pas automatiquement
    `Resolved`.
10. Une comparaison répétée crée un nouvel enregistrement.
11. Une comparaison interrompue par crash peut être remise en attente au
    redémarrage.
12. Le nombre de tentatives n'est pas réinitialisé au redémarrage.
13. Une seule instance de l'application peut accéder au répertoire de
    données.
14. Aucun secret n'apparaît dans les logs ou artefacts assainis.
15. La TUI reste réactive pendant les scans et comparaisons.
16. L'application fonctionne sans dépendre d'un shell Unix.

### 18.3 Critères de qualité

-   erreurs explicites et contextualisées ;
-   pas de panique pour les erreurs opérationnelles attendues ;
-   gestion propre des ressources et des processus ;
-   tests déterministes ;
-   migrations reproductibles ;
-   documentation des décisions d'architecture ;
-   aucune donnée sensible dans les fixtures de tests ;
-   `go test ./...` doit être une vérification standard du projet.

------------------------------------------------------------------------

## 19. Décisions déjà validées

Cette liste sert de référence. Claude Code ne doit pas revenir sur ces
choix sans identifier une contradiction technique importante et demander
une validation.

  -----------------------------------------------------------------------
  Sujet                               Décision
  ----------------------------------- -----------------------------------
  Architecture                        Hybride : Go natif + moteurs
                                      externes

  Installation des moteurs            Installation locale obligatoire

  Installation automatique            Hors MVP

  Plateformes                         Linux, Windows, macOS

  Interface                           TUI uniquement

  Bibliothèque TUI                    Bubble Tea

  Écran initial                       Dashboard

  Persistance                         SQLite

  Historique des scans                Tout conserver

  Résultats                           Normalisés + JSON assainis

  Sévérité                            5 niveaux standardisés

  Gestion vulnérabilités              Complète avec historique

  Comparaison                         Fonction prioritaire

  Sélection comparaison               Automatique + manuelle

  Comparaison                         Par moteur

  Changement de version               Autorisé avec avertissement

  Branches différentes                Autorisées avec avertissement

  Matching                            Fingerprint strict

  Résultats de comparaison            Persistés, immuables

  Comparaisons répétées               Nouvelle comparaison, aucun
                                      écrasement

  Déclenchement                       Automatique après scan terminé

  Workers comparaison                 Pool dès le MVP, 1 à 4 selon CPU

  Instances                           Une seule

  Verrouillage                        Verrou système multiplateforme

  Reprise après crash                 Recommencer entièrement

  Tentatives comparaison              3 maximum pour erreurs temporaires

  Logs                                Fichiers JSON via slog

  Rotation                            10 Mo, 30 jours, 10 archives,
                                      compression

  Configuration                       YAML + Settings TUI

  Secrets                             Gestionnaire natif système

  Fallback secrets                    Variables d'environnement
                                      explicitement autorisées

  Sandbox                             Après MVP

  Privilèges moteurs                  Utilisateur courant

  Shell                               Interdit

  Annulation                          Arrêt propre, délai de grâce, arrêt
                                      forcé

  Résultats partiels                  Conservés et identifiés

  Échec moteur                        Succès partiel avec avertissements

  Moteur absent                       Lancer les moteurs disponibles et
                                      signaler les absents
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 20. Points encore à arbitrer

Ne pas inventer une décision si elle n'a pas été validée. Les sujets
suivants restent à préciser pendant la conception détaillée :

1.  **Périmètre initial d'un scan** : dépôt entier, répertoire
    sélectionné, fichiers ciblés, ou combinaison.
2.  **Politique exacte du timeout global** et valeurs par défaut.
3.  **Backoff des comparaisons** : les délais 0/5/15 secondes sont
    proposés mais non validés.
4.  **Critères précis de sélection du scan de référence** par moteur.
5.  **Gestion des changements de périmètre** et seuils rendant une
    comparaison non pertinente.
6.  **Politique de suppression et rétention** : historique conservé par
    défaut, mais modalités de purge/export à définir.
7.  **Formats de rapports MVP** : JSON, HTML, SARIF et leur ordre de
    priorité.
8.  **Détails de l'écran New Scan** et de la sélection des moteurs.
9.  **Règles exactes de normalisation des sévérités** pour chaque
    moteur.
10. **Limites de taille** pour stdout, stderr et artefacts.
11. **Délai de grâce** avant arrêt forcé des processus.
12. **Choix concret de la bibliothèque de rotation des logs** et du
    verrou système par plateforme.
13. **Stratégie de gestion des mises à jour des moteurs** :
    documentation et vérification de version uniquement dans le MVP.
14. **Niveau de prise en charge des moteurs natifs Go** au premier
    jalon.

------------------------------------------------------------------------

## 21. Plan de réalisation suggéré

Ne pas générer toute l'application en une seule fois. Avancer par
incréments vérifiables.

### Phase 0 --- Cadrage technique

-   relire et valider ce document ;
-   identifier les ambiguïtés ;
-   proposer un ADR pour les décisions majeures ;
-   définir les premiers critères d'acceptation.

### Phase 1 --- Socle Go

-   initialiser le module ;
-   définir la structure des packages ;
-   mettre en place configuration des chemins ;
-   mettre en place logs ;
-   mettre en place gestion de l'instance unique ;
-   établir les conventions de tests.

### Phase 2 --- Stockage

-   intégrer SQLite ;
-   créer les migrations ;
-   implémenter repositories ;
-   tester transactions et contraintes.

### Phase 3 --- Modèle métier

-   types Project, Scan, ScanEngine, Finding ;
-   statuts et validations ;
-   fingerprints ;
-   tests unitaires.

### Phase 4 --- Registre des moteurs

-   détection des exécutables ;
-   récupération des versions ;
-   compatibilité plateforme ;
-   état de disponibilité ;
-   affichage des moteurs absents.

### Phase 5 --- Premier moteur externe

-   choisir un moteur pilote ;
-   développer l'adaptateur ;
-   parser ses résultats ;
-   normaliser les findings ;
-   assainir et persister l'artefact ;
-   tester les erreurs et timeouts.

### Phase 6 --- Orchestration de scans

-   lancer plusieurs moteurs ;
-   gérer concurrence et statuts ;
-   gérer résultats partiels ;
-   gérer annulation et arrêt des processus.

### Phase 7 --- Comparaison

-   créer les tables ;
-   implémenter matching strict ;
-   produire les états de présence et changements ;
-   ajouter workers ;
-   gérer reprise après crash et tentatives.

### Phase 8 --- Vulnérabilités

-   créer les records ;
-   gérer statuts ;
-   historiser les transitions ;
-   lier observations et vulnérabilités.

### Phase 9 --- TUI

-   structure Bubble Tea ;
-   dashboard ;
-   écran New Scan ;
-   progression ;
-   findings et historique ;
-   comparaison ;
-   settings.

### Phase 10 --- Durcissement et distribution

-   tests Windows/Linux/macOS ;
-   audit des chemins et processus ;
-   tests de sécurité des artefacts ;
-   documentation d'installation ;
-   builds et releases.

L'ordre pourra évoluer si une dépendance technique le justifie, mais
chaque phase doit rester testable.

------------------------------------------------------------------------

## 22. Consignes de travail pour Claude Code

Tu agis comme un ingénieur logiciel senior spécialisé en Go,
architecture logicielle, sécurité applicative et outils DevSecOps.

### Règles de collaboration

1.  Lis intégralement `SPECIFICATIONS.md` avant de proposer du code.
2.  Ne génère pas l'application entière en une seule réponse.
3.  Commence par identifier les incohérences, ambiguïtés et risques
    techniques.
4.  Distingue clairement :
    -   décisions déjà validées ;
    -   propositions ;
    -   points encore ouverts.
5.  Ne modifie pas une décision validée sans expliquer le problème et
    demander confirmation.
6.  Travaille par petites étapes cohérentes.
7.  Avant chaque étape, annonce les fichiers qui seront créés ou
    modifiés et pourquoi.
8.  Après chaque étape, exécute ou propose les tests pertinents et
    explique les résultats.
9.  N'ajoute pas de dépendance sans expliquer son utilité, son coût et
    les alternatives.
10. Privilégie la bibliothèque standard Go lorsque c'est raisonnable.
11. Évite les abstractions prématurées et le surdimensionnement.
12. Ne place pas de logique métier dans la TUI.
13. Ne lance jamais les moteurs via un shell.
14. Ne stocke jamais de secrets en clair.
15. Ne transforme jamais un résultat inconnu ou incomplet en résultat
    rassurant.
16. Ne marque jamais automatiquement une vulnérabilité comme corrigée
    sur la seule base de son absence.
17. Respecte les contraintes Linux, Windows et macOS.
18. N'invente pas les comportements des outils externes : vérifie leur
    documentation et leurs formats.
19. Mets à jour ce document ou crée des ADR lorsque des décisions sont
    confirmées.
20. Si une information essentielle manque, pose une seule question
    ciblée avant de continuer.

### Première tâche demandée à Claude Code

**Ne commence pas encore à coder.**

1.  Lis ce document.
2.  Résume l'architecture cible et les décisions structurantes.
3.  Repère les contradictions, risques et points à préciser.
4.  Propose un premier découpage en tickets techniques, avec
    dépendances.
5.  Recommande un premier jalon minimal démontrable.
6.  Pose ensuite une seule question sur le point le plus bloquant.

Le but est de construire un outil maintenable, sécurisé et réellement
utilisable, pas seulement une démonstration qui lance quelques
commandes.
