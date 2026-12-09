# ADR 0002 — Jalon complet

Statut : décidé. Le fonctionnement décrit ici est celui du dépôt. Il reprend les défauts du ADR 0001 et ajoute les fonctions qui étaient laissées après le premier jalon, sauf deux exclusions nommées en bas de page.

## Périmètre d'un scan

Un scan porte sur le répertoire choisi. L'historique Git n'est pas parcouru. Gitleaks reste en mode `dir`.

## Délais et nouvelles tentatives

Le délai global est de 30 minutes. Le délai de grâce est de 5 secondes. Une comparaison a trois tentatives, avec des attentes de 0 s, 5 s puis 15 s. Ces valeurs restent dans `config.yaml`.

## Référence, sévérités, tailles

La référence automatique est le dernier résultat fiable du même moteur sur le même projet. Une version, une branche ou un chemin différent autorise la comparaison avec avertissement. Les plafonds sont 10 Mio de sortie, 50 Mio d'artefact et 10 000 constats par moteur. Le mapping de sévérité est celui du ADR 0001. Une sévérité inconnue reste `unknown`.

## Échéance d'un risque accepté

Accepter un risque enregistre `expires_at` à la date du jour plus `policy.accepted_risk_days` (90 par défaut). Passé ce moment, le statut revient à `Open` avec l'acteur `system` et la justification « échéance du risque accepté dépassée ». Un risque accepté sans date, issu d'un ancien enregistrement, n'est pas rouvert tout seul. Une absence de constat ne résout rien.

## Score

Le score part de 100. Chaque vulnérabilité `Open` retire 25 (Critical), 10 (High), 4 (Medium), 1 (Low) ou 2 (`unknown`). Info ne retire rien. Le plancher est 0. Les statuts Accepted Risk, False Positive et Resolved ne comptent pas. Le score d'un export compte les constats de ce scan, avec les mêmes poids. Ce n'est pas une certification.

## Politique

`policy.max_open_critical` vaut 0 et `policy.max_open_high` vaut 10. Au-dessus, la conformité est `non_compliant`. S'il reste une sévérité inconnue ouverte et que les plafonds sont respectés, elle est `incomplete`. Sinon elle est `compliant`. Le statut du scan ne change pas.

## Moteur intégré

`inventory` signale les noms `.env` (hors exemples), les noms de clés privées et les Dockerfile sans USER ou avec USER root. Il ne lit pas les fichiers de secrets et ne conserve pas le contenu des Dockerfile.

## Sandbox

Les moteurs externes restent sans shell, hors de l'arbre analysé, avec délai, limite de sortie et groupe de processus. Le processus fils n'hérite pas des variables dont le nom évoque un secret. Sur Linux, `prlimit` désactive les core dumps du fils et plafonne la taille des fichiers. Sur macOS, la limite de core dump est mise à zéro sur secscanner et héritée par les fils. Go ne peut pas changer les limites d'un autre processus sur macOS sans CGO.

## Installation des moteurs

Au démarrage, et avant chaque scan, secscanner installe lui-même Gitleaks, Trivy, Semgrep et Checkov lorsqu'ils manquent. Un moteur déjà présent n'est pas retéléchargé. `curl -fsSL …/install.sh | sh` est la commande d'installation : elle télécharge le binaire publié et installe Python 3.12.16 dans le préfixe de l'utilisateur lorsque cette version manque ou lorsque pip est absent. Gitleaks et Trivy sont vérifiés par leur empreinte. Semgrep et Checkov passent par `pip --target`. Les chemins absolus sont enregistrés dans la configuration.

## Coffre

`secscanner vault put NOM` lit le secret sur l'entrée standard. Le fichier `vault.json` contient uniquement du texte chiffré en AES-GCM. La clé de 32 octets est dans le gestionnaire natif, sous le compte `vault-key`. Si ce gestionnaire est absent, le coffre ne s'ouvre pas et aucun fichier en clair n'est créé.

## Interface locale

`secscanner web` écoute sur `127.0.0.1` avec un jeton aléatoire. Les pages sont en lecture seule : tableau, scans, constats, vulnérabilités, moteurs. L'interface terminal reste l'interface principale.

## Rapports et publications

Les exports JSON et SARIF portent le score. Le HTML rappelle la formule. Une étiquette `v*` publie les six binaires (Linux, Windows, macOS, amd64 et arm64) par le workflow Release. Les tests unitaires s'exécutent aussi sur Windows et macOS.

## Hors de ce jalon

L'exécution distribuée et les comptes multi-utilisateurs restent exclus. Ils contredisent l'instance unique et le fonctionnement local déjà décidés. Une interface bureau native n'est pas ajoutée : la page locale couvre la consultation graphique sur la machine.
