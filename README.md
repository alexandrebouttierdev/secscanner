# secscanner

Scanner DevSecOps local, en Go, avec une interface terminal. Il lance les moteurs installés sur la machine (Gitleaks, Trivy, Semgrep, Checkov), normalise leurs résultats, les conserve dans SQLite et compare les scans dans le temps.

Les analyses et les données restent sur la machine. Le projet analysé n'est pas exécuté. Aucune commande ne passe par un shell.

## Prérequis

- Go, pour compiler. `go.mod` demande la toolchain Go 1.26.12 : une commande `go` plus ancienne la télécharge.
- Un ou plusieurs moteurs, installés localement. Un moteur absent n'empêche pas les autres de tourner.

## Installation

Sous Linux et macOS, et sous Windows avec Git Bash :

```bash
./install.sh
```

Le binaire est placé dans `~/.local/bin/secscanner`. Un autre répertoire : `PREFIX=/usr/local ./install.sh`. Le script ne télécharge pas Gitleaks, Trivy, Semgrep ni Checkov. Pour ces deux premiers, avec vérification de l'empreinte publiée par le projet :

```bash
secscanner install gitleaks
secscanner install trivy
```

Semgrep et Checkov ne publient pas d'archive avec empreinte. Leurs pages officielles restent dans [docs/moteurs.md](docs/moteurs.md). L'écran Moteurs propose la même installation avec la touche `i`.

Le moteur `inventory` est dans le binaire. Il signale des noms de fichiers et l'instruction USER des Dockerfile, sans lire les fichiers de secrets.

## Autres commandes

```bash
secscanner web
secscanner vault put nom-du-secret
secscanner version
```

`web` ouvre une page de lecture seule sur `127.0.0.1`, avec un jeton affiché une fois. `vault put` lit le secret sur l'entrée standard. Le fichier du coffre est chiffré. La clé reste dans le gestionnaire du système.

Le score part de 100. Une vulnérabilité ouverte retire 25, 10, 4 ou 1 selon Critical, High, Medium et Low. Une sévérité inconnue retire 2. Info ne retire rien. Le détail est dans [docs/adr/0002-jalon-complet.md](docs/adr/0002-jalon-complet.md).

## Lancer

```bash
go test ./...
go build -o bin/secscanner ./cmd/secscanner
./bin/secscanner
```

`make build-all` produit les binaires Linux, Windows et macOS, amd64 et arm64, sans CGO.

Au premier démarrage, l'application crée son répertoire sous le dossier de configuration du système :

```text
<config utilisateur>/secscanner/
├── config.yaml
├── database/secscanner.db
├── database/instance.lock
├── artifacts/<scan-id>/*.sanitized.json
├── reports/
└── logs/secscanner.log
```

Une deuxième instance qui vise le même répertoire s'arrête. Le verrou est libéré à la fermeture, et par le système si le processus tombe.

## Écrans

| Touche | Écran |
| --- | --- |
| d | Tableau de bord |
| e | État des moteurs |
| n | Nouveau scan |
| h | Historique |
| v | Vulnérabilités |
| p | Comparaisons |
| s | Réglages |
| q | Quitter |

Dans l'historique, `b` choisit le scan de référence et `c` le compare au scan sélectionné. Sur un finding, `1`, `2` et `3` exportent JSON, SARIF et HTML. Pendant un scan, `x` annule : les moteurs déjà terminés gardent leurs résultats, le scan passe à `cancelled`.

## Ce que le résultat veut dire

- `completed_with_warnings` : au moins un moteur a produit un résultat, et au moins un moteur sélectionné était absent ou en échec. Ce n'est pas une analyse exhaustive.
- `not_observed` : le fingerprint n'est pas dans le scan courant. Cela ne prouve pas une correction.
- `Resolved` : décision explicite, avec une justification. Une simple disparition ne suffit pas.
- Une sévérité source inconnue reste inconnue. Elle n'est pas rangée dans Info.

## Configuration

`config.yaml` est validé avant d'être activé. Une écriture invalide ne remplace pas le fichier précédent. Les délais et la concurrence s'appliquent au prochain scan. La rotation des journaux, le nombre de workers et le repli des secrets demandent un redémarrage.

Les choix du produit sont dans [docs/adr/0002-jalon-complet.md](docs/adr/0002-jalon-complet.md). Le cahier des charges est [SPECIFICATIONS.md](SPECIFICATIONS.md).
