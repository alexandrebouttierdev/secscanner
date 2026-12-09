# secscanner

Scanner DevSecOps local, en Go, avec une interface terminal. Il lance les moteurs installés sur la machine (Gitleaks, Trivy, Semgrep, Checkov), normalise leurs résultats, les conserve dans SQLite et compare les scans dans le temps.

Les analyses et les données restent sur la machine. Le projet analysé n'est pas exécuté. Aucune commande ne passe par un shell.

## Prérequis

- Go 1.22 ou plus récent pour compiler
- Un ou plusieurs moteurs, installés localement. Un moteur absent n'empêche pas les autres de tourner.

Les instructions d'installation s'affichent dans l'écran Moteurs. Le détail des commandes est dans [docs/moteurs.md](docs/moteurs.md).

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

Les choix déjà validés sont dans [SPECIFICATIONS.md](SPECIFICATIONS.md). Les défauts encore provisoires (délai global, backoff, périmètre du scan) sont dans [docs/adr/0001-defauts-provisoires-mvp.md](docs/adr/0001-defauts-provisoires-mvp.md).
