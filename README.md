<p align="center">
  <img src="docs/header.svg" alt="secscanner, scanner DevSecOps local. Les analyses restent sur la machine." width="920">
</p>

<p align="center">
  <a href="https://github.com/alexandrebouttierdev/secscanner/actions/workflows/test.yml"><img src="https://github.com/alexandrebouttierdev/secscanner/actions/workflows/test.yml/badge.svg" alt="Intégration continue"></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&amp;logoColor=white" alt="Go 1.26">
  <img src="https://img.shields.io/badge/plateformes-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-24302b" alt="Linux, macOS et Windows">
</p>

Scanner local, en Go, avec une interface terminal. Il installe Gitleaks, Trivy, Semgrep et Checkov s'ils manquent, normalise leurs constats, les conserve dans SQLite et les compare dans le temps.

Le projet analysé n'est pas exécuté. Aucune commande ne passe par un shell. Une seconde instance qui vise le même répertoire s'arrête.

## Installation

Une commande suffit. Rien à installer avant :

```bash
./install.sh
```

Le binaire est placé dans `~/.local/bin/secscanner`. Pour un autre répertoire : `PREFIX=/usr/local ./install.sh`.

Si Go n'est pas déjà présent, la commande télécharge une copie dans son cache et s'en sert pour compiler. Cette copie n'est pas installée sur le système. Semgrep et Checkov utilisent un Python déjà présent, ou une copie autonome récupérée de la même façon. Gitleaks et Trivy sont vérifiés avec l'empreinte publiée par leur projet. Le moteur `inventory` est déjà dans le binaire.

Lancer `secscanner` installe aussi les moteurs encore absents.

## Utiliser

```bash
secscanner
secscanner web
secscanner vault put nom-du-secret
secscanner version
```

| Commande | Effet |
| --- | --- |
| `secscanner` | Ouvre l'interface terminal. |
| `secscanner web` | Sert une page de lecture seule sur `127.0.0.1`. Le jeton s'affiche une fois. |
| `secscanner vault put NOM` | Lit un secret sur l'entrée standard et le range dans le coffre. |
| `secscanner version` | Affiche la version. |

`vault.json` ne contient que du texte chiffré en AES-GCM. La clé reste dans le gestionnaire du système.

### Écrans

| Touche | Écran |
| --- | --- |
| `d` | Tableau de bord |
| `e` | État des moteurs |
| `n` | Nouveau scan |
| `h` | Historique |
| `v` | Vulnérabilités |
| `p` | Comparaisons |
| `s` | Réglages |
| `q` | Quitter |

Dans l'historique, `b` choisit le scan de référence et `c` le compare au scan sélectionné. Sur un constat, `1`, `2` et `3` exportent JSON, SARIF et HTML. Pendant un scan, `x` annule : les moteurs déjà terminés gardent leurs résultats, et le scan passe à `cancelled`.

Le score part de 100. Une vulnérabilité ouverte retire 25, 10, 4 ou 1 selon Critical, High, Medium et Low. Une sévérité inconnue retire 2. Info ne retire rien. Le détail est dans [docs/adr/0002-jalon-complet.md](docs/adr/0002-jalon-complet.md).

## Ce que le résultat veut dire

| Statut | Sens |
| --- | --- |
| `completed_with_warnings` | Au moins un moteur a produit un résultat, et au moins un moteur sélectionné était absent ou en échec. Ce n'est pas une analyse exhaustive. |
| `not_observed` | Le fingerprint n'est pas dans le scan courant. Cela ne prouve pas une correction. |
| `Resolved` | Décision explicite, avec une justification. Une simple disparition ne suffit pas. |
| Sévérité inconnue | Elle reste inconnue. Elle n'est pas rangée dans Info. |

Un risque accepté expire après 90 jours, sauf réglage contraire, puis revient à `Open`. La conformité est `conforme`, `non conforme` ou `incomplète`. Elle ne change pas le statut du scan.

## Données

Au premier démarrage, l'application crée son répertoire sous le dossier de configuration du système :

```text
<config utilisateur>/secscanner/
├── config.yaml
├── vault.json
├── database/secscanner.db
├── database/instance.lock
├── artifacts/<scan-id>/*.sanitized.json
├── reports/
└── logs/secscanner.log
```

`config.yaml` est validé avant d'être activé. Une écriture invalide ne remplace pas le fichier précédent. Les délais et la concurrence s'appliquent au prochain scan. La rotation des journaux, le nombre de workers et le repli des secrets demandent un redémarrage.

Le verrou d'instance est libéré à la fermeture, et par le système si le processus tombe.

## Site

La présentation, avec les captures de l'interface, est dans [`site/`](site/). GitHub Pages la publie depuis `main` : [secscanner](https://alexandrebouttierdev.github.io/secscanner/).

## Développer

```bash
go test ./...
go build -o bin/secscanner ./cmd/secscanner
make build-all
```

`make build-all` produit les binaires Linux, Windows et macOS, amd64 et arm64, sans CGO.

## Documentation

- [Architecture](docs/architecture.md)
- [Moteurs](docs/moteurs.md)
- [Décisions du produit](docs/adr/0002-jalon-complet.md)
- [Cahier des charges](SPECIFICATIONS.md)
