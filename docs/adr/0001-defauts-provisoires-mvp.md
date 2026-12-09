# ADR 0001 — Défauts provisoires du MVP

Statut : provisoire. Ces choix rendent le projet exécutable. Ils ne remplacent pas les décisions déjà validées dans `SPECIFICATIONS.md`. Les points encore ouverts du cahier des charges restent ouverts : ce document enregistre seulement le comportement implémenté en attendant un arbitrage.

## Périmètre d'un scan

Un scan porte sur un répertoire choisi par l'utilisateur, parcouru en lecture seule. L'historique Git n'est pas analysé. Gitleaks est invoqué en mode `dir`, pas en mode `git`, pour ne pas dépendre de `git log`.

## Délai global

30 minutes pour l'ensemble du scan. Chaque moteur garde son délai propre (2, 10, 15 et 10 minutes). Le délai du moteur ne peut pas dépasser le délai global.

## Délai de grâce

5 secondes entre la demande d'arrêt et l'arrêt forcé du groupe de processus.

## Nouvelles tentatives de comparaison

Trois tentatives au plus. La première part tout de suite. Après un échec temporaire, la suivante attend 5 secondes, puis 15 secondes. Une erreur définitive échoue sans attendre. Une incompatibilité métier est `not_comparable`, pas `failed`.

## Référence de comparaison

En mode automatique, chaque moteur prend le scan fiable le plus récent du même projet où ce moteur est `completed`. Le dernier scan chronologique n'est pas utilisé s'il n'est pas fiable pour ce moteur. En mode manuel, la référence est le scan choisi, et un moteur non fiable sur ce scan reste `not_comparable`.

Une version de moteur différente, une branche Git différente ou un chemin différent autorisent la comparaison avec avertissement.

## Rapports

Le MVP exporte JSON, SARIF 2.1.0 et un HTML autonome, dans cet ordre d'usage : JSON pour l'échange, SARIF pour les outils, HTML pour la lecture. Aucun rapport avancé n'est produit.

## Limites

- sortie capturée : 10 Mio
- artefact assaini : 50 Mio
- findings conservés par moteur : 10 000

## Sévérités

| Source | Mapping |
| --- | --- |
| Trivy `CRITICAL/HIGH/MEDIUM/LOW` | Critical, High, Medium, Low |
| Trivy `UNKNOWN` ou vide | qualité `unknown`, pas Info |
| Checkov `CRITICAL/HIGH/MEDIUM/LOW/INFO` | Critical, High, Medium, Low, Info |
| Checkov absent | `unknown` |
| Semgrep `metadata.impact` s'il est présent | Critical, High, Medium, Low |
| Semgrep CLI `ERROR/WARNING/INFO` sinon | High, Medium, Info |
| Gitleaks | `unknown`, sauf tag explicite critical/high/medium/low/info |

## Moteurs natifs

Aucun moteur d'analyse n'est écrit en Go dans ce jalon. La découverte de langages et de manifestes est du code Go, mais elle ne produit pas de findings. Les quatre moteurs sont des adaptateurs externes.

## Nom du répertoire d'artefacts

Le cahier des charges esquisse `raw-results/`. Le répertoire s'appelle `artifacts/`, parce que les fichiers qui y sont écrits sont assainis et ne doivent pas être présentés comme des originaux.

## Verrou et rotation

- Linux et macOS : `flock` non bloquant
- Windows : `LockFileEx` non bloquant
- Journaux : rotateur local branché sur `log/slog`, 10 Mio, 30 jours, 10 archives, gzip

## Secrets

- Linux : `secret-tool` (Secret Service), secret sur stdin
- Windows : Credential Manager, blob API
- macOS : `/usr/bin/security -i`, secret sur stdin, jamais en argument
- Repli par variable d'environnement `SECSCANNER_SECRET_<NOM>` seulement si `secrets.allow_env_fallback` est vrai

Les quatre moteurs du MVP n'exigent pas de secret pour un scan local.

## Expiration d'un risque accepté

Le champ `expires_at` est stocké. Aucune transition automatique n'est déclenchée à l'échéance.
