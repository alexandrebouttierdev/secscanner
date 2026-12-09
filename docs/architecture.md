# Architecture

secscanner est un scanner local. Les données restent dans le répertoire de configuration de l'utilisateur (`os.UserConfigDir()/secscanner`), jamais dans le dépôt analysé.

```text
TUI  →  app  →  scan / comparison / vulnerability
                 ↓
              registry → executor → gitleaks | trivy | semgrep | checkov
                 ↓
              sqlite + artifacts assainis
```

La TUI affiche, collecte les choix et appelle `app.Service`. Elle n'ouvre pas la base et ne construit pas de commande.

`scan.Coordinator` prépare le scan, limite la concurrence, persiste chaque moteur dès qu'il termine, puis calcule le statut global. Un moteur absent ou en échec ne supprime pas les résultats des autres.

`comparison` rapproche les fingerprints fiables. Un moteur qui n'est pas `completed` ne produit aucun item : il ne peut pas créer de faux `not_observed`. `not_observed` ne change pas le statut de la vulnérabilité. Seule une action explicite, avec justification, passe une vulnérabilité à `Resolved`. Une réobservation fiable rouvre une vulnérabilité résolue.

Les comparaisons sont une file (`scan_comparisons`). Un worker réclame une tâche `pending` dans une transaction courte, calcule hors transaction, puis enregistre le résultat. Au démarrage, une tâche restée `running` repart de zéro avec le même compteur de tentatives. Une seule instance tient le verrou du répertoire de données ; le système le libère si le processus disparaît.

Les décisions déjà tranchées sont dans `SPECIFICATIONS.md`. Les défauts encore provisoires sont dans `docs/adr/0001-defauts-provisoires-mvp.md`.
