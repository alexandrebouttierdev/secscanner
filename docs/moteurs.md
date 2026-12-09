# Moteurs externes

Au démarrage, secscanner installe les quatre moteurs s'ils manquent. `curl … | sh` télécharge le binaire publié et lance cette même installation. Depuis un clone, `./install.sh` compile le binaire. Python 3.12.16 est installé dans `~/.local` si cette version manque ou si pip est absent. Le binaire est résolu avec `LookPath` ou le chemin absolu enregistré, puis écarté s'il se trouve dans le projet analysé. Aucun moteur n'est lancé via un shell.

Gitleaks et Trivy viennent de leur publication GitHub, vérifiée avec le fichier d'empreintes. Semgrep et Checkov sont installés par pip dans un répertoire dédié, aux versions fixées par le programme.

`inventory` est intégré. Il ne figure pas dans les commandes externes.

## Gitleaks

```text
gitleaks dir --source <cible> --no-banner --redact --exit-code 0 --log-level error --report-format json --report-path <fichier>
```

Mode `dir` : fichiers du répertoire, pas l'historique Git. `--redact` masque les secrets dans les journaux de l'outil. Le rapport est encore assaini avant stockage, car tous les champs ne sont pas couverts. Un code de sortie 0 est demandé pour que la présence de secrets ne soit pas une erreur de processus. Les versions qui sortent quand même 1 sont acceptées si le JSON est lisible.

Installation : https://github.com/gitleaks/gitleaks#installing

## Trivy

```text
trivy fs --quiet --format json --output <fichier> --scanners vuln,misconfig,secret <cible>
```

`misconfig` est demandé explicitement : il est désactivé par défaut dans `trivy fs`. Sans `skip_db_update`, Trivy peut contacter le réseau pour sa base de vulnérabilités. Ce n'est pas une installation faite par secscanner.

Installation : https://trivy.dev/docs/latest/getting-started/installation/

## Semgrep

```text
semgrep scan --metrics=off --quiet --json --json-output=<fichier> --config <règles> <cible>
```

`--error` n'est pas passé : des findings ne sont pas un échec du processus. La valeur par défaut de `<règles>` est `auto`, qui peut télécharger des règles du registre. Pour rester hors ligne, indiquer un fichier de règles local dans les réglages. Les extraits `extra.lines` ne sont pas copiés dans les findings.

Installation : https://semgrep.dev/docs/getting-started/

## Checkov

```text
checkov --directory <cible> --output json --output-file-path <fichier> --soft-fail --compact --quiet --download-external-modules false
```

`--compact` retire les blocs de code. `--download-external-modules false` évite de récupérer des modules Terraform distants. `--soft-fail` évite de traiter un check en échec comme un crash. Un code 1 avec un JSON exploitable reste un succès du moteur.

Installation : https://www.checkov.io/2.Basics/Installing%20Checkov.html

## Codes de sortie

Un rapport JSON valide prime sur le code 1, qui signifie souvent « des résultats ont été trouvés ». L'absence de rapport et un code non nul sont un échec du moteur. Les autres moteurs continuent. Le scan devient `completed_with_warnings` s'il reste au moins un résultat exploitable, sinon `failed`.
