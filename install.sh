#!/usr/bin/env bash
# Installe le binaire secscanner pour l'utilisateur courant.
# Le compilateur Go indiqué dans go.mod est téléchargé par la commande go si besoin.
# Gitleaks, Trivy, Semgrep et Checkov ne sont pas installés : le cahier des charges
# réserve leur installation à la machine, sans téléchargement automatique.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"

if ! command -v go >/dev/null 2>&1; then
  echo "Go est requis. Installez-le depuis https://go.dev/dl/ puis relancez ce script." >&2
  exit 1
fi

export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
export CGO_ENABLED=0

prefix="${PREFIX:-${HOME}/.local}"
bindir="${prefix}/bin"
mkdir -p "$bindir"

name="secscanner"
if [ "$(go env GOOS)" = "windows" ]; then
  name="secscanner.exe"
fi
dest="${bindir}/${name}"

echo "Compilateur : $(go version)"
echo "Compilation vers ${dest}"
go build -o "$dest" ./cmd/secscanner
chmod 755 "$dest"

echo "secscanner est installé."
case ":${PATH}:" in
  *":${bindir}:"*) ;;
  *)
    echo "Ajoutez ce répertoire au PATH :"
    echo "  export PATH=\"${bindir}:\$PATH\""
    ;;
esac

cat <<'EOF'

Les moteurs d'analyse restent à installer séparément. Un moteur absent
n'empêche pas les autres de tourner. Pages officielles :

  Gitleaks  https://github.com/gitleaks/gitleaks#installing
  Trivy     https://trivy.dev/docs/latest/getting-started/installation/
  Semgrep   https://semgrep.dev/docs/getting-started/
  Checkov   https://www.checkov.io/2.Basics/Installing%20Checkov.html
EOF
