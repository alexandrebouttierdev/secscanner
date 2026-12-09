#!/usr/bin/env bash
# Une commande installe secscanner et les quatre moteurs externes.
# Go compile le binaire. Gitleaks et Trivy sont vérifiés par leur empreinte.
# Semgrep et Checkov sont installés dans un environnement Python dédié.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"

if ! command -v go >/dev/null 2>&1; then
  echo "Go est requis. Installez-le depuis https://go.dev/dl/ puis relancez ./install.sh." >&2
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

if [ "${INSTALL_ENGINES:-1}" = "1" ]; then
  if ! command -v python3 >/dev/null 2>&1 && ! command -v python >/dev/null 2>&1; then
    echo "Python 3 est requis pour Semgrep et Checkov : https://www.python.org/downloads/" >&2
    exit 1
  fi
  echo "Installation de Gitleaks, Trivy, Semgrep et Checkov…"
  "$dest" install all
fi

echo "secscanner est prêt."
case ":${PATH}:" in
  *":${bindir}:"*)
    echo "Lancez : secscanner"
    ;;
  *)
    echo "Ajoutez ce répertoire au PATH, puis lancez secscanner :"
    echo "  export PATH=\"${bindir}:\$PATH\""
    ;;
esac
