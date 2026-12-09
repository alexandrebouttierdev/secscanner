#!/usr/bin/env bash
# Une commande installe secscanner et les quatre moteurs.
# Si Go n'est pas déjà là, une copie locale est téléchargée dans le cache.
# Elle n'est pas installée sur le système. Python, s'il manque, est récupéré
# de la même façon au moment d'installer Semgrep et Checkov.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$root"

go_version="1.26.12"

sha256_check() {
  local sum="$1" file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  else
    printf '%s  %s\n' "$sum" "$file" | shasum -a 256 -c -
  fi
}

ensure_go() {
  if command -v go >/dev/null 2>&1; then
    return
  fi
  local os arch file sum cache tmp
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *)
      echo "Système non pris en charge : ${os}" >&2
      exit 1
      ;;
  esac
  case "$arch" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *)
      echo "Architecture non prise en charge : ${arch}" >&2
      exit 1
      ;;
  esac
  case "${os}-${arch}" in
    linux-amd64)
      file="go${go_version}.linux-amd64.tar.gz"
      sum="625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
      ;;
    linux-arm64)
      file="go${go_version}.linux-arm64.tar.gz"
      sum="f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428"
      ;;
    darwin-amd64)
      file="go${go_version}.darwin-amd64.tar.gz"
      sum="2fe7122cfcb50fd1e41e804402900c9ff142bd00aa9e4ffaa0de4f0340b0b5e6"
      ;;
    darwin-arm64)
      file="go${go_version}.darwin-arm64.tar.gz"
      sum="8b4ad658d0e26c675a8ea1577dd19720e0abaa71d1b74745fb780e271889674d"
      ;;
    windows-amd64)
      file="go${go_version}.windows-amd64.zip"
      sum="9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4"
      ;;
    *)
      echo "Pas de compilateur préparé pour ${os}/${arch}." >&2
      exit 1
      ;;
  esac
  cache="${XDG_CACHE_HOME:-$HOME/.cache}/secscanner/toolchain"
  if [ -x "${cache}/go/bin/go" ] || [ -x "${cache}/go/bin/go.exe" ]; then
    export PATH="${cache}/go/bin:${PATH}"
    return
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl est nécessaire pour récupérer le compilateur." >&2
    exit 1
  fi
  echo "Récupération d'une copie locale de Go ${go_version}."
  mkdir -p "$cache"
  tmp="$(mktemp)"
  curl -fsSL -o "$tmp" "https://go.dev/dl/${file}"
  sha256_check "$sum" "$tmp"
  rm -rf "${cache}/go"
  tar -C "$cache" -xf "$tmp"
  rm -f "$tmp"
  export PATH="${cache}/go/bin:${PATH}"
}

ensure_go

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
