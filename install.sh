#!/usr/bin/env bash
# curl -fsSL https://raw.githubusercontent.com/alexandrebouttierdev/secscanner/main/install.sh | bash
# Installe le binaire publié, Python 3.12 s'il manque, puis les quatre moteurs.
# Depuis un clone du dépôt, le même script compile secscanner.
if [ -z "${BASH_VERSION:-}" ]; then
  echo "Cette installation a besoin de bash :" >&2
  echo "curl -fsSL https://raw.githubusercontent.com/alexandrebouttierdev/secscanner/main/install.sh | bash" >&2
  exit 1
fi
set -euo pipefail

script_path="${BASH_SOURCE[0]:-}"
repo_root=""
if [ -n "$script_path" ] && [ -f "$script_path" ]; then
  repo_root="$(cd "$(dirname "$script_path")" && pwd)"
  if [ ! -f "${repo_root}/go.mod" ] || [ ! -f "${repo_root}/cmd/secscanner/main.go" ]; then
    repo_root=""
  fi
fi

go_version="1.26.12"
python_version="3.12.16"
python_release="20261208"
python_min="3.12.0"

prefix="${PREFIX:-${HOME}/.local}"
bindir="${prefix}/bin"
libdir="${prefix}/lib/secscanner"
mkdir -p "$bindir" "$libdir"

sha256_check() {
  local sum="$1" file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  else
    printf '%s  %s\n' "$sum" "$file" | shasum -a 256 -c -
  fi
}

version_ge() {
  local a="$1" b="$2"
  local IFS=.
  local -a av bv
  read -r -a av <<<"$a"
  read -r -a bv <<<"$b"
  local i n ai bi
  n=${#av[@]}
  if [ "${#bv[@]}" -gt "$n" ]; then
    n=${#bv[@]}
  fi
  for ((i = 0; i < n; i++)); do
    ai=${av[$i]:-0}
    bi=${bv[$i]:-0}
    ai=${ai%%[^0-9]*}
    bi=${bi%%[^0-9]*}
    ai=${ai:-0}
    bi=${bi:-0}
    if [ "$ai" -gt "$bi" ]; then
      return 0
    fi
    if [ "$ai" -lt "$bi" ]; then
      return 1
    fi
  done
  return 0
}

detect_platform() {
  local os arch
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
  platform_os="$os"
  platform_arch="$arch"
}

go_archive() {
  case "${platform_os}-${platform_arch}" in
    linux-amd64)
      tool_file="go${go_version}.linux-amd64.tar.gz"
      tool_sum="625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f"
      ;;
    linux-arm64)
      tool_file="go${go_version}.linux-arm64.tar.gz"
      tool_sum="f9d17b1a3568a74cf5ff519f43de64dd6b90460fb0fc875324b3df8aba991428"
      ;;
    darwin-amd64)
      tool_file="go${go_version}.darwin-amd64.tar.gz"
      tool_sum="2fe7122cfcb50fd1e41e804402900c9ff142bd00aa9e4ffaa0de4f0340b0b5e6"
      ;;
    darwin-arm64)
      tool_file="go${go_version}.darwin-arm64.tar.gz"
      tool_sum="8b4ad658d0e26c675a8ea1577dd19720e0abaa71d1b74745fb780e271889674d"
      ;;
    windows-amd64)
      tool_file="go${go_version}.windows-amd64.zip"
      tool_sum="9c7ccefaccc9865cc5493fb02f6eddc053d45acbc6e86f30ab6c400613d7fcf4"
      ;;
    *)
      echo "Pas de Go ${go_version} préparé pour ${platform_os}/${platform_arch}." >&2
      exit 1
      ;;
  esac
  tool_url="https://go.dev/dl/${tool_file}"
}

python_archive() {
  local triple
  case "${platform_os}-${platform_arch}" in
    linux-amd64) triple="x86_64-unknown-linux-gnu" ;;
    linux-arm64) triple="aarch64-unknown-linux-gnu" ;;
    darwin-amd64) triple="x86_64-apple-darwin" ;;
    darwin-arm64) triple="aarch64-apple-darwin" ;;
    windows-amd64) triple="x86_64-pc-windows-msvc" ;;
    *)
      echo "Pas de Python ${python_version} préparé pour ${platform_os}/${platform_arch}." >&2
      exit 1
      ;;
  esac
  tool_file="cpython-${python_version}+${python_release}-${triple}-install_only.tar.gz"
  tool_url="https://github.com/astral-sh/python-build-standalone/releases/download/${python_release}/cpython-${python_version}%2B${python_release}-${triple}-install_only.tar.gz"
  case "$triple" in
    x86_64-unknown-linux-gnu) tool_sum="806a07aa04d11dc3d630be26c1b17b282a87b306044dd5c21adaea0a43f05998" ;;
    aarch64-unknown-linux-gnu) tool_sum="6726c9862595a65f3747d0fee00c94a4be6c2279a594cd164805bca3b8d25dea" ;;
    x86_64-apple-darwin) tool_sum="dcac14758f65167cd67741ac7e1ee0b4b280970fed327a4ee79f66e372ff90c0" ;;
    aarch64-apple-darwin) tool_sum="2489be68bae32f9537f3eea1942f975db9dde5d7b75da35e94adca97657e3c90" ;;
    x86_64-pc-windows-msvc) tool_sum="a5cba4b190026e24b39c7c86393158f3efb13650ae082620470fdc8cdab7bd74" ;;
  esac
}

fetch_tree() {
  local url="$1" sum="$2" dest="$3"
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl est nécessaire pour installer Go et Python." >&2
    exit 1
  fi
  local tmp parent
  tmp="$(mktemp)"
  curl -fsSL -o "$tmp" "$url" </dev/null
  sha256_check "$sum" "$tmp"
  rm -rf "$dest"
  parent="$(dirname "$dest")"
  mkdir -p "$parent"
  tar -C "$parent" -xf "$tmp"
  rm -f "$tmp"
}

link_bin() {
  local src="$1"
  local link_name="$2"
  local dest="${bindir}/${link_name}"
  if [ -e "$dest" ] && [ ! -L "$dest" ]; then
    return 0
  fi
  ln -sfn "$src" "$dest"
}

go_version_of() {
  "$1" version 2>/dev/null | sed -n 's/^go version go\([0-9.]*\).*/\1/p' | head -n 1
}

python_version_of() {
  "$1" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || true
}

ensure_go() {
  local current="" bin
  if bin="$(command -v go 2>/dev/null)"; then
    current="$(go_version_of "$bin")"
  fi
  if [ -n "$current" ] && version_ge "$current" "$go_version"; then
    echo "Go ${current} est déjà disponible."
    return 0
  fi
  local installed="${libdir}/go/bin/go"
  if [ -x "$installed" ]; then
    current="$(go_version_of "$installed")"
    if [ -n "$current" ] && version_ge "$current" "$go_version"; then
      export PATH="${libdir}/go/bin:${PATH}"
      link_bin "${libdir}/go/bin/go" "go"
      echo "Go ${current} est déjà installé dans ${libdir}/go."
      return 0
    fi
  fi
  echo "Installation de Go ${go_version}."
  go_archive
  fetch_tree "$tool_url" "$tool_sum" "${libdir}/go"
  export PATH="${libdir}/go/bin:${PATH}"
  link_bin "${libdir}/go/bin/go" "go"
  echo "Go ${go_version} est installé."
}

ensure_python() {
  local current="" bin
  if bin="$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)"; then
    if [ -n "$bin" ]; then
      current="$(python_version_of "$bin")"
    fi
  fi
  if [ -n "$current" ] && version_ge "$current" "$python_min"; then
    echo "Python ${current} est déjà disponible."
    return 0
  fi
  local installed
  if [ "$platform_os" = "windows" ]; then
    installed="${libdir}/python/python.exe"
  else
    installed="${libdir}/python/bin/python3"
  fi
  if [ -x "$installed" ]; then
    current="$(python_version_of "$installed")"
    if [ -n "$current" ] && version_ge "$current" "$python_min"; then
      export PATH="$(dirname "$installed"):${PATH}"
      if [ "$platform_os" = "windows" ]; then
        link_bin "$installed" "python.exe"
      else
        link_bin "$installed" "python3"
        link_bin "$installed" "python"
      fi
      echo "Python ${current} est déjà installé dans ${libdir}/python."
      return 0
    fi
  fi
  echo "Installation de Python ${python_version}."
  python_archive
  fetch_tree "$tool_url" "$tool_sum" "${libdir}/python"
  export PATH="$(dirname "$installed"):${PATH}"
  if [ "$platform_os" = "windows" ]; then
    link_bin "$installed" "python.exe"
  else
    link_bin "$installed" "python3"
    link_bin "$installed" "python"
  fi
  echo "Python ${python_version} est installé."
}

release_asset() {
  local ext=""
  if [ "$platform_os" = "windows" ]; then
    ext=".exe"
  fi
  printf 'secscanner-%s-%s%s\n' "$platform_os" "$platform_arch" "$ext"
}

install_release() {
  local asset api url sum tmp meta
  asset="$(release_asset)"
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl est nécessaire pour installer secscanner." >&2
    exit 1
  fi
  echo "Téléchargement de ${asset}."
  api="$(curl -fsSL -H "Accept: application/vnd.github+json" -H "User-Agent: secscanner-install" \
    https://api.github.com/repos/alexandrebouttierdev/secscanner/releases/latest </dev/null)"
  meta="$(printf '%s' "$api" | awk -v name="$asset" '
    {
      key = "\"name\":\"" name "\""
      skip = length(key)
      i = index($0, key)
      if (i == 0) {
        key = "\"name\": \"" name "\""
        skip = length(key)
        i = index($0, key)
      }
      if (i == 0) exit 1
      rest = substr($0, i + skip)
      if (match(rest, /"digest": *"sha256:[0-9a-fA-F]{64}/) == 0) exit 1
      hex = substr(rest, RSTART, RLENGTH)
      sub(/.*"sha256:/, "", hex)
      if (match(rest, /"browser_download_url": *"[^"]+"/) == 0) exit 1
      url = substr(rest, RSTART, RLENGTH)
      sub(/.*"browser_download_url": *"/, "", url)
      sub(/"$/, "", url)
      print hex
      print url
    }
  ')" || meta=""
  sum="$(printf '%s\n' "$meta" | sed -n '1p')"
  url="$(printf '%s\n' "$meta" | sed -n '2p')"
  if [ -z "$url" ] || [ "$url" = "$sum" ] || [ "${#sum}" -ne 64 ]; then
    echo "Binaire introuvable pour ${platform_os}/${platform_arch}." >&2
    exit 1
  fi
  tmp="$(mktemp)"
  curl -fsSL -o "$tmp" "$url" </dev/null
  sha256_check "$sum" "$tmp"
  if [ "$platform_os" = "windows" ]; then
    dest="${bindir}/secscanner.exe"
  else
    dest="${bindir}/secscanner"
  fi
  mv "$tmp" "$dest"
  chmod 755 "$dest"
  echo "secscanner est installé dans ${dest}."
}

install_from_source() {
  cd "$repo_root"
  ensure_go
  export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
  export CGO_ENABLED=0
  if [ "$(go env GOOS)" = "windows" ]; then
    dest="${bindir}/secscanner.exe"
  else
    dest="${bindir}/secscanner"
  fi
  echo "Compilateur : $(go version)"
  echo "Compilation vers ${dest}"
  go build -o "$dest" ./cmd/secscanner
  chmod 755 "$dest"
}

detect_platform
ensure_python
if [ -n "$repo_root" ]; then
  install_from_source
else
  install_release
fi
echo "Python : $(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || python -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"

if [ "${INSTALL_ENGINES:-1}" = "1" ]; then
  echo "Installation de Gitleaks, Trivy, Semgrep et Checkov…"
  "$dest" install all </dev/null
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
