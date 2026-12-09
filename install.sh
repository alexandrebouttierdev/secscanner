#!/bin/sh
# curl -fsSL https://raw.githubusercontent.com/alexandrebouttierdev/secscanner/main/install.sh | sh
# Installe le binaire publié, Python 3.12 s'il manque ou s'il n'a pas pip, puis les quatre moteurs.
# Depuis un clone du dépôt, le même script compile secscanner.
set -eu

startup_path=$PATH
repo_root=""
if [ -f "$0" ]; then
  repo_root=$(CDPATH= cd "$(dirname "$0")" && pwd)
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
  sum=$1
  file=$2
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$sum" "$file" | sha256sum -c -
  else
    printf '%s  %s\n' "$sum" "$file" | shasum -a 256 -c -
  fi
}

version_ge() {
  a=$1
  b=$2
  while true; do
    ai=${a%%.*}
    bi=${b%%.*}
    ai=${ai%%[!0-9]*}
    bi=${bi%%[!0-9]*}
    ai=${ai:-0}
    bi=${bi:-0}
    if [ "$ai" -gt "$bi" ]; then
      return 0
    fi
    if [ "$ai" -lt "$bi" ]; then
      return 1
    fi
    case "$a" in
      *.*) a=${a#*.} ;;
      *) a="" ;;
    esac
    case "$b" in
      *.*) b=${b#*.} ;;
      *) b="" ;;
    esac
    if [ -z "$a" ] && [ -z "$b" ]; then
      return 0
    fi
  done
}

detect_platform() {
  os=$(uname -s)
  arch=$(uname -m)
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
  platform_os=$os
  platform_arch=$arch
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

clear_quarantine() {
  if [ "$(uname -s)" != "Darwin" ]; then
    return 0
  fi
  if command -v xattr >/dev/null 2>&1; then
    xattr -dr com.apple.quarantine "$1" 2>/dev/null || true
  fi
}

fetch_tree() {
  tree_url=$1
  tree_sum=$2
  tree_dest=$3
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl est nécessaire pour installer Go et Python." >&2
    exit 1
  fi
  tree_tmp=$(mktemp)
  curl -fsSL -o "$tree_tmp" "$tree_url" </dev/null
  sha256_check "$tree_sum" "$tree_tmp"
  rm -rf "$tree_dest"
  tree_parent=$(dirname "$tree_dest")
  mkdir -p "$tree_parent"
  tar -C "$tree_parent" -xf "$tree_tmp"
  rm -f "$tree_tmp"
  clear_quarantine "$tree_dest"
}

link_bin() {
  link_src=$1
  link_name=$2
  link_dest="${bindir}/${link_name}"
  if [ -e "$link_dest" ] && [ ! -L "$link_dest" ]; then
    return 0
  fi
  ln -sfn "$link_src" "$link_dest"
}

go_version_of() {
  "$1" version 2>/dev/null | sed -n 's/^go version go\([0-9.]*\).*/\1/p' | head -n 1
}

python_version_of() {
  "$1" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || true
}

ensure_go() {
  current=""
  if bin=$(command -v go 2>/dev/null); then
    current=$(go_version_of "$bin" || true)
  fi
  if [ -n "$current" ] && version_ge "$current" "$go_version"; then
    echo "Go ${current} est déjà disponible."
    return 0
  fi
  installed="${libdir}/go/bin/go"
  if [ -x "$installed" ]; then
    current=$(go_version_of "$installed" || true)
    if [ -n "$current" ] && version_ge "$current" "$go_version"; then
      PATH="${libdir}/go/bin:${PATH}"
      export PATH
      link_bin "${libdir}/go/bin/go" "go"
      echo "Go ${current} est déjà installé dans ${libdir}/go."
      return 0
    fi
  fi
  echo "Installation de Go ${go_version}."
  go_archive
  fetch_tree "$tool_url" "$tool_sum" "${libdir}/go"
  PATH="${libdir}/go/bin:${PATH}"
  export PATH
  link_bin "${libdir}/go/bin/go" "go"
  echo "Go ${go_version} est installé."
}

python_has_pip() {
  "$1" -m pip --version >/dev/null 2>&1
}

use_python() {
  py_installed=$1
  PATH="$(dirname "$py_installed"):${PATH}"
  export PATH
  if [ "$platform_os" = "windows" ]; then
    link_bin "$py_installed" "python.exe"
  else
    link_bin "$py_installed" "python3"
    link_bin "$py_installed" "python"
  fi
}

ensure_python() {
  current=""
  bin=$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)
  if [ -n "$bin" ]; then
    current=$(python_version_of "$bin" || true)
    if [ -n "$current" ] && version_ge "$current" "$python_min" && python_has_pip "$bin"; then
      echo "Python ${current} est déjà disponible."
      return 0
    fi
    if [ -n "$current" ] && version_ge "$current" "$python_min"; then
      echo "Python ${current} n'a pas pip."
    fi
  fi
  if [ "$platform_os" = "windows" ]; then
    installed="${libdir}/python/python.exe"
  else
    installed="${libdir}/python/bin/python3"
  fi
  if [ -x "$installed" ]; then
    current=$(python_version_of "$installed" || true)
    if [ -n "$current" ] && version_ge "$current" "$python_min" && python_has_pip "$installed"; then
      use_python "$installed"
      echo "Python ${current} est déjà installé dans ${libdir}/python."
      return 0
    fi
  fi
  echo "Installation de Python ${python_version}."
  python_archive
  fetch_tree "$tool_url" "$tool_sum" "${libdir}/python"
  use_python "$installed"
  echo "Python ${python_version} est installé."
}

github_release() {
  token=""
  if [ -n "${GITHUB_TOKEN:-}" ]; then
    token=$GITHUB_TOKEN
  elif [ -n "${GH_TOKEN:-}" ]; then
    token=$GH_TOKEN
  fi
  if [ -n "$token" ]; then
    curl -fsSL -H "Authorization: Bearer ${token}" -H "Accept: application/vnd.github+json" -H "User-Agent: secscanner-install" \
      https://api.github.com/repos/alexandrebouttierdev/secscanner/releases/latest </dev/null
  else
    curl -fsSL -H "Accept: application/vnd.github+json" -H "User-Agent: secscanner-install" \
      https://api.github.com/repos/alexandrebouttierdev/secscanner/releases/latest </dev/null
  fi
}

release_asset() {
  ext=""
  if [ "$platform_os" = "windows" ]; then
    ext=".exe"
  fi
  printf 'secscanner-%s-%s%s\n' "$platform_os" "$platform_arch" "$ext"
}

install_release() {
  asset=$(release_asset)
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl est nécessaire pour installer secscanner." >&2
    exit 1
  fi
  echo "Téléchargement de ${asset}."
  api=$(github_release) || {
    echo "Impossible de lire la dernière release." >&2
    exit 1
  }
  meta=$(printf '%s' "$api" | awk -v name="$asset" '
    {
      key = "\"name\":\"" name "\""
      i = index($0, key)
      if (i == 0) {
        key = "\"name\": \"" name "\""
        i = index($0, key)
      }
      if (i == 0) exit 1
      rest = substr($0, i + length(key))
      d = index(rest, "sha256:")
      if (d == 0) exit 1
      hex = substr(rest, d + 7, 64)
      u = index(rest, "browser_download_url")
      if (u == 0) exit 1
      tail = substr(rest, u)
      h = index(tail, "http")
      if (h == 0) exit 1
      url = substr(tail, h)
      end = index(url, "\"")
      if (end == 0) exit 1
      url = substr(url, 1, end - 1)
      print hex
      print url
    }
  ') || meta=""
  sum=$(printf '%s\n' "$meta" | sed -n '1p')
  url=$(printf '%s\n' "$meta" | sed -n '2p')
  case "$sum" in
    *[!0-9a-fA-F]*) sum="" ;;
  esac
  case "$url" in
    https://github.com/alexandrebouttierdev/secscanner/releases/download/*) ;;
    *) url="" ;;
  esac
  if [ -z "$url" ] || [ "${#sum}" -ne 64 ]; then
    echo "Binaire introuvable pour ${platform_os}/${platform_arch}." >&2
    exit 1
  fi
  tmp=$(mktemp)
  curl -fsSL -o "$tmp" "$url" </dev/null
  sha256_check "$sum" "$tmp"
  if [ "$platform_os" = "windows" ]; then
    dest="${bindir}/secscanner.exe"
  else
    dest="${bindir}/secscanner"
  fi
  mv "$tmp" "$dest"
  chmod 755 "$dest"
  clear_quarantine "$dest"
  if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "$dest" >/dev/null 2>&1 || true
  fi
  echo "secscanner est installé dans ${dest}."
}

install_from_source() {
  cd "$repo_root"
  ensure_go
  if [ -z "${GOTOOLCHAIN:-}" ]; then
    GOTOOLCHAIN=auto
    export GOTOOLCHAIN
  fi
  CGO_ENABLED=0
  export CGO_ENABLED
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

remember_path() {
  rc=$1
  if [ -f "$rc" ] && grep -q '# secscanner PATH' "$rc"; then
    return 0
  fi
  printf '\n# secscanner PATH\nexport PATH="%s:$PATH"\n' "$bindir" >> "$rc"
  echo "PATH mis à jour dans ${rc}."
}

link_into_path() {
  command_name=$(basename "$dest")
  saved_ifs=$IFS
  IFS=:
  for dir in $startup_path; do
    IFS=$saved_ifs
    if [ -z "$dir" ] || [ ! -d "$dir" ] || [ ! -w "$dir" ]; then
      continue
    fi
    target="${dir}/${command_name}"
    if [ "$target" = "$dest" ]; then
      return 0
    fi
    if [ -e "$target" ] && [ ! -L "$target" ]; then
      continue
    fi
    ln -sfn "$dest" "$target"
    return 0
  done
  IFS=$saved_ifs
  return 1
}

persist_path() {
  case "$bindir" in
    "${HOME}/"*) ;;
    *)
      echo "Ajoutez ce répertoire au PATH :"
      printf '  export PATH="%s:$PATH"\n' "$bindir"
      return 0
      ;;
  esac
  found=0
  for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.zprofile" "$HOME/.profile" "$HOME/.bash_profile"; do
    if [ -f "$rc" ]; then
      remember_path "$rc"
      found=1
    fi
  done
  if [ "$found" -eq 0 ]; then
    case "${SHELL:-}" in
      */zsh)
        remember_path "$HOME/.zshrc"
        ;;
      *)
        remember_path "$HOME/.bashrc"
        remember_path "$HOME/.profile"
        ;;
    esac
  fi
}

detect_platform
ensure_python
if [ -n "$repo_root" ]; then
  install_from_source
else
  install_release
fi

if ! "$dest" version </dev/null; then
  echo "secscanner a été installé dans ${dest} mais ne démarre pas." >&2
  exit 1
fi
pybin=$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)
if [ -n "$pybin" ]; then
  echo "Python : $(python_version_of "$pybin")"
fi

engines_failed=0
if [ "${INSTALL_ENGINES:-1}" = "1" ]; then
  echo "Installation de Gitleaks, Trivy, Semgrep et Checkov…"
  if ! "$dest" install all </dev/null; then
    engines_failed=1
    echo "Les moteurs n'ont pas tous été installés." >&2
  fi
fi

echo "secscanner est prêt."
case ":${startup_path}:" in
  *":${bindir}:"*)
    echo "Lancez : secscanner"
    ;;
  *)
    persist_path
    if link_into_path; then
      echo "Lancez : secscanner"
    else
      echo "Dans ce terminal : ${dest}"
      echo "Dans un nouveau terminal : secscanner"
    fi
    ;;
esac
if [ "$engines_failed" -eq 1 ]; then
  exit 1
fi
