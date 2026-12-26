#!/bin/sh
# Install phantm globally from GitHub release archives.
# Usage: curl -fsSL https://raw.githubusercontent.com/kashif821/Phantm/main/install.sh | sh

set -eu

REPO="kashif821/Phantm"
VERSION="${PHANTM_VERSION:-v2.0.0}"

info() {
  printf '%s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

detect_os() {
  case "$(uname -s)" in
    Linux*) printf 'linux' ;;
    Darwin*) printf 'darwin' ;;
    MINGW*|MSYS*|CYGWIN*) printf 'windows' ;;
    *) die "unsupported operating system: $(uname -s)" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

download() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 15 -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url"
  else
    die "curl or wget is required"
  fi
}

os="$(detect_os)"
arch="$(detect_arch)"
asset="phantm_${VERSION}_${os}_${arch}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${VERSION}"

tmp="$(mktemp -d "${TMPDIR:-/tmp}/phantm-install.XXXXXX")"
trap 'rm -rf "$tmp"' 0 1 2 15

info "Installing phantm ${VERSION} (${os}/${arch})..."
download "${base_url}/${asset}" "${tmp}/${asset}"
download "${base_url}/SHA256SUMS" "${tmp}/SHA256SUMS"

expected="$(awk -v name="$asset" '$2 == name { print $1; exit }' "${tmp}/SHA256SUMS")"
[ -n "$expected" ] || die "no checksum found for ${asset}"

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "${tmp}/${asset}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  actual="$(shasum -a 256 "${tmp}/${asset}" | awk '{ print $1 }')"
else
  die "sha256sum or shasum is required for checksum verification"
fi
[ "$expected" = "$actual" ] || die "checksum verification failed for ${asset}"

command -v tar >/dev/null 2>&1 || die "tar is required to extract the archive"
tar -xzf "${tmp}/${asset}" -C "${tmp}"

binary="phantm"
if [ "$os" = "windows" ]; then
  binary="phantm.exe"
fi
source_binary="${tmp}/phantm_${VERSION}_${os}_${arch}/${binary}"
[ -f "$source_binary" ] || die "archive is missing ${binary}"

if [ -n "${PHANTM_INSTALL_DIR:-}" ]; then
  install_dir="$PHANTM_INSTALL_DIR"
elif [ "$os" = "windows" ]; then
  install_dir="${HOME}/.local/bin"
elif [ "$(id -u)" -eq 0 ] || [ -w /usr/local/bin ]; then
  install_dir="/usr/local/bin"
elif [ -d /usr/local/bin ] && command -v sudo >/dev/null 2>&1 && [ -e /dev/tty ]; then
  install_dir="/usr/local/bin"
else
  install_dir="${HOME}/.local/bin"
fi

dest="${install_dir}/${binary}"
needs_sudo=0
if [ "$install_dir" = "/usr/local/bin" ] && [ "$(id -u)" -ne 0 ]; then
  if [ ! -d /usr/local/bin ] || [ ! -w /usr/local/bin ]; then
    needs_sudo=1
  fi
fi

if [ "$needs_sudo" -eq 1 ]; then
  sudo install -d -m 0755 "$install_dir"
  sudo install -m 0755 "$source_binary" "$dest"
else
  mkdir -p "$install_dir"
  if command -v install >/dev/null 2>&1; then
    install -m 0755 "$source_binary" "$dest"
  else
    cp "$source_binary" "$dest"
    chmod 0755 "$dest"
  fi
fi

info "Installed phantm to ${dest}"
"$dest" --version

case ":${PATH}:" in
  *":${install_dir}:"*) ;;
  *) info "Note: ${install_dir} is not on PATH; add it to run phantm from any shell." ;;
esac
