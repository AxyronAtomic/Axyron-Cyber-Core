#!/usr/bin/env bash
set -euo pipefail

: "${UV_INSTALL_DIR:?UV_INSTALL_DIR must point to the private installation bin directory}"
mkdir -p -- "$UV_INSTALL_DIR"
for target in "$UV_INSTALL_DIR/uv" "$UV_INSTALL_DIR/uvx"; do
  if [[ -L "$target" || ( -e "$target" && ! -f "$target" ) ]]; then
    echo "Refusing non-regular uv destination: $target" >&2
    exit 1
  fi
done
case "$(uname -s):$(uname -m)" in
  Linux:x86_64)
    asset="uv-x86_64-unknown-linux-gnu.tar.gz"
    member="uv-x86_64-unknown-linux-gnu/uv"
    uv_sha="f29c3e94ffabd7e6f3ba521dba169a9b7ec12100bf3257087f0f24f6123f3645"
    uvx_member="uv-x86_64-unknown-linux-gnu/uvx"
    ;;
  Darwin:arm64)
    asset="uv-aarch64-apple-darwin.tar.gz"
    member="uv-aarch64-apple-darwin/uv"
    uv_sha="60fbd5c8a1ed681845eea28d9d622fcde03c51e91a43465b64a1e17db1ed3472"
    uvx_member="uv-aarch64-apple-darwin/uvx"
    ;;
  Darwin:x86_64)
    asset="uv-x86_64-apple-darwin.tar.gz"
    member="uv-x86_64-apple-darwin/uv"
    uv_sha="63ba17fdda55ad1a230d4b37fc6017ffa10c23688c83818bd3bfdf914c652a02"
    uvx_member="uv-x86_64-apple-darwin/uvx"
    ;;
  *)
    echo "Unsupported uv bootstrap target: $(uname -s) $(uname -m)" >&2
    exit 1
    ;;
esac

tmp="$(mktemp -d "${TMPDIR:-/tmp}/axyron-uv.XXXXXXXX")"
chmod 700 "$tmp"
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
archive="$tmp/$asset"
url="https://github.com/astral-sh/uv/releases/download/0.13.6/$asset"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 "$url" -o "$archive"

if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$archive" | awk '{print $1}')"
else
  actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
fi
if [[ "$actual" != "$uv_sha" ]]; then
  echo "uv archive SHA-256 mismatch; refusing installation" >&2
  exit 1
fi

uv_tmp="$tmp/uv"
uvx_tmp="$tmp/uvx"
tar -xOzf "$archive" "$member" > "$uv_tmp"
tar -xOzf "$archive" "$uvx_member" > "$uvx_tmp"
chmod 755 "$uv_tmp" "$uvx_tmp"
install -m 0755 "$uv_tmp" "$UV_INSTALL_DIR/uv"
install -m 0755 "$uvx_tmp" "$UV_INSTALL_DIR/uvx"
"$UV_INSTALL_DIR/uv" --version
