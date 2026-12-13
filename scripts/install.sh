#!/usr/bin/env sh
set -eu

REPO="${WEIGHTFORGE_REPO:-santtiag/weightforge}"
INSTALL_DIR="${WEIGHTFORGE_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${WEIGHTFORGE_VERSION:-latest}"

OS=$(uname -s)
ARCH=$(uname -m)

case "$OS/$ARCH" in
  Linux/x86_64)   TARGET="x86_64-unknown-linux-gnu" ;;
  Darwin/arm64)   TARGET="aarch64-apple-darwin" ;;
  Darwin/x86_64)  TARGET="aarch64-apple-darwin" ;;
  *)
    echo "Unsupported platform: $OS/$ARCH" >&2
    echo "Build from source with: cargo install --git https://github.com/$REPO wf-cli" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  TAG=$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
    | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$TAG" ]; then
    echo "Could not resolve latest release tag for $REPO." >&2
    exit 1
  fi
else
  TAG="$VERSION"
fi

ARCHIVE="weightforge-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/$TAG"
TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading WeightForge $TAG ($TARGET)..."
curl -fsSL "$BASE_URL/$ARCHIVE" -o "$TMP_DIR/$ARCHIVE"
curl -fsSL "$BASE_URL/SHA256SUMS.txt" -o "$TMP_DIR/SHA256SUMS.txt"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep "  $ARCHIVE\$" SHA256SUMS.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
  (cd "$TMP_DIR" && grep "  $ARCHIVE\$" SHA256SUMS.txt | shasum -a 256 -c -)
fi

mkdir -p "$INSTALL_DIR"
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
install -m 0755 "$TMP_DIR/weightforge" "$INSTALL_DIR/weightforge"
install -m 0755 "$TMP_DIR/wf" "$INSTALL_DIR/wf"

echo ""
echo "Installed weightforge & wf to $INSTALL_DIR"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) echo "Add to PATH: export PATH=\"$INSTALL_DIR:\$PATH\"" ;;
esac
echo "Try it right now (zero setup): wf quickstart"
