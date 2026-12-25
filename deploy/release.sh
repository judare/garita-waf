#!/usr/bin/env bash
# Publica en GitHub un tag que ya está subido, con lo que baja install.sh: solo el agente, sin el cloud ni el panel.
# Sale de una vez con todos sus archivos: la última versión nunca queda a medias.
#   deploy/release.sh v1.2.3 [notas.md]
set -euo pipefail
cd "$(dirname "$0")/.."
tag=${1:?falta el tag, por ejemplo: v1.2.3}
[ -z "$(git status --porcelain)" ] || { echo "Hay cambios sin commit" >&2; exit 1; }
[ "$(git rev-parse "$tag^{commit}")" = "$(git rev-parse HEAD)" ] || { echo "$tag no es el commit actual" >&2; exit 1; }

cargo test --quiet
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
mkdir "$out/files"
for arch in x86_64 aarch64; do
  cargo build --release --target "$arch-unknown-linux-musl"
  deploy/package.sh "$arch" "$out/$arch"
  COPYFILE_DISABLE=1 tar -czf "$out/files/waf-$arch.tar.gz" -C "$out/$arch" .
done
cp deploy/install.sh "$out/files/"
(cd "$out/files" && shasum -a 256 ./*.tar.gz | sed 's#\./##' > SHA256SUMS)
if [ -n "${DRY_RUN:-}" ]; then cp -r "$out/files" "$DRY_RUN"; exit; fi
notes=(--generate-notes)
if [ -n "${2:-}" ]; then notes=(--notes-file "$2"); fi
gh release create "$tag" --repo judare/garita-waf --verify-tag --latest --title "$tag" "${notes[@]}" "$out"/files/*
