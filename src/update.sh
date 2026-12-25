# `garita update`: pasa a la última versión publicada. La de ahora llega en $GARITA_NOW. Si ya es la última no toca nada:
# instalar reinicia el WAF.
set -euo pipefail
base=${GARITA_RELEASES:-https://github.com/judare/garita-waf/releases}
[ "$(id -u)" = 0 ] || { echo "Córrelo con sudo: sudo garita update" >&2; exit 1; }
last=$(curl -fsSLI --retry 3 -o /dev/null -w '%{url_effective}' "$base/latest") || { echo "No se pudo ver la última versión en $base" >&2; exit 1; }
last=${last##*/v}
[[ $last =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "No se entiende la última versión en $base" >&2; exit 1; }
if [ "$(printf '%s\n%s\n' "$last" "$GARITA_NOW" | sort -V | tail -1)" = "$GARITA_NOW" ]; then echo "Ya tienes la última: $GARITA_NOW"; exit; fi
echo "De $GARITA_NOW a $last"
file=$(mktemp); trap 'rm -f "$file"' EXIT
curl -fsSL --retry 3 -o "$file" "$base/download/v$last/install.sh"
WAF_VERSION=v$last bash "$file"
