#!/usr/bin/env bash
# Compila el cloud (con el panel adentro), lo sube y lo instala. Si el nuevo no arranca, vuelve el anterior.
#   WAF_SSH="ssh -i llave.pem usuario@servidor" deploy/cloud/deploy.sh
# La primera vez deja /etc/garita/garita.toml para llenar: después va el nginx.conf de esta carpeta.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${WAF_SSH:?falta WAF_SSH, por ejemplo: ssh -i llave.pem usuario@servidor}"
arch=${WAF_ARCH:-x86_64}

(cd ui && pnpm install --frozen-lockfile --silent && pnpm build)
cargo test --quiet --features cloud & tests=$!
cargo build --release --features cloud --bin garita-cloud --target "$arch-unknown-linux-musl"
wait "$tests"

out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
cp "target/$arch-unknown-linux-musl/release/garita-cloud" deploy/cloud/garita-cloud.service deploy/cloud/garita.example.toml "$out/"
COPYFILE_DISABLE=1 tar -cf - -C "$out" . | $WAF_SSH '
set -eu
new=$(mktemp -d); trap "sudo rm -rf $new" EXIT
tar -xf - -C "$new"
sudo install -d /opt/garita /etc/garita
sudo install -m 644 "$new/garita-cloud.service" /etc/systemd/system/
if [ ! -f /etc/garita/garita.toml ]; then
  sudo install -m 644 "$new/garita.example.toml" /etc/garita/garita.toml
  sudo install -m 755 "$new/garita-cloud" /opt/garita/garita-cloud
  sudo systemctl daemon-reload
  echo "Llena /etc/garita/garita.toml y /etc/garita/resend.key, y después: sudo systemctl enable --now garita-cloud"
  exit
fi
"$new/garita-cloud" check /etc/garita/garita.toml
port=$(sed -n "s/^listen *= *\"\(.*\)\".*/\1/p" /etc/garita/garita.toml)
base=$(sed -n "s#^url *= *\"https*://[^/\"]*\([^\"]*\)\".*#\1#p" /etc/garita/garita.toml)
healthy() { for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 0.5; curl -fsS -m 2 "http://$port$base/health" >/dev/null 2>&1 && return 0; done; return 1; }
[ ! -f /opt/garita/garita-cloud ] || sudo cp -p /opt/garita/garita-cloud /opt/garita/garita-cloud.prev
sudo install -m 755 "$new/garita-cloud" /opt/garita/new && sudo mv /opt/garita/new /opt/garita/garita-cloud
sudo systemctl daemon-reload
sudo systemctl enable --quiet garita-cloud
sudo systemctl restart garita-cloud || true
if healthy; then echo "Cloud desplegado"; exit; fi
echo "El nuevo no arranca" >&2
sudo journalctl -u garita-cloud -n 15 --no-pager >&2 || true
if [ -f /opt/garita/garita-cloud.prev ]; then
  sudo mv /opt/garita/garita-cloud.prev /opt/garita/garita-cloud
  sudo systemctl reset-failed garita-cloud 2>/dev/null || true
  sudo systemctl restart garita-cloud || true
  if healthy; then echo "Volvió el anterior" >&2; fi
fi
exit 1'
