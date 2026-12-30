#!/usr/bin/env bash
# Instala, actualiza o quita un proyecto en el WAF. Si la config queda mal, no cambia nada.
#   En el servidor:  sudo /opt/waf/project.sh tienda.toml [otro.toml…]   |   sudo /opt/waf/project.sh --remove tienda
#   Desde otro lado: WAF_SSH="ssh …" deploy/project.sh, con lo mismo
set -euo pipefail
remove=
if [ "${1:-}" = --remove ]; then
  remove=${2:?falta el id del proyecto}
  [[ $remove =~ ^[a-z0-9-]+$ ]] || { echo "id inválido: $remove" >&2; exit 1; }
elif [ $# = 0 ]; then
  echo "falta el archivo del proyecto" >&2; exit 1
fi

if [ -n "${WAF_SSH:-}" ]; then
  if [ -n "$remove" ]; then exec $WAF_SSH "sudo /opt/waf/project.sh --remove '$remove'"; fi
  dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
  cp "$@" "$dir/"
  (cd "$dir" && COPYFILE_DISABLE=1 tar -cf - ./*.toml) | $WAF_SSH '
    set -eu
    dir=$(mktemp -d); trap "rm -rf $dir" EXIT
    tar -xf - -C "$dir"
    sudo /opt/waf/project.sh "$dir"/*.toml'
  exit
fi

[ "$(id -u)" = 0 ] || { echo "Córrelo con sudo, o pon WAF_SSH para hacerlo en otro servidor" >&2; exit 1; }
new=$(mktemp -d); trap 'rm -rf "$new"' EXIT
install -d /etc/waf/apps
cp -r /etc/waf/waf.toml /etc/waf/apps "$new/"
if [ -n "$remove" ]; then rm "$new/apps/$remove.toml"; else cp "$@" "$new/apps/"; fi
/opt/waf/waf check "$new/waf.toml"
# el servicio solo habla con esta máquina, y con las de las apps que viven en otra
remotes=$(/opt/waf/waf remotes "$new/waf.toml")
dropin=/etc/systemd/system/waf.service.d/remotes.conf
allow() {
  if [ -s "$1" ]; then install -D -m 644 "$1" "$dropin"; else rm -f "$dropin"; fi
  systemctl daemon-reload
}
if [ -f "$dropin" ]; then cp "$dropin" "$new/remotes.prev"; fi
# un systemd de antes del 235 no sabe encerrarlo así (`fit` en install.sh)
systemd=$(systemctl --version | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
if [ -n "$remotes" ] && [ "${systemd:-999}" -ge 235 ]; then
  { echo "[Service]"; echo "$remotes" | while read -r ip _; do echo "IPAddressAllow=$ip"; done | sort -u; } > "$new/remotes.conf"
fi
# un reinicio sin cortar no cambia lo que systemd ya le puso al servicio
same=; if cmp -s "$new/remotes.conf" "$dropin" || { [ ! -e "$new/remotes.conf" ] && [ ! -e "$dropin" ]; }; then same=1; fi
chmod 644 "$new"/apps/*.toml 2>/dev/null || true
rm -rf /etc/waf/apps.prev && mv /etc/waf/apps /etc/waf/apps.prev && cp -r "$new/apps" /etc/waf/apps
chown -R root:root /etc/waf/apps && chmod 755 /etc/waf/apps
allow "$new/remotes.conf"
healthy() { curl -fsS -m 2 http://127.0.0.1:4501/_waf_health >/dev/null 2>&1; }
gone=
if [ -n "$same" ]; then /opt/waf/waf restart || gone=1
else /opt/waf/waf drain || true; systemctl restart waf || true; fi
if [ -z "$gone" ]; then for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 0.5; if healthy; then
  echo "Proyectos al día"
  if [ -n "$remotes" ]; then echo "$remotes" | while read -r ip port; do
    timeout 3 bash -c "exec 3<>/dev/tcp/$ip/$port" 2>/dev/null || echo "Ojo: este servidor no llega a $ip puerto $port (¿firewall?)" >&2
  done; fi
  exit 0
fi; done; fi
echo "El WAF no arranca: vuelve la config anterior" >&2
rm -rf /etc/waf/apps && mv /etc/waf/apps.prev /etc/waf/apps && allow "$new/remotes.prev"
# si no alcanzó a cambiar de proceso, el de antes sigue recibiendo con su config
if [ -n "$gone" ] && healthy; then exit 1; fi
# tras varios arranques fallidos systemd no deja intentar otro
systemctl reset-failed waf 2>/dev/null || true
systemctl restart waf
exit 1
