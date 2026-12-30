#!/usr/bin/env bash
# Instala o actualiza el WAF en este servidor (Linux con systemd), con la última versión publicada en GitHub:
#   curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh | sudo bash
# Lo conecta con su panel, que da esta línea ya lista:
#   curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh | sudo bash -s -- --url https://… --key gk_…
# Con archivos de proyecto los agrega, e instala el WAF solo si falta:
#   curl -fsSL https://github.com/judare/garita-waf/releases/latest/download/install.sh | sudo bash -s -- tienda.toml
# WAF_VERSION=v1.2.3 pide una versión. Si la nueva no arranca, vuelve la anterior. No toca los proyectos de /etc/waf.
set -euo pipefail
repo=judare/garita-waf

die() { echo "$*" >&2; exit 1; }
healthy() { for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 0.5; curl -fsS -m 2 http://127.0.0.1:4501/_waf_health >/dev/null 2>&1 && return 0; done; return 1; }

# Lo que `waf.service` pide y un systemd viejo no tiene (Amazon Linux 2 trae el 219): el usuario se crea aquí, sus carpetas
# también, y la llave del panel se deja donde él la lee. Lo que solo encierra más al servicio se quita: ahí no existe
systemd=$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9]*\).*/\1/p')
is_old() { [ "${systemd:-999}" -lt 235 ]; }
fit() {
  is_old || return 0
  local file
  for file in "$new"/waf*.service; do
    sed -i -E \
      -e '/^(DynamicUser|StateDirectory|StateDirectoryMode|IPAddressDeny|IPAddressAllow|SocketBindDeny|SystemCallFilter|MemoryDenyWriteExecute|LockPersonality|Restrict(Namespaces|Realtime|SUIDSGID)|ProtectKernel[A-Za-z]*|Protect(ControlGroups|Clock|Hostname|Proc)|ReadWritePaths)=/d' \
      -e 's/^MemoryMax=/MemoryLimit=/; s/^ProtectSystem=strict/ProtectSystem=full/' \
      -e 's#^LoadCredential=.*#Environment=CREDENTIALS_DIRECTORY=/etc/waf/cred#' "$file"
  done
  id waf >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/waf --shell /sbin/nologin waf
  install -d -o waf -g waf -m 700 /var/lib/waf /etc/waf/cred
  if [ -f /etc/waf/cloud.key ]; then give_key; fi
}
give_key() { install -o waf -g waf -m 600 /etc/waf/cloud.key /etc/waf/cred/cloud.key; }

# Deja en $new lo publicado, revisado contra su suma
download() {
  local arch from
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "No hay versión para $(uname -m)" ;;
  esac
  from=https://github.com/$repo/releases/latest/download
  if [ -n "${WAF_VERSION:-}" ]; then from=https://github.com/$repo/releases/download/$WAF_VERSION; fi
  echo "Bajando ${WAF_VERSION:-la última versión}…"
  curl -fsSL --retry 3 -o "$new/waf-$arch.tar.gz" "$from/waf-$arch.tar.gz" || die "No se pudo bajar de $from"
  curl -fsSL --retry 3 -o "$new/SHA256SUMS" "$from/SHA256SUMS" || die "No se pudo bajar de $from"
  (cd "$new" && grep " waf-$arch.tar.gz\$" SHA256SUMS | sha256sum -c --quiet -) || die "El archivo no coincide con su suma: no se instaló nada"
  tar -xzf "$new/waf-$arch.tar.gz" --no-same-owner -C "$new"
}

# Lo que cada sitio incluye en su nginx. Lo que ya está no se toca
nginx_files() {
  [ -d /etc/nginx ] || { echo "Sin nginx: mira deploy/nginx en https://github.com/$repo"; return 0; }
  install -d /etc/nginx/snippets /etc/nginx/conf.d
  local file added=
  for file in waf-check waf-error-page waf-errors; do
    [ -e "/etc/nginx/snippets/$file.conf" ] || install -m 644 "$new/nginx/$file.conf" /etc/nginx/snippets/
  done
  if ! grep -rqs "upstream waf_check" /etc/nginx; then install -m 644 "$new/nginx/waf.conf" /etc/nginx/conf.d/waf.conf; added=1; fi
  [ -n "$added" ] || return 0
  if nginx -t 2>/dev/null; then systemctl reload nginx 2>/dev/null || true
  else rm /etc/nginx/conf.d/waf.conf; echo "nginx no aceptó waf.conf: revisa \"nginx -t\" y agrégalo a mano" >&2; fi
}

setup() {
  if [ -n "${WAF_PACKAGE:-}" ]; then new=$WAF_PACKAGE; else download; fi
  chmod 755 "$new" "$new/waf"
  fit
  install -d /opt/waf /opt/waf/lists /etc/waf /etc/waf/apps
  [ -f /etc/waf/waf.toml ] || install -m 644 "$new/waf.example.toml" /etc/waf/waf.toml
  "$new/waf" check /etc/waf/waf.toml
  if [ -f /opt/waf/waf ]; then cp -p /opt/waf/waf /opt/waf/waf.prev; fi
  install -m 755 "$new/waf" /opt/waf/waf.new && mv /opt/waf/waf.new /opt/waf/waf
  # el nombre con que se ve en `ps`
  ln -sfn waf /opt/waf/garita
  local same= gone=
  if cmp -s "$new/waf.service" /etc/systemd/system/waf.service && systemctl is-active --quiet waf; then same=1; fi
  install -m 644 "$new"/waf*.service "$new"/waf*.timer /etc/systemd/system/
  install -m 755 "$new/project.sh" /opt/waf/project.sh
  # `sudo garita update`. Si ya hay otro programa con ese nombre, se respeta
  if [ ! -e /usr/local/bin/garita ] || [ "$(readlink /usr/local/bin/garita)" = /opt/waf/waf ]; then install -d /usr/local/bin; ln -sfn /opt/waf/waf /usr/local/bin/garita; fi
  # en algunos, sudo no busca en /usr/local/bin
  if command -v sudo >/dev/null && ! sudo sh -c 'command -v garita' >/dev/null 2>&1 && [ ! -e /usr/bin/garita ]; then ln -s /opt/waf/waf /usr/bin/garita; fi
  systemctl daemon-reload
  systemctl enable --quiet --now waf-geo.timer waf-lists.timer
  if [ ! -f /opt/waf/lists/tor.txt ] || [ ! -f /opt/waf/lists/vpn-icloud.txt ]; then systemctl start waf-lists || echo "Falta alguna lista de Tor o VPN: esa regla no hace nada (journalctl -u waf-lists)" >&2; fi
  if [ ! -f /opt/waf/city.mmdb ] || [ ! -f /opt/waf/asn.mmdb ]; then systemctl start waf-geo || echo "Sin bases de ubicación: faltan el mapa, los países o los proveedores" >&2; fi
  systemctl enable --quiet waf
  # el que corre le pasa sus puertos al nuevo. Si cambió el servicio, deja de recibir y espera a que termine lo abierto;
  # mientras, nginx va directo a cada app
  if [ -n "$same" ]; then /opt/waf/waf restart || gone=1
  else
    if systemctl is-active --quiet waf; then /opt/waf/waf drain || true; fi
    systemctl restart waf || true
  fi
  if [ -n "$gone" ] || ! healthy; then
    echo "El nuevo no arranca" >&2
    journalctl -u waf -n 15 --no-pager >&2 || true
    if [ -f /opt/waf/waf.prev ]; then
      cp -p /opt/waf/waf.prev /opt/waf/waf.new && mv /opt/waf/waf.new /opt/waf/waf
      # si no alcanzó a cambiar de proceso, el anterior nunca dejó de recibir
      if [ -z "$gone" ] || ! healthy; then
        # tras varios arranques fallidos systemd no deja intentar otro
        systemctl reset-failed waf 2>/dev/null || true
        systemctl restart waf || true
      fi
      if healthy; then echo "Volvió el anterior" >&2; else echo "El anterior tampoco arranca: journalctl -u waf" >&2; fi
    fi
    exit 1
  fi
  nginx_files
  echo "WAF desplegado"
  # quien ya estaba conectado, con el binario nuevo
  if [ -f /etc/waf/cloud.key ]; then systemctl enable --quiet waf-cloud && systemctl restart waf-cloud; fi
}

# El panel: a dónde se conecta y con qué llave
link() {
  local toml=/etc/waf/waf.toml old
  old=$(mktemp); cp -p $toml "$old"
  # [cloud] es una tabla: va al final, o se le cambia la dirección a la que ya está
  if grep -q '^\[cloud\]' $toml; then sed -i "/^\[cloud\]/,/^\[/s|^url *=.*|url = \"$url\"|" $toml
  else printf '\n[cloud]\nurl = "%s"\n' "$url" >> $toml; fi
  if ! /opt/waf/waf check $toml; then cp -p "$old" $toml; rm -f "$old"; die "waf.toml no quedó bien: no se cambió"; fi
  (umask 077; echo "$key" > /etc/waf/cloud.key)
  if is_old; then give_key; fi
  if ! cmp -s "$old" $toml; then
    systemctl restart waf || true
    if ! healthy; then cp -p "$old" $toml; systemctl reset-failed waf 2>/dev/null || true; systemctl restart waf; rm -f "$old"; die "El WAF no arranca con el panel: quedó como estaba"; fi
  fi
  rm -f "$old"
  systemctl enable --quiet waf-cloud
  systemctl restart waf-cloud
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 1
    if journalctl -u waf-cloud --since -15s --no-pager 2>/dev/null | grep -q "conectado al cloud"; then echo "Conectado a $url"; return 0; fi
  done
  echo "Instalado, pero todavía no se conecta a $url:" >&2
  journalctl -u waf-cloud -n 3 --no-pager >&2 || true
}

# todo adentro: si la descarga se corta, no corre a medias
main() {
  [ "$(id -u)" = 0 ] || die "Córrelo con sudo"
  command -v systemctl >/dev/null || die "Necesita Linux con systemd"
  local file url= key=
  while [ $# -gt 0 ]; do case "$1" in
    --url) url=${2:?falta la dirección}; shift 2 ;;
    --key) key=${2:?falta la llave}; shift 2 ;;
    *) break ;;
  esac; done
  [ -z "$url$key" ] || { [ -n "$url" ] && [ -n "$key" ]; } || die "--url y --key van juntos"
  if [ -n "$key" ]; then
    [[ $url =~ ^https?://[A-Za-z0-9.:/_-]+$ ]] || die "Esa --url no sirve: $url"
    [[ $key =~ ^gk_[0-9a-f]{48}$ ]] || die "Esa --key no sirve: cópiala otra vez del panel"
  fi
  for file in "$@"; do [ -f "$file" ] || die "No existe $file"; done
  new=$(mktemp -d); trash=$new; trap 'rm -rf "$trash"' EXIT
  if [ $# = 0 ] || [ ! -x /opt/waf/project.sh ]; then setup; fi
  if [ -n "$key" ]; then link; fi
  if [ $# -gt 0 ]; then /opt/waf/project.sh "$@"; fi
}
main "$@"
