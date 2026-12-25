#!/bin/sh
# Compilador de C para el servidor (linux musl) desde el Mac: `zig` trae todo. No conoce el nombre que Rust le da al
# destino, así que se cambia por el suyo.
target=x86_64-linux-musl
for a do
  shift
  case "$a" in
    --target=aarch64*) target=aarch64-linux-musl ;;
    --target=*) ;;
    *) set -- "$@" "$a" ;;
  esac
done
exec zig cc -target "$target" -fno-sanitize=undefined "$@"
