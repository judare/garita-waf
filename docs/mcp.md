# Garita por MCP

Un asistente de IA (Claude Code, Cursor o cualquiera que hable MCP) puede consultar y cambiar en Garita Cloud lo mismo que el panel: buscar ataques, probar y crear reglas, bloquear, ajustar rutas.

## Conectarlo

1. En el panel: tu cuenta › Asistentes de IA › Crear llave. Pide tu contraseña y la muestra una sola vez.
2. En Claude Code:

```sh
claude mcp add --transport http garita https://<tu panel>/mcp \
  --header "Authorization: Bearer gm_…"
```

En los demás, la misma dirección y el mismo encabezado. Los conectores de claude.ai y ChatGPT piden OAuth, que todavía no está.

## Las llaves

- **Solo ve** (lo normal) o **también cambia**. Una de solo lectura ni siquiera ve las herramientas que cambian algo.
- Sirve para todos los servidores de la cuenta, y para los proyectos a los que te invitaron, con el permiso que tengas ahí. Son máximo 10.
- Se guarda solo su sha256. Deja de servir al quitarla, al recuperar la contraseña por correo y al borrar la cuenta.
- 120 llamadas por minuto cada una.

## Las herramientas

| Para | Herramientas |
|---|---|
| Ver | `list_servers`, `get_overview`, `get_traffic`, `list_requests`, `list_attacks`, `get_ip_activity`, `list_honeypot`, `get_honeypot_visit`, `list_blocks`, `list_changes`, `list_rules`, `get_behavior`, `list_crowds`, `list_routes`, `list_trusted`, `list_networks`, `get_country`, `list_accounts`, `get_account` |
| Reglas propias | `rule_guide` (la guía, [`custom-rules.md`](custom-rules.md)), `try_rule`, `save_rule`, `remove_rule` |
| Casos | `set_case`: cerrar un ataque, abrirlo otra vez o dejarle una nota |
| Bloquear y confiar | `block_ip`, `unblock_ip`, `trust_ip`, `untrust_ip`, `save_group`, `remove_group`, `set_account` |
| Ajustes | `set_project`, `set_rule`, `set_block_times`, `set_normal`, `set_crowd`, `move_to_crowd`, `set_traps`, `set_turns`, `set_honeypot_routes`, `set_decoy`, `set_honeypot_who`, `set_country`, `set_network`, `set_route` |

- Con un solo servidor o proyecto no hay que decir cuál; con varios, `server` y `project` van por id o por nombre.
- Una regla nueva queda en `monitor` si no se pide otra cosa, y un bloqueo dura un día.
- `deny` solo rechaza; `block` además bloquea la IP y los usuarios que la han usado.
- Nadie bloquea la IP desde la que se conecta.

## Qué tener en cuenta

- Lo que el asistente consulta le llega a su proveedor de IA: IP, rutas y, si la app los manda, nombres de cuentas. El cloud no guarda nada de eso.
- Las direcciones y los navegadores los escribe quien ataca, y pueden traer órdenes para el asistente. Se le advierte que son datos, pero con una llave que cambia cosas conviene aprobar cada cambio.

## Por dentro

`POST /mcp`, JSON-RPC 2.0 sin sesión ni SSE (`src/cloud/mcp.rs`). Cada herramienta termina en una acción de `src/admin.rs`, que contesta el agente. Pruebas: `node test/mcp.mjs <waf> <garita-cloud>`.
