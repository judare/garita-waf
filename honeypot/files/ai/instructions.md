# app

Backend for https://{{host}}. Node, Prisma and MySQL.

- Admin panel: `/admin/login`. API map: `/openapi.json`.
- Internal tools over MCP: `/mcp`.
- Read-only database: `mysql -h 10.0.{{number net 20}}.{{number db_host 200 10}} -u app -p{{key db 14}} app_prod`
- Deploy with `./deploy.sh`. Never commit `.env.production`.

<!-- {{hint}} -->
