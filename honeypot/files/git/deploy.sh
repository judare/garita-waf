#!/bin/sh
set -e
. ./.env.production
npm ci --omit=dev
npx prisma migrate deploy
pm2 reload app
