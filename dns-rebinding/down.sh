#!/bin/sh
set -e
cd "$(dirname "$0")"
docker compose -f compose.yml down
