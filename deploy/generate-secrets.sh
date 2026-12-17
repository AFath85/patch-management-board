#!/bin/sh
# Erzeugt die geheimen Werte für .env. Ausgabe in .env übernehmen.
set -e
echo "POSTGRES_PASSWORD=$(openssl rand -hex 24)"
echo "SECRET_KEY=$(openssl rand -hex 32)"
echo "CREDENTIAL_MASTER_KEY=$(openssl rand -base64 32)"
echo "GUAC_JSON_SECRET_KEY=$(openssl rand -hex 16)"
