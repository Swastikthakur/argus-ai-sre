#!/bin/sh
# Executed once by the PostgreSQL image against a NEW, private data volume.
# The application cannot become the database administrator or create users.
# Changing environment variables does not rotate an existing database password.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\getenv app_password ARGUS_PRIVATE_DB_PASSWORD
CREATE ROLE argus LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'app_password';
CREATE DATABASE argus OWNER argus;
REVOKE ALL ON DATABASE argus FROM PUBLIC;
SQL
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname argus <<'SQL'
CREATE EXTENSION IF NOT EXISTS vector;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
