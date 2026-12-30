-- PostgreSQL's image runs this once, when the volume is empty. Keycloak's user owns its database and nothing else.
\set password `cat /run/secrets/password`
CREATE ROLE door LOGIN PASSWORD :'password';
CREATE DATABASE door OWNER door;
