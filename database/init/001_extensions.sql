-- Runs automatically on first container start (mounted into
-- /docker-entrypoint-initdb.d by docker-compose.yml).
-- Table creation itself is handled by SQLAlchemy/Alembic from the backend;
-- this file only sets up extensions and anything Postgres-specific.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
