CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    info TEXT
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id BIGINT REFERENCES users(id),
    role VARCHAR(100)
);

CREATE TABLE IF NOT EXISTS clients (
    client_id VARCHAR(255) PRIMARY KEY,
    client_secret_hash VARCHAR(255) NOT NULL,
    info TEXT,
    audience VARCHAR(255)
);

CREATE TABLE IF NOT EXISTS client_grant_types (
    client_id VARCHAR(255) REFERENCES clients(client_id),
    grant_type VARCHAR(100)
);

CREATE TABLE IF NOT EXISTS client_scopes (
    client_id VARCHAR(255) REFERENCES clients(client_id),
    scope VARCHAR(255)
);

CREATE TABLE IF NOT EXISTS refresh_index (
    refresh_id VARCHAR(255) PRIMARY KEY,
    user_id VARCHAR(255),
    client_id VARCHAR(255),
    expires_at TIMESTAMP,
    rotated BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS revocation (
    token_id VARCHAR(255) PRIMARY KEY,
    token_type VARCHAR(50), -- 'access' or 'refresh'
    revoked_at TIMESTAMP,
    expires_at TIMESTAMP
);