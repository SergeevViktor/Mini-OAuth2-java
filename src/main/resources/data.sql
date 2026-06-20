DELETE FROM client_grant_types;
DELETE FROM client_scopes;
DELETE FROM clients;
DELETE FROM user_roles;
DELETE FROM users;

INSERT INTO users (id, username, password_hash, info)
VALUES (1, 'alice', '$2a$12$tVPl0gU7wT.qOcFzw6atsOjXRbgEqGeS9Zfm7tYEjQ2J/OQYAxamS', 'Test user');

INSERT INTO user_roles (user_id, role) VALUES (1, 'viewer');

INSERT INTO clients (client_id, client_secret_hash, info, audience)
VALUES ('cli-001', '$2a$12$0wSSyAuenE/CSaejXQIEiOCGwzcyHU.RQZoaJ7OqIgkskntbHD/Sy', 'Test client', 'payments-api');

INSERT INTO client_grant_types (client_id, grant_type) VALUES ('cli-001', 'password');
INSERT INTO client_grant_types (client_id, grant_type) VALUES ('cli-001', 'client_credentials');

INSERT INTO client_scopes (client_id, scope) VALUES ('cli-001', 'payments:read');
INSERT INTO client_scopes (client_id, scope) VALUES ('cli-001', 'payments:write');