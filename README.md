# Mini-OAuth2

Учебный проект, реализующий упрощённый OAuth2-сервер с поддержкой RBAC (Role Based Access Control) на Spring Boot.  

# Запуск

## Auth Server (port 8080)
`mvn spring-boot:run -Dspring-boot.run.profiles=auth -Dspring-boot.run.main-class=ru.sergeev.mini.oauth.auth.AuthApp`

## Resource Server (port 8081)
`mvn spring-boot:run -Dspring-boot.run.profiles=rs -Dspring-boot.run.main-class=ru.sergeev.mini.oauth.rs.ResourceApp`

# Примеры curl-запросов

1. Получение токена по паролю (password grant)

`curl -X POST http://localhost:8080/token \
  -H 'Content-Type: application/json' \
  -d '{
    "grantType":"password",
    "username":"alice",
    "password":"pass",
    "clientId":"cli-001",
    "clientSecret":"secret",
    "scope":"payments:read payments:write"
  }'`

2. Получение токена через client_credentials (без пользователя)

`curl -X POST http://localhost:8080/token \
  -H 'Content-Type: application/json' \
  -d '{
    "grantType":"client_credentials",
    "clientId":"cli-001",
    "clientSecret":"secret",
    "scope":"payments:read"
  }'`

3. Доступ к защищённому ресурсу (GET /api/payments)

`curl -X GET http://localhost:8081/api/payments \
  -H "Authorization: Bearer <access_token>"`

4. Создание платежа (POST /api/payments)

`curl -X POST http://localhost:8081/api/payments \
  -H "Authorization: Bearer <access_token>" \
  -H 'Content-Type: application/json' \
  -d '{"amount": 150.75}'`

5. Обновление токена (refresh)

`curl -X POST http://localhost:8080/token/refresh \
  -H 'Content-Type: application/json' \
  -d '{
    "refreshToken":"<refresh_token>",
    "clientId":"cli-001",
    "clientSecret":"secret"
  }'`

6. Отзыв токена (revoke)

`curl -X POST http://localhost:8080/revoke \
  -H 'Content-Type: application/json' \
  -d '{
    "token":"<access_or_refresh>",
    "tokenTypeHint":"access",
    "clientId":"cli-001",
    "clientSecret":"secret"
  }'`

7. Интроспекция токена (introspect)

`curl -X POST http://localhost:8080/introspect \
  -H 'Content-Type: application/json' \
  -d '{
    "token":"<access_or_refresh>",
    "clientId":"cli-001",
    "clientSecret":"secret"
  }'`