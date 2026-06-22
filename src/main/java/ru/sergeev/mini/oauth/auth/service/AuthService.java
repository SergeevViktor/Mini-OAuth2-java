package ru.sergeev.mini.oauth.auth.service;

import lombok.RequiredArgsConstructor;
import org.mindrot.jbcrypt.BCrypt;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import ru.sergeev.mini.oauth.auth.dto.IntrospectResponse;
import ru.sergeev.mini.oauth.auth.dto.TokenResponse;
import ru.sergeev.mini.oauth.common.entity.Client;
import ru.sergeev.mini.oauth.common.entity.RefreshIndex;
import ru.sergeev.mini.oauth.common.entity.Revocation;
import ru.sergeev.mini.oauth.common.entity.User;
import ru.sergeev.mini.oauth.common.exception.*;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;
import ru.sergeev.mini.oauth.common.repository.ClientRepository;
import ru.sergeev.mini.oauth.common.repository.RefreshIndexRepository;
import ru.sergeev.mini.oauth.common.repository.RevocationRepository;
import ru.sergeev.mini.oauth.common.repository.UserRepository;
import ru.sergeev.mini.oauth.common.util.Hs256Signer;
import ru.sergeev.mini.oauth.common.util.TokenCodec;

import java.time.Instant;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AuthService {
    @Value("${auth.secret}")
    private String secret;

    @Value("${auth.issuer}")
    private String issuer;

    @Value("${auth.access-ttl-seconds}")
    private long accessTtl;

    @Value("${auth.refresh-ttl-seconds}")
    private long refreshTtl;

    @Value("${auth.clock-skew-seconds}")
    private long clockSkew;

    private final UserRepository userRepository;
    private final ClientRepository clientRepository;
    private final RefreshIndexRepository refreshIndexRepository;
    private final RevocationRepository revocationRepository;

    private TokenCodec tokenCodec() {
        return new TokenCodec(new Hs256Signer(secret));
    }

    private Client authenticateClient(String clientId, String clientSecret) {
        Client client = clientRepository.findById(clientId)
                .orElseThrow(() -> new AuthUnauthorizedException("Invalid client id"));
        if (!BCrypt.checkpw(clientSecret, client.getClientSecretHash())) {
            throw new AuthUnauthorizedException("Invalid client secret");
        }
        return client;
    }

    private Client validateClient(String clientId, String clientSecret, String grantType) {
        Client client = authenticateClient(clientId, clientSecret);
        if (client.getAllowedGrants() == null || !client.getAllowedGrants().contains(grantType)) {
            throw new AuthBadRequestException("Client not allowed for grant: " + grantType);
        }
        return client;
    }

    private RefreshIndex createRefreshIndex(String userId, String clientId) {
        String refreshId = UUID.randomUUID().toString();
        RefreshIndex index = new RefreshIndex();
        index.setRefreshId(refreshId);
        index.setUserId(userId);
        index.setClientId(clientId);
        index.setExpiresAt(Instant.now().plusSeconds(refreshTtl));
        index.setRotated(false);
        return refreshIndexRepository.save(index);
    }

    private AccessTokenPayload buildAccessTokenPayload(String audience,
                                                       String subject,
                                                       String clientId,
                                                       Set<String> scopes,
                                                       List<String> roles) {
        AccessTokenPayload payload = new AccessTokenPayload();
        payload.setIss(issuer);
        payload.setAud(audience);
        payload.setSub(subject);
        payload.setClientId(clientId);
        payload.setScopes(new ArrayList<>(scopes));
        payload.setRoles(roles);
        payload.setIat(Instant.now().getEpochSecond());
        payload.setExp(Instant.now().plusSeconds(accessTtl).getEpochSecond());
        payload.setJti(UUID.randomUUID().toString());
        return payload;
    }

    private TokenResponse buildTokenResponse(String accessToken, String refreshToken) {
        TokenResponse response = new TokenResponse();
        response.setAccessToken(accessToken);
        response.setRefreshToken(refreshToken);
        response.setExpiresIn(accessTtl);
        return response;
    }

    private Set<String> resolveScopes(Set<String> userScopes,
                                      Set<String> clientScopes,
                                      String requestedScopes) {
        Set<String> result = new HashSet<>(userScopes);
        result.retainAll(clientScopes);
        if (requestedScopes != null && !requestedScopes.isEmpty()) {
            Set<String> requested = new HashSet<>(Arrays.asList(requestedScopes.split(" ")));
            result.retainAll(requested);
        }
        return result;
    }

    private Set<String> extractScopesFromRoles(List<String> roles) {
        Map<String, List<String>> roleScopes = Map.of(
                "admin", List.of("payments:read", "payments:write", "users:read"),
                "viewer", List.of("payments:read"),
                "editor", List.of("payments:read", "payments:write")
        );
        Set<String> scopes = new HashSet<>();
        if (roles != null) {
            for (String role : roles) {
                List<String> scopesForRole = roleScopes.get(role);
                if (scopesForRole != null) {
                    scopes.addAll(scopesForRole);
                }
            }
        }
        return scopes;
    }

    private boolean isAccessTokenActive(AccessTokenPayload payload) {
        long now = Instant.now().getEpochSecond();
        boolean notExpired = now >= payload.getIat() - clockSkew && now <= payload.getExp() + clockSkew;
        boolean notRevoked = !revocationRepository.existsById(payload.getJti());
        return notExpired && notRevoked;
    }

    public TokenResponse issueByPassword(String username, String password,
                                         String clientId, String clientSecret,
                                         String requestedScopes) {
        Client client = validateClient(clientId, clientSecret, "password");

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new AuthUnauthorizedException("Invalid credentials"));
        if (!BCrypt.checkpw(password, user.getPasswordHash())) {
            throw new AuthUnauthorizedException("Invalid credentials");
        }

        Set<String> finalScopes = resolveScopes(
                extractScopesFromRoles(user.getRoles()),
                new HashSet<>(client.getScopes()),
                requestedScopes
        );

        AccessTokenPayload payload = buildAccessTokenPayload(
                client.getAudience(),
                user.getId().toString(),
                clientId,
                finalScopes,
                user.getRoles()
        );
        String accessToken = tokenCodec().encode(payload);

        RefreshIndex refreshIndex = createRefreshIndex(user.getId().toString(), clientId);
        return buildTokenResponse(accessToken, refreshIndex.getRefreshId());
    }

    public TokenResponse issueByClientCredentials(String clientId, String clientSecret,
                                                  String requestedScopes) {
        Client client = validateClient(clientId, clientSecret, "client_credentials");

        Set<String> finalScopes = resolveScopes(
                Collections.emptySet(),
                new HashSet<>(client.getScopes()),
                requestedScopes
        );

        AccessTokenPayload payload = buildAccessTokenPayload(
                client.getAudience(),
                clientId,
                clientId,
                finalScopes,
                List.of("service")
        );
        String accessToken = tokenCodec().encode(payload);

        return buildTokenResponse(accessToken, null);
    }

    @Transactional
    public TokenResponse refresh(String refreshToken, String clientId, String clientSecret) {
        Client client = authenticateClient(clientId, clientSecret);

        RefreshIndex refreshIndex = refreshIndexRepository.findById(refreshToken)
                .orElseThrow(() -> new AuthUnauthorizedException("Invalid refresh token"));

        if (revocationRepository.existsById(refreshToken)) {
            throw new AuthUnauthorizedException("Refresh token revoked");
        }
        if (refreshIndex.isRotated()) {
            throw new AuthConflictException("Refresh token already used (rotated)");
        }
        if (refreshIndex.getExpiresAt().isBefore(Instant.now())) {
            throw new AuthUnauthorizedException("Refresh token expired");
        }
        if (!refreshIndex.getClientId().equals(clientId)) {
            throw new AuthUnauthorizedException("Refresh token not issued for this client");
        }

        refreshIndex.setRotated(true);
        refreshIndexRepository.save(refreshIndex);

        User user = userRepository.findById(Long.valueOf(refreshIndex.getUserId()))
                .orElseThrow(() -> new InternalServerException("User not found"));

        Set<String> finalScopes = resolveScopes(
                extractScopesFromRoles(user.getRoles()),
                new HashSet<>(client.getScopes()),
                null
        );

        AccessTokenPayload payload = buildAccessTokenPayload(
                client.getAudience(),
                user.getId().toString(),
                clientId,
                finalScopes,
                user.getRoles()
        );
        String newAccessToken = tokenCodec().encode(payload);

        RefreshIndex newRefreshIndex = createRefreshIndex(user.getId().toString(), clientId);
        return buildTokenResponse(newAccessToken, newRefreshIndex.getRefreshId());
    }

    @Transactional
    public void revoke(String token, String tokenTypeHint, String clientId, String clientSecret) {
        authenticateClient(clientId, clientSecret);

        if ("access".equals(tokenTypeHint)) {
            AccessTokenPayload payload = tokenCodec().decodeAndVerify(token);
            if (payload == null) {
                throw new AuthBadRequestException("Invalid access token");
            }
            if (!payload.getClientId().equals(clientId)) {
                throw new AuthUnauthorizedException("Token not issued for this client");
            }
            Revocation revocation = new Revocation();
            revocation.setTokenId(payload.getJti());
            revocation.setTokenType("access");
            revocation.setRevokedAt(Instant.now());
            revocation.setExpiresAt(Instant.ofEpochSecond(payload.getExp()));
            revocationRepository.save(revocation);
        } else if ("refresh".equals(tokenTypeHint)) {
            RefreshIndex refreshIndex = refreshIndexRepository.findById(token)
                    .orElseThrow(() -> new AuthBadRequestException("Invalid refresh token"));
            if (!refreshIndex.getClientId().equals(clientId)) {
                throw new AuthUnauthorizedException("Refresh token not for this client");
            }
            Revocation revocation = new Revocation();
            revocation.setTokenId(token);
            revocation.setTokenType("refresh");
            revocation.setRevokedAt(Instant.now());
            revocation.setExpiresAt(refreshIndex.getExpiresAt());
            revocationRepository.save(revocation);

            refreshIndex.setRotated(true);
            refreshIndexRepository.save(refreshIndex);
        } else {
            throw new AuthBadRequestException("Unknown token_type_hint: " + tokenTypeHint);
        }
    }

    public IntrospectResponse introspect(String token, String clientId, String clientSecret) {
        authenticateClient(clientId, clientSecret);

        AccessTokenPayload payload = tokenCodec().decodeAndVerify(token);
        if (payload != null) {
            boolean active = isAccessTokenActive(payload);
            IntrospectResponse response = new IntrospectResponse();
            response.setActive(active);
            if (active) {
                response.setClientId(payload.getClientId());
                response.setUsername(payload.getSub());
                response.setScopes(payload.getScopes());
                response.setRoles(payload.getRoles());
                response.setExp(payload.getExp());
                response.setIat(payload.getIat());
            }
            return response;
        }

        RefreshIndex refreshIndex = refreshIndexRepository.findById(token).orElse(null);
        if (refreshIndex != null) {
            boolean active = !refreshIndex.isRotated()
                    && refreshIndex.getExpiresAt().isAfter(Instant.now())
                    && !revocationRepository.existsById(token);
            IntrospectResponse response = new IntrospectResponse();
            response.setActive(active);
            if (active) {
                User user = userRepository.findById(Long.valueOf(refreshIndex.getUserId())).orElse(null);
                response.setClientId(refreshIndex.getClientId());
                response.setUsername(user != null ? user.getUsername() : refreshIndex.getUserId());
                response.setScopes(List.of());
                response.setRoles(List.of());
                response.setExp(refreshIndex.getExpiresAt().getEpochSecond());
                response.setIat(null);
            }
            return response;
        }

        IntrospectResponse response = new IntrospectResponse();
        response.setActive(false);
        return response;
    }

    @Transactional
    public TokenResponse handleToken(String grantType,
                                     String username,
                                     String password,
                                     String clientId,
                                     String clientSecret,
                                     String requestedScopes) {
        if ("password".equals(grantType)) {
            return issueByPassword(username, password, clientId, clientSecret, requestedScopes);
        } else if ("client_credentials".equals(grantType)) {
            return issueByClientCredentials(clientId, clientSecret, requestedScopes);
        } else {
            throw new AuthBadRequestException("Unsupported grant_type: " + grantType);
        }
    }
}