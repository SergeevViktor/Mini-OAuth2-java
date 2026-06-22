package ru.sergeev.mini.oauth.rs;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import ru.sergeev.mini.oauth.common.entity.Revocation;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;
import ru.sergeev.mini.oauth.common.repository.RevocationRepository;
import ru.sergeev.mini.oauth.common.util.Hs256Signer;
import ru.sergeev.mini.oauth.common.util.TokenCodec;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(classes = ResourceApp.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class RsTest {
    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private RevocationRepository revocationRepository;
    private TokenCodec tokenCodec;

    @BeforeEach
    void setUp() {
        String secret = "super-secret-key-for-hs256";
        tokenCodec = new TokenCodec(new Hs256Signer(secret));
        revocationRepository.deleteAll();
    }

    private String generateToken(String subject, String clientId, List<String> scopes, List<String> roles,
                                 String audience, long expOffsetSeconds) {
        AccessTokenPayload payload = new AccessTokenPayload();
        payload.setIss("mini-auth");
        payload.setAud(audience);
        payload.setSub(subject);
        payload.setClientId(clientId);
        payload.setScopes(scopes);
        payload.setRoles(roles);
        payload.setIat(Instant.now().getEpochSecond());
        payload.setExp(Instant.now().plusSeconds(expOffsetSeconds).getEpochSecond());
        payload.setJti(UUID.randomUUID().toString());
        return tokenCodec.encode(payload);
    }

    @Test
    void shouldReturnPaymentsWithValidToken() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "payments-api", 3600);

        mockMvc.perform(get("/api/payments")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
    }

    @Test
    void shouldReturn401WithoutToken() throws Exception {
        mockMvc.perform(get("/api/payments"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void shouldReturn403ForPostWithoutWriteScope() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "payments-api", 3600);

        Map<String, Object> payment = Map.of("amount", 100.0);

        mockMvc.perform(post("/api/payments")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payment)))
                .andExpect(status().isForbidden())
                .andExpect(content().string(containsString("Missing required scope: payments:write")));
    }

    @Test
    void shouldReturn401ForRevokedToken() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "payments-api", 3600);

        AccessTokenPayload payload = tokenCodec.decodeAndVerify(token);
        Revocation revocation = new Revocation();
        revocation.setTokenId(payload.getJti());
        revocation.setTokenType("access");
        revocation.setRevokedAt(Instant.now());
        revocation.setExpiresAt(Instant.ofEpochSecond(payload.getExp()));
        revocationRepository.save(revocation);

        mockMvc.perform(get("/api/payments")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("revoked")));
    }

    @Test
    void shouldReturn401ForExpiredToken() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "payments-api", -3600);

        mockMvc.perform(get("/api/payments")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("expired")));
    }

    @Test
    void shouldReturn401ForWrongAudience() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "wrong-audience", 3600);

        mockMvc.perform(get("/api/payments")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("audience mismatch")));
    }

    @Test
    void shouldAllowPostForAdminRole() throws Exception {
        String token = generateToken("admin", "client1",
                List.of("payments:read", "payments:write"), List.of("admin"),
                "payments-api", 3600);

        Map<String, Object> payment = Map.of("amount", 200.0);

        mockMvc.perform(post("/api/payments")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(payment)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.status").value("created"));
    }

    @Test
    void shouldReturn401ForTamperedSignature() throws Exception {
        String token = generateToken("user1", "client1",
                List.of("payments:read"), List.of("viewer"),
                "payments-api", 3600);
        String tampered = token.substring(0, token.length() - 1) + "X";

        mockMvc.perform(get("/api/payments")
                        .header("Authorization", "Bearer " + tampered))
                .andExpect(status().isUnauthorized())
                .andExpect(content().string(containsString("Invalid token signature")));
    }
}