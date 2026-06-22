package ru.sergeev.mini.oauth.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mindrot.jbcrypt.BCrypt;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import ru.sergeev.mini.oauth.auth.dto.TokenRequest;
import ru.sergeev.mini.oauth.common.entity.Client;
import ru.sergeev.mini.oauth.common.entity.User;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;
import ru.sergeev.mini.oauth.common.repository.ClientRepository;
import ru.sergeev.mini.oauth.common.repository.RefreshIndexRepository;
import ru.sergeev.mini.oauth.common.repository.RevocationRepository;
import ru.sergeev.mini.oauth.common.repository.UserRepository;
import ru.sergeev.mini.oauth.common.util.Hs256Signer;
import ru.sergeev.mini.oauth.common.util.TokenCodec;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(classes = AuthApp.class)
@AutoConfigureMockMvc
@ActiveProfiles("test")
public class AuthTest {
    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private ObjectMapper objectMapper;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private ClientRepository clientRepository;
    @Autowired
    private RefreshIndexRepository refreshIndexRepository;
    @Autowired
    private RevocationRepository revocationRepository;
    private TokenCodec tokenCodec;

    @BeforeEach
    void setUp() {
        String secret = "super-secret-key-for-hs256";
        tokenCodec = new TokenCodec(new Hs256Signer(secret));

        revocationRepository.deleteAll();
        refreshIndexRepository.deleteAll();
        userRepository.deleteAll();
        clientRepository.deleteAll();

        User user1 = new User();
        user1.setUsername("user1");
        user1.setPasswordHash(BCrypt.hashpw("pass1", BCrypt.gensalt()));
        user1.setRoles(List.of("viewer"));
        userRepository.save(user1);

        User user2 = new User();
        user2.setUsername("admin");
        user2.setPasswordHash(BCrypt.hashpw("adminpass", BCrypt.gensalt()));
        user2.setRoles(List.of("admin"));
        userRepository.save(user2);

        Client client = new Client();
        client.setClientId("client1");
        client.setClientSecretHash(BCrypt.hashpw("secret1", BCrypt.gensalt()));
        client.setAllowedGrants(List.of("password", "client_credentials"));
        client.setScopes(List.of("payments:read", "payments:write"));
        client.setAudience("payments-api");
        clientRepository.save(client);
    }

    @Test
    void shouldIssueTokensForPasswordGrant() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");
        request.setScope("payments:read payments:write");

        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isString())
                .andExpect(jsonPath("$.refreshToken").isString())
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void shouldReturn401ForInvalidPassword() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("wrong");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value(containsString("Invalid credentials")));
    }

    @Test
    void shouldIssueTokenForClientCredentials() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("client_credentials");
        request.setClientId("client1");
        request.setClientSecret("secret1");
        request.setScope("payments:read");

        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isString())
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.expiresIn").value(900));
    }

    @Test
    void shouldRefreshAndInvalidateOldRefresh() throws Exception {
        // Получить пару токенов
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        String refreshToken = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString()
                .split("refreshToken\":\"")[1].split("\"")[0];

        mockMvc.perform(post("/token/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").isString());

        mockMvc.perform(post("/token/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value(containsString("already used")));
    }

    @Test
    void shouldRevokeAccessToken() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        String accessToken = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString()
                .split("accessToken\":\"")[1].split("\"")[0];

        mockMvc.perform(post("/revoke")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + accessToken + "\",\"tokenTypeHint\":\"access\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/introspect")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + accessToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void shouldRevokeRefreshToken() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        String refreshToken = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString()
                .split("refreshToken\":\"")[1].split("\"")[0];

        mockMvc.perform(post("/revoke")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + refreshToken + "\",\"tokenTypeHint\":\"refresh\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/token/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refreshToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value(containsString("revoked")));
    }

    @Test
    void shouldIntrospectActiveToken() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        String accessToken = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString()
                .split("accessToken\":\"")[1].split("\"")[0];

        mockMvc.perform(post("/introspect")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + accessToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.clientId").value("client1"))
                .andExpect(jsonPath("$.scopes").isArray());
    }

    @Test
    void shouldIntrospectExpiredToken() throws Exception {
        AccessTokenPayload payload = new AccessTokenPayload();
        payload.setIss("mini-auth");
        payload.setAud("payments-api");
        payload.setSub("user1");
        payload.setClientId("client1");
        payload.setScopes(List.of("payments:read"));
        payload.setRoles(List.of("viewer"));
        payload.setIat(Instant.now().minusSeconds(3600).getEpochSecond());
        payload.setExp(Instant.now().minusSeconds(1800).getEpochSecond());
        payload.setJti(UUID.randomUUID().toString());
        String expiredToken = tokenCodec.encode(payload);

        mockMvc.perform(post("/introspect")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + expiredToken + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void shouldReturn401ForInvalidSignature() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("password");
        request.setUsername("user1");
        request.setPassword("pass1");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        String accessToken = mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString()
                .split("accessToken\":\"")[1].split("\"")[0];

        String tampered = accessToken.substring(0, accessToken.length() - 1) + "X";

        mockMvc.perform(post("/introspect")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + tampered + "\",\"clientId\":\"client1\",\"clientSecret\":\"secret1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false));
    }

    @Test
    void shouldReturn400ForUnsupportedGrantType() throws Exception {
        TokenRequest request = new TokenRequest();
        request.setGrantType("unsupported");
        request.setClientId("client1");
        request.setClientSecret("secret1");

        mockMvc.perform(post("/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(containsString("Unsupported grant_type")));
    }
}