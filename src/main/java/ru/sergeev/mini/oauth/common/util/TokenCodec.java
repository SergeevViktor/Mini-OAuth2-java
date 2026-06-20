package ru.sergeev.mini.oauth.common.util;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

@RequiredArgsConstructor
public class TokenCodec {
    private final Hs256Signer signer;
    private final ObjectMapper mapper = new ObjectMapper();

    public String encode(AccessTokenPayload payload) {
        try {
            String headerJson = "{\"alg\":\"HS256\",\"typ\":\"AT\"}";
            String payloadJson = mapper.writeValueAsString(payload);

            String header = base64UrlEncode(headerJson.getBytes(StandardCharsets.UTF_8));
            String payloadEnc = base64UrlEncode(payloadJson.getBytes(StandardCharsets.UTF_8));

            String toSign = header + "." + payloadEnc;
            String signature = signer.sign(toSign);

            return toSign + "." + signature;
        } catch (Exception e) {
            throw new RuntimeException("Token encoding failed", e);
        }
    }

    public AccessTokenPayload decodeAndVerify(String token) {
        try {
            String[] parts = token.split("\\.");
            if (parts.length != 3) return null;

            String header = parts[0];
            String payloadEnc = parts[1];
            String signature = parts[2];

            String toSign = header + "." + payloadEnc;
            if (!signer.verify(toSign, signature)) {
                return null; // invalid signature
            }

            String payloadJson = new String(base64UrlDecode(payloadEnc), StandardCharsets.UTF_8);
            return mapper.readValue(payloadJson, AccessTokenPayload.class);
        } catch (Exception e) {
            return null;
        }
    }

    private String base64UrlEncode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private byte[] base64UrlDecode(String str) {
        return Base64.getUrlDecoder().decode(str);
    }
}
