package ru.sergeev.mini.oauth.auth.dto;

import lombok.Data;

@Data
public class RevokeRequest {
    private String token;
    private String tokenTypeHint;
    private String clientId;
    private String clientSecret;
}
