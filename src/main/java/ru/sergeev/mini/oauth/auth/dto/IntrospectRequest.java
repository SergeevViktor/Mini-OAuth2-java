package ru.sergeev.mini.oauth.auth.dto;

import lombok.Data;

@Data
public class IntrospectRequest {
    private String token;
    private String clientId;
    private String clientSecret;
}
