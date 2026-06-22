package ru.sergeev.mini.oauth.auth.dto;

import lombok.Data;

@Data
public class TokenRequest {
    private String grantType;
    private String username;
    private String password;
    private String clientId;
    private String clientSecret;
    private String scope;
}
