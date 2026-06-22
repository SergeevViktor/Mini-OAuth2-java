package ru.sergeev.mini.oauth.auth.dto;

import lombok.Data;

@Data
public class RefreshRequest {
    private String refreshToken;
    private String clientId;
    private String clientSecret;
}
