package ru.sergeev.mini.oauth.auth.dto;

import lombok.Data;

import java.util.List;

@Data
public class IntrospectResponse {
    private boolean active;
    private String clientId;
    private String username;
    private List<String> scopes;
    private List<String> roles;
    private Long exp;
    private Long iat;
}
