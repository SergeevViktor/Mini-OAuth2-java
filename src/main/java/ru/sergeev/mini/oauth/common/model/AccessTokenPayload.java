package ru.sergeev.mini.oauth.common.model;

import lombok.Data;

import java.util.List;

@Data
public class AccessTokenPayload {
    private String typ = "AT";
    private String alg = "HS256";
    private String iss;
    private String aud;
    private String sub;
    private String clientId;
    private List<String> scopes;
    private List<String> roles;
    private long iat;
    private long exp;
    private String jti;
}
