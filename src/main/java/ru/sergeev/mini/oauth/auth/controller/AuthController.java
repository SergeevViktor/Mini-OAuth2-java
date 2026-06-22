package ru.sergeev.mini.oauth.auth.controller;

import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import ru.sergeev.mini.oauth.auth.dto.*;
import ru.sergeev.mini.oauth.auth.service.AuthService;

@RestController
@RequiredArgsConstructor
public class AuthController {
    private final AuthService authService;

    @PostMapping("/token")
    public ResponseEntity<TokenResponse> token(@RequestBody TokenRequest request) {
        TokenResponse response = authService.handleToken(
                request.getGrantType(),
                request.getUsername(),
                request.getPassword(),
                request.getClientId(),
                request.getClientSecret(),
                request.getScope()
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/token/refresh")
    public ResponseEntity<TokenResponse> refresh(@RequestBody RefreshRequest request) {
        TokenResponse response = authService.refresh(
                request.getRefreshToken(),
                request.getClientId(),
                request.getClientSecret()
        );
        return ResponseEntity.ok(response);
    }

    @PostMapping("/revoke")
    public ResponseEntity<Void> revoke(@RequestBody RevokeRequest request) {
        authService.revoke(
                request.getToken(),
                request.getTokenTypeHint(),
                request.getClientId(),
                request.getClientSecret()
        );
        return ResponseEntity.ok().build();
    }

    @PostMapping("/introspect")
    public ResponseEntity<IntrospectResponse> introspect(@RequestBody IntrospectRequest request) {
        IntrospectResponse response = authService.introspect(
                request.getToken(),
                request.getClientId(),
                request.getClientSecret()
        );
        return ResponseEntity.ok(response);
    }
}