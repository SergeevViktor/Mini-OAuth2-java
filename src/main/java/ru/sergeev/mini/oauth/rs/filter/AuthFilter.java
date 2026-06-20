package ru.sergeev.mini.oauth.rs.filter;

import jakarta.annotation.Nonnull;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import ru.sergeev.mini.oauth.common.model.AccessTokenPayload;
import ru.sergeev.mini.oauth.common.repository.RevocationRepository;
import ru.sergeev.mini.oauth.common.util.Hs256Signer;
import ru.sergeev.mini.oauth.common.util.TokenCodec;

import java.io.IOException;
import java.time.Instant;

@Component
@RequiredArgsConstructor
public class AuthFilter extends OncePerRequestFilter {
    @Value("${rs.secret}")
    private String secret;

    @Value("${rs.audience}")
    private String expectedAudience;

    @Value("${rs.clock-skew-seconds}")
    private long clockSkew;

    private final RevocationRepository revocationRepository;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    @Nonnull HttpServletResponse response,
                                    @Nonnull FilterChain filterChain) throws ServletException, IOException {

        String path = request.getRequestURI();
        if (path.startsWith("/api/")) {
            String authHeader = request.getHeader("Authorization");
            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Missing or invalid Authorization header");
                return;
            }

            String token = authHeader.substring(7);
            TokenCodec codec = new TokenCodec(new Hs256Signer(secret));
            AccessTokenPayload payload = codec.decodeAndVerify(token);

            if (payload == null) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Invalid token signature");
                return;
            }

            long now = Instant.now().getEpochSecond();
            if (now < payload.getIat() - clockSkew || now > payload.getExp() + clockSkew) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Token expired or not yet valid");
                return;
            }

            if (!expectedAudience.equals(payload.getAud())) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Token audience mismatch");
                return;
            }

            if (revocationRepository.existsById(payload.getJti())) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Token revoked");
                return;
            }

            request.setAttribute("tokenPayload", payload);
        }
        filterChain.doFilter(request, response);
    }
}
