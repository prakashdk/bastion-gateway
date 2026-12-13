package com.platform.gateway.auth.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import com.platform.gateway.identity.api.dto.UserPrincipalDto;
import com.platform.gateway.token.api.TokenFacade;
import com.platform.gateway.token.api.dto.IssueTokenCommand;
import com.platform.gateway.token.api.dto.TokenPairResponse;

@Service
public class AuthorizationCodeService {

    private final String clientId;
    private final String clientSecret;
    private final String redirectUri;
    private final Duration codeTtl;
    private final String tenantId;
    private final String appId;
    private final TokenFacade tokenFacade;
    private final Clock clock;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Map<String, AuthorizationCodeGrant> grants = new ConcurrentHashMap<>();

    public AuthorizationCodeService(
            @Value("${bastion.oauth2.freestep.client-id}") String clientId,
            @Value("${bastion.oauth2.freestep.client-secret}") String clientSecret,
            @Value("${bastion.oauth2.freestep.redirect-uri}") String redirectUri,
            @Value("${bastion.oauth2.freestep.authorization-code-ttl:PT2M}") Duration codeTtl,
            @Value("${bastion.oauth2.freestep.tenant-id}") String tenantId,
            @Value("${bastion.oauth2.freestep.app-id}") String appId,
            TokenFacade tokenFacade,
            Clock clock
    ) {
        this.clientId = requireNonBlank(clientId, "clientId");
        this.clientSecret = clientSecret == null ? "" : clientSecret;
        this.redirectUri = requireNonBlank(redirectUri, "redirectUri");
        this.codeTtl = Objects.requireNonNull(codeTtl, "codeTtl must not be null");
        if (codeTtl.isZero() || codeTtl.isNegative()) {
            throw new IllegalArgumentException("codeTtl must be positive");
        }
        this.tenantId = requireNonBlank(tenantId, "tenantId");
        this.appId = requireNonBlank(appId, "appId");
        this.tokenFacade = Objects.requireNonNull(tokenFacade, "tokenFacade must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public String getTenantId() {
        return tenantId;
    }

    public String getAppId() {
        return appId;
    }

    public void validateAuthorizationRequest(
            String requestedClientId,
            String requestedRedirectUri,
            String responseType,
            String codeChallenge,
            String codeChallengeMethod
    ) {
        if (clientSecret.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.SERVICE_UNAVAILABLE, "OAuth client secret is not configured");
        }
        if (!clientId.equals(requestedClientId)
                || !"code".equals(responseType)
                || !redirectUri.equals(requestedRedirectUri)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authorization request");
        }
        if (!"S256".equals(codeChallengeMethod)
                || codeChallenge == null
                || !codeChallenge.matches("[A-Za-z0-9_-]{43}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "PKCE S256 is required");
        }
    }

    public boolean authenticateClient(String suppliedClientId, String suppliedSecret) {
        if (clientSecret.isBlank() || suppliedClientId == null || suppliedSecret == null) {
            return false;
        }
        return constantTimeEquals(clientId, suppliedClientId)
                && constantTimeEquals(clientSecret, suppliedSecret);
    }

    public String issueCode(UserPrincipalDto principal, String codeChallenge) {
        Objects.requireNonNull(principal, "principal must not be null");
        if (!principal.canAuthenticate()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Account is not active");
        }
        Instant now = Instant.now(clock);
        grants.entrySet().removeIf(entry -> !now.isBefore(entry.getValue().expiresAt()));
        Set<String> roles = principal.roles().isEmpty() ? Set.of("USER") : principal.roles();

        byte[] randomCode = new byte[32];
        secureRandom.nextBytes(randomCode);
        String code = Base64.getUrlEncoder().withoutPadding().encodeToString(randomCode);
        grants.put(code, new AuthorizationCodeGrant(
                principal.userId(),
                principal.tenantId(),
                appId,
                roles,
                clientId,
                redirectUri,
                codeChallenge,
                now.plus(codeTtl)
        ));
        return code;
    }

    public TokenPairResponse redeemCode(
            String code,
            String requestedRedirectUri,
            String codeVerifier
    ) {
        if (code == null || code.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid authorization code");
        }
        AuthorizationCodeGrant grant = grants.remove(code);
        if (grant == null || !Instant.now(clock).isBefore(grant.expiresAt())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired authorization code");
        }
        if (!redirectUri.equals(requestedRedirectUri)
                || !grant.redirectUri().equals(requestedRedirectUri)
                || !constantTimeEquals(clientId, grant.clientId())
                || !validCodeVerifier(codeVerifier)
                || !constantTimeEquals(grant.codeChallenge(), codeChallenge(codeVerifier))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid or expired authorization code");
        }
        return tokenFacade.issueTokens(new IssueTokenCommand(
                grant.userId(),
                grant.tenantId(),
                grant.appId(),
                grant.roles()
        ));
    }

    private static String codeChallenge(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }
    }

    private static boolean validCodeVerifier(String verifier) {
        return verifier != null && verifier.matches("[A-Za-z0-9._~-]{43,128}");
    }

    private static boolean constantTimeEquals(String expected, String supplied) {
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                supplied.getBytes(StandardCharsets.UTF_8)
        );
    }

    private static String requireNonBlank(String value, String fieldName) {
        Objects.requireNonNull(value, fieldName + " must not be null");
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be blank");
        }
        return trimmed;
    }

    private record AuthorizationCodeGrant(
            java.util.UUID userId,
            String tenantId,
            String appId,
            Set<String> roles,
            String clientId,
            String redirectUri,
            String codeChallenge,
            Instant expiresAt
    ) {
        private AuthorizationCodeGrant {
            roles = Set.copyOf(roles);
        }
    }
}
