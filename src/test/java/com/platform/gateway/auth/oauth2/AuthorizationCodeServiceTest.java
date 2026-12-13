package com.platform.gateway.auth.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.platform.gateway.identity.api.dto.UserPrincipalDto;
import com.platform.gateway.identity.api.enums.UserStatus;
import com.platform.gateway.token.api.TokenFacade;
import com.platform.gateway.token.api.dto.IssueTokenCommand;
import com.platform.gateway.token.api.dto.TokenPairResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

class AuthorizationCodeServiceTest {

    private static final String VERIFIER = "p4s5o8bS7wRz1Y8d3nq6xV2mK9hF0cL4aJ7tU1eG5iQ";
    private static final String REDIRECT_URI = "https://core.freestep.app/api/customer/callback";

    private TokenFacade tokenFacade;
    private AuthorizationCodeService service;

    @BeforeEach
    void setUp() {
        tokenFacade = org.mockito.Mockito.mock(TokenFacade.class);
        when(tokenFacade.issueTokens(any(IssueTokenCommand.class)))
                .thenReturn(TokenPairResponse.bearer("access", 900, "refresh"));
        service = new AuthorizationCodeService(
                "freestep-core",
                "secret",
                REDIRECT_URI,
                Duration.ofMinutes(2),
                "default",
                "freestep",
                tokenFacade,
                Clock.fixed(Instant.parse("2026-12-13T00:00:00Z"), ZoneOffset.UTC)
        );
    }

    @Test
    void issuesTokensOnlyAfterValidPkceCodeRedemption() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                "FreeStep customer",
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        String challenge = BastionOAuthClientChallenge.fromVerifier(VERIFIER);
        String code = service.issueCode(principal, challenge);

        TokenPairResponse result = service.redeemCode(code, REDIRECT_URI, VERIFIER);

        assertEquals("access", result.accessToken());
        verify(tokenFacade).issueTokens(any(IssueTokenCommand.class));
        assertThrows(
                ResponseStatusException.class,
                () -> service.redeemCode(code, REDIRECT_URI, VERIFIER)
        );
    }

    @Test
    void rejectsWrongVerifierAndConsumesCode() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                null,
                Set.of("USER"),
                UserStatus.ACTIVE
        );
        String code = service.issueCode(principal, BastionOAuthClientChallenge.fromVerifier(VERIFIER));

        ResponseStatusException error = assertThrows(
                ResponseStatusException.class,
                () -> service.redeemCode(code, REDIRECT_URI, "A".repeat(43))
        );

        assertEquals(HttpStatus.BAD_REQUEST, error.getStatusCode());
        verifyNoInteractions(tokenFacade);
    }

    @Test
    void rejectsNonS256AuthorizationRequests() {
        assertThrows(
                ResponseStatusException.class,
                () -> service.validateAuthorizationRequest(
                        "freestep-core",
                        REDIRECT_URI,
                        "code",
                        "A".repeat(43),
                        "plain"
                )
        );
    }

    @Test
    void doesNotIssueCodeForInactivePrincipal() {
        UserPrincipalDto principal = new UserPrincipalDto(
                UUID.randomUUID(),
                "default",
                null,
                Set.of("USER"),
                UserStatus.DISABLED
        );

        assertThrows(
                ResponseStatusException.class,
                () -> service.issueCode(principal, BastionOAuthClientChallenge.fromVerifier(VERIFIER))
        );
        verifyNoInteractions(tokenFacade);
    }

    private static final class BastionOAuthClientChallenge {
        private static String fromVerifier(String verifier) {
            try {
                byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                        .digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
                return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
            } catch (java.security.NoSuchAlgorithmException ex) {
                throw new IllegalStateException(ex);
            }
        }
    }
}
