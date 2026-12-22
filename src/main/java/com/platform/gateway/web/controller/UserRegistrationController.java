package com.platform.gateway.web.controller;

import com.platform.gateway.auth.api.AuthFacade;
import com.platform.gateway.auth.api.dto.AuthResponse;
import com.platform.gateway.auth.api.dto.RegisterCommand;
import com.platform.gateway.auth.domain.exception.DuplicateAccountException;
import com.platform.gateway.auth.oauth2.AuthorizationCodeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth/register")
public class UserRegistrationController {

    private final AuthFacade authFacade;
    private final AuthorizationCodeService authorizationCodeService;

    public UserRegistrationController(
            AuthFacade authFacade,
            AuthorizationCodeService authorizationCodeService
    ) {
        this.authFacade = Objects.requireNonNull(authFacade, "authFacade must not be null");
        this.authorizationCodeService = Objects.requireNonNull(
                authorizationCodeService, "authorizationCodeService must not be null");
    }

    public record UserRegistrationRequest(
            @NotBlank @Email String email,
            @NotBlank String password,
            String displayName
    ) {
    }

    @PostMapping
    public ResponseEntity<AuthResponse> registerUser(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @Valid @RequestBody UserRegistrationRequest request,
            HttpServletRequest httpRequest
    ) {
        ClientCredentials credentials = parseBasicCredentials(authorization);
        if (credentials == null
                || !authorizationCodeService.authenticateClient(credentials.clientId(), credentials.secret())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid BFF client credentials");
        }

        try {
            AuthResponse response = authFacade.register(new RegisterCommand(
                    authorizationCodeService.getTenantId(credentials.clientId()),
                    authorizationCodeService.getAppId(credentials.clientId()),
                    request.email(),
                    request.password(),
                    request.displayName(),
                    null,
                    extractClientIp(httpRequest)
            ));
            return ResponseEntity.status(HttpStatus.CREATED)
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.PRAGMA, "no-cache")
                    .body(response);
        } catch (DuplicateAccountException ex) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "An account already exists for this email", ex);
        }
    }

    private ClientCredentials parseBasicCredentials(String authorization) {
        if (authorization == null || !authorization.startsWith("Basic ")) {
            return null;
        }
        try {
            String decoded = new String(
                    Base64.getDecoder().decode(authorization.substring("Basic ".length())),
                    StandardCharsets.UTF_8
            );
            int delimiter = decoded.indexOf(':');
            if (delimiter <= 0) {
                return null;
            }
            return new ClientCredentials(decoded.substring(0, delimiter), decoded.substring(delimiter + 1));
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        return forwarded == null || forwarded.isBlank()
                ? request.getRemoteAddr()
                : forwarded.split(",")[0].trim();
    }

    private record ClientCredentials(String clientId, String secret) {
    }
}
