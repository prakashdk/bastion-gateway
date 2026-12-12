package com.platform.gateway.web.controller;

import com.platform.gateway.audit.api.AuditFacade;
import com.platform.gateway.audit.api.dto.AuditEventDto;
import com.platform.gateway.audit.domain.model.AuditActionType;
import com.platform.gateway.audit.domain.model.AuditOutcome;
import com.platform.gateway.web.filter.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuditFacade auditFacade;
    private final Clock clock;

    public AuthController(AuditFacade auditFacade, Clock clock) {
        this.auditFacade = Objects.requireNonNull(auditFacade, "auditFacade must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public record LoginRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String username,
            @NotBlank String secret
    ) {
    }

    public record RefreshRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String refreshToken
    ) {
    }

    public record RevokeRequest(
            @NotBlank String tenantId,
            @NotBlank String appId,
            @NotBlank String token
    ) {
    }

    public record TokenPairResponse(
            String tokenType,
            String accessToken,
            String refreshToken,
            Instant issuedAt,
            long expiresInSeconds
    ) {
    }

    public record RevokeResponse(
            boolean revoked,
            Instant revokedAt
    ) {
    }

    @PostMapping("/login")
    public ResponseEntity<TokenPairResponse> login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);
        String userId = request.username().trim();

        // Delegate credential check and JWT issuance to your auth/token facades once wired.
        TokenPairResponse tokens = new TokenPairResponse(
                "Bearer",
                "access-" + UUID.randomUUID(),
                "refresh-" + UUID.randomUUID(),
                now,
                900L
        );

        recordAudit(
                request.tenantId().trim(),
                request.appId().trim(),
                userId,
                httpRequest,
                correlationId,
                AuditActionType.LOGIN,
                AuditOutcome.SUCCESS,
                "Issued token pair for user " + userId,
                now
        );

        return ResponseEntity.ok(tokens);
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenPairResponse> refresh(
            @Valid @RequestBody RefreshRequest request,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);

        TokenPairResponse tokens = new TokenPairResponse(
                "Bearer",
                "access-" + UUID.randomUUID(),
                "refresh-" + UUID.randomUUID(),
                now,
                900L
        );

        recordAudit(
                request.tenantId().trim(),
                request.appId().trim(),
                null,
                httpRequest,
                correlationId,
                AuditActionType.TOKEN_REFRESH,
                AuditOutcome.SUCCESS,
                "Refreshed token pair",
                now
        );

        return ResponseEntity.ok(tokens);
    }

    @PostMapping("/revoke")
    public ResponseEntity<RevokeResponse> revoke(
            @Valid @RequestBody RevokeRequest request,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorizationHeader,
            HttpServletRequest httpRequest
    ) {
        Instant now = Instant.now(clock);
        String correlationId = resolveCorrelationId(httpRequest);

        recordAudit(
                request.tenantId().trim(),
                request.appId().trim(),
                null,
                httpRequest,
                correlationId,
                AuditActionType.TOKEN_REVOKED,
                AuditOutcome.SUCCESS,
                "Revoked supplied token",
                now
        );

        return ResponseEntity.status(HttpStatus.OK).body(new RevokeResponse(true, now));
    }

    private void recordAudit(
            String tenantId,
            String appId,
            String userId,
            HttpServletRequest request,
            String correlationId,
            AuditActionType actionType,
            AuditOutcome outcome,
            String detail,
            Instant occurredAt
    ) {
        String clientIp = extractClientIp(request);
        String userAgent = request.getHeader(HttpHeaders.USER_AGENT);
        auditFacade.recordEvent(new AuditEventDto(
                null,
                tenantId,
                appId,
                userId,
                clientIp,
                userAgent,
                correlationId,
                actionType,
                outcome,
                detail,
                occurredAt
        ));
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private String resolveCorrelationId(HttpServletRequest request) {
        Object attr = request.getAttribute(CorrelationIdFilter.CORRELATION_ID_ATTRIBUTE);
        if (attr instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        String mdc = MDC.get(CorrelationIdFilter.MDC_KEY);
        return (mdc != null && !mdc.isBlank()) ? mdc.trim() : null;
    }
}