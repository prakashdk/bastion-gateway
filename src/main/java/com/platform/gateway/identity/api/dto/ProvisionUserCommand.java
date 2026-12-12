package com.platform.gateway.identity.api.dto;

import java.util.Objects;
import java.util.Set;

import com.platform.gateway.identity.api.enums.IdentityProvider;

public record ProvisionUserCommand(
        String tenantId,
        IdentityProvider provider,
        String rawIdentifier,
        String secretHash,
        boolean verified,
        String displayName,
        Set<String> initialRoles
) {

    public ProvisionUserCommand {
        Objects.requireNonNull(tenantId, "tenantId must not be null");
        if (tenantId.isBlank()) {
            throw new IllegalArgumentException("tenantId must not be blank");
        }
        Objects.requireNonNull(provider, "provider must not be null");
        Objects.requireNonNull(rawIdentifier, "rawIdentifier must not be null");
        if (rawIdentifier.isBlank()) {
            throw new IllegalArgumentException("rawIdentifier must not be blank");
        }
        initialRoles = (initialRoles == null) ? Set.of() : Set.copyOf(initialRoles);
    }
}