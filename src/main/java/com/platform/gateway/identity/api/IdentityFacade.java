package com.platform.gateway.identity.api;

import java.util.Optional;
import java.util.UUID;

import com.platform.gateway.identity.api.dto.LinkIdentityCommand;
import com.platform.gateway.identity.api.dto.ProvisionUserCommand;
import com.platform.gateway.identity.api.dto.UserPrincipalDto;
import com.platform.gateway.identity.api.enums.IdentityProvider;

public interface IdentityFacade {

    /**
     * Resolves an existing user by tenant, provider, and raw identifier, or provisions a new user
     * and initial identity when none exists.
     */
    UserPrincipalDto resolveOrProvision(ProvisionUserCommand command);

    /**
     * Looks up a user principal and its stored credential hash (when password-based) for verification.
     */
    Optional<CredentialRecord> findCredential(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    );

    /**
     * Links an additional login provider/identifier to an existing user within the same tenant.
     */
    UserPrincipalDto linkIdentity(LinkIdentityCommand command);

    /**
     * Fetches the canonical principal for a known user ID and tenant.
     */
    Optional<UserPrincipalDto> findPrincipalById(String tenantId, UUID userId);

    /**
     * Records a successful authentication event on the matched identity.
     */
    void recordLoginSuccess(
            String tenantId,
            IdentityProvider provider,
            String rawIdentifier
    );

    /**
     * Lightweight read projection returned to auth strategies for credential checks.
     */
    record CredentialRecord(
            UserPrincipalDto principal,
            IdentityProvider provider,
            String normalizedIdentifier,
            String secretHash,
            boolean verified
    ) {
    }
}