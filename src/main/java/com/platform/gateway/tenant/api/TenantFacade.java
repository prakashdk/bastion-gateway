package com.platform.gateway.tenant.api;

import com.platform.gateway.tenant.api.dto.AppClientDto;
import com.platform.gateway.tenant.api.dto.TenantContextDto;

public interface TenantFacade {

    /**
     * Resolves and validates an active tenant and client application scope.
     */
    TenantContextDto resolveContext(String tenantId, String appId);

    /**
     * Returns metadata for a registered client application within its tenant realm.
     */
    AppClientDto getAppClient(String tenantId, String appId);

    /**
     * Checks whether the given authentication method is permitted for the tenant and app.
     */
    boolean isAuthMethodAllowed(String tenantId, String appId, String authMethod);
}