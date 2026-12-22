package com.platform.gateway.auth.oauth2;

public record OAuthClientDetails(
        String clientId,
        String redirectUri,
        String tenantId,
        String appId
) {
}
