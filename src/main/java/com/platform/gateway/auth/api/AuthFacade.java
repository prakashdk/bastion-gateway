package com.platform.gateway.auth.api;

import com.platform.gateway.auth.api.dto.AuthResponse;
import com.platform.gateway.auth.api.dto.LoginCommand;
import com.platform.gateway.auth.api.dto.LogoutCommand;
import com.platform.gateway.auth.api.dto.RegisterCommand;
import com.platform.gateway.token.api.dto.RefreshTokenCommand;

public interface AuthFacade {

    /**
     * Authenticates a principal within a tenant and issues a fresh access/refresh token pair.
     */
    AuthResponse login(LoginCommand command);

    /**
     * Registers a new account in the target tenant and issues an initial access/refresh token pair.
     */
    AuthResponse register(RegisterCommand command);

    /**
     * Rotates a valid refresh token within its tenant and returns an updated token pair.
     */
    AuthResponse refresh(RefreshTokenCommand command);

    /**
     * Logs out a session by revoking the supplied refresh token within the target tenant.
     */
    void logout(LogoutCommand command);
}