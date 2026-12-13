package com.platform.gateway.auth.api;

import com.platform.gateway.auth.api.dto.AuthResponse;
import com.platform.gateway.auth.api.dto.LoginCommand;
import com.platform.gateway.auth.api.dto.LogoutCommand;
import com.platform.gateway.auth.api.dto.RegisterCommand;
import com.platform.gateway.identity.api.dto.UserPrincipalDto;
import com.platform.gateway.token.api.dto.RefreshTokenCommand;

public interface AuthFacade {

    /**
     * Authenticates a principal within a tenant and issues a fresh access/refresh token pair.
     */
    AuthResponse login(LoginCommand command);

    /**
     * Authenticates a principal without issuing tokens.
     */
    UserPrincipalDto authenticate(LoginCommand command);

    /**
     * Registers a new account in the target tenant and issues an initial access/refresh token pair.
     */
    AuthResponse register(RegisterCommand command);

    /**
     * Registers a customer account with the server-assigned CUSTOMER role.
     */
    AuthResponse registerCustomer(RegisterCommand command);

    /**
     * Rotates a valid refresh token within its tenant and app and returns an updated token pair.
     */
    AuthResponse refresh(RefreshTokenCommand command);

    /**
     * Revokes the supplied refresh token within the target tenant and app.
     */
    boolean logout(LogoutCommand command);
}