package com.platform.gateway.identity.domain.exception;

import java.util.UUID;

import com.platform.gateway.identity.api.enums.UserStatus;

public class UserAccountInactiveException extends RuntimeException {

    private final UUID userId;
    private final UserStatus status;

    public UserAccountInactiveException(UUID userId, UserStatus status) {
        super("User account " + userId + " cannot authenticate due to status " + status);
        this.userId = userId;
        this.status = status;
    }

    public UserAccountInactiveException(UUID userId, UserStatus status, Throwable cause) {
        super("User account " + userId + " cannot authenticate due to status " + status, cause);
        this.userId = userId;
        this.status = status;
    }

    public UUID getUserId() {
        return userId;
    }

    public UserStatus getStatus() {
        return status;
    }
}