package com.bofa.auth;

/**
 * Result of a token validation attempt.
 */
public class ValidationResult {

    private final boolean valid;
    private final String reason;
    private final String userId;
    private final String sessionId;

    private ValidationResult(boolean valid, String reason, String userId, String sessionId) {
        this.valid = valid;
        this.reason = reason;
        this.userId = userId;
        this.sessionId = sessionId;
    }

    public static ValidationResult invalid(String reason) {
        return new ValidationResult(false, reason, null, null);
    }

    public static ValidationResult valid(String userId, String sessionId) {
        return new ValidationResult(true, null, userId, sessionId);
    }

    public boolean isValid() {
        return valid;
    }

    public String getReason() {
        return reason;
    }

    public String getUserId() {
        return userId;
    }

    public String getSessionId() {
        return sessionId;
    }
}
