package com.bofa.auth;

public class ValidationResult {

    private final boolean valid;
    private final String errorMessage;
    private final String userId;
    private final String sessionId;

    private ValidationResult(boolean valid, String errorMessage, String userId, String sessionId) {
        this.valid = valid;
        this.errorMessage = errorMessage;
        this.userId = userId;
        this.sessionId = sessionId;
    }

    public static ValidationResult valid(String userId, String sessionId) {
        return new ValidationResult(true, null, userId, sessionId);
    }

    public static ValidationResult invalid(String errorMessage) {
        return new ValidationResult(false, errorMessage, null, null);
    }

    public boolean isValid() { return valid; }
    public String getErrorMessage() { return errorMessage; }
    public String getUserId() { return userId; }
    public String getSessionId() { return sessionId; }
}
