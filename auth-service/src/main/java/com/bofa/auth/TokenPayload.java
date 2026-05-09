package com.bofa.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import java.time.Instant;

/**
 * Represents the decoded payload of a JWT token.
 */
public class TokenPayload {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule());

    private Instant expiresAt;
    private String environment;
    private String tokenId;
    private boolean mfaCompleted;
    private String sessionId;
    private String userId;

    public TokenPayload() {
    }

    public static TokenPayload fromJson(String json) {
        try {
            return MAPPER.readValue(json, TokenPayload.class);
        } catch (Exception e) {
            throw new RuntimeException("Failed to parse token payload", e);
        }
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }

    public String getEnvironment() {
        return environment;
    }

    public void setEnvironment(String environment) {
        this.environment = environment;
    }

    public String getTokenId() {
        return tokenId;
    }

    public void setTokenId(String tokenId) {
        this.tokenId = tokenId;
    }

    public boolean isMfaCompleted() {
        return mfaCompleted;
    }

    public void setMfaCompleted(boolean mfaCompleted) {
        this.mfaCompleted = mfaCompleted;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    public String getUserId() {
        return userId;
    }

    public void setUserId(String userId) {
        this.userId = userId;
    }
}
