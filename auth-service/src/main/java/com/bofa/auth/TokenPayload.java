package com.bofa.auth;

import java.time.Instant;

public class TokenPayload {

    private String tokenId;
    private String userId;
    private String sessionId;
    private String environment;
    private Instant expiresAt;
    private boolean mfaCompleted;

    public TokenPayload(String tokenId, String userId, String sessionId,
                        String environment, Instant expiresAt, boolean mfaCompleted) {
        this.tokenId = tokenId;
        this.userId = userId;
        this.sessionId = sessionId;
        this.environment = environment;
        this.expiresAt = expiresAt;
        this.mfaCompleted = mfaCompleted;
    }

    public static TokenPayload fromJson(String json) {
        // Minimal JSON parsing for demo purposes
        String tokenId = extractField(json, "tokenId");
        String userId = extractField(json, "userId");
        String sessionId = extractField(json, "sessionId");
        String environment = extractField(json, "environment");
        long expiresAtEpoch = Long.parseLong(extractField(json, "expiresAt"));
        boolean mfaCompleted = Boolean.parseBoolean(extractField(json, "mfaCompleted"));

        return new TokenPayload(tokenId, userId, sessionId, environment,
                Instant.ofEpochSecond(expiresAtEpoch), mfaCompleted);
    }

    private static String extractField(String json, String field) {
        String key = "\"" + field + "\"";
        int keyIndex = json.indexOf(key);
        if (keyIndex == -1) {
            throw new IllegalArgumentException("Field not found: " + field);
        }
        int colonIndex = json.indexOf(':', keyIndex);
        int valueStart = colonIndex + 1;
        // Skip whitespace
        while (valueStart < json.length() && json.charAt(valueStart) == ' ') {
            valueStart++;
        }
        if (json.charAt(valueStart) == '"') {
            int valueEnd = json.indexOf('"', valueStart + 1);
            return json.substring(valueStart + 1, valueEnd);
        } else {
            int valueEnd = valueStart;
            while (valueEnd < json.length()
                    && json.charAt(valueEnd) != ','
                    && json.charAt(valueEnd) != '}') {
                valueEnd++;
            }
            return json.substring(valueStart, valueEnd).trim();
        }
    }

    public String getTokenId() { return tokenId; }
    public String getUserId() { return userId; }
    public String getSessionId() { return sessionId; }
    public String getEnvironment() { return environment; }
    public Instant getExpiresAt() { return expiresAt; }
    public boolean isMfaCompleted() { return mfaCompleted; }
}
