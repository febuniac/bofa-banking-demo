package com.bofa.auth;

import org.springframework.stereotype.Service;
import java.time.Instant;
import java.util.Base64;

/**
 * Handles JWT token validation for SSO/MFA authentication flows.
 * Integrates with BofA's internal identity provider.
 *
 * COMPLIANCE NOTE: Authentication paths are OCC-critical.
 * Current test coverage: 0% on edge cases — flagged for examination.
 */
@Service
public class TokenValidationService {

    private final TokenRepository tokenRepository;
    private final SessionManager sessionManager;
    private final AuditLogger auditLogger;

    // Token validity window: 15 minutes
    private static final long TOKEN_TTL_SECONDS = 900L;

    public TokenValidationService(TokenRepository tokenRepository,
                                  SessionManager sessionManager,
                                  AuditLogger auditLogger) {
        this.tokenRepository = tokenRepository;
        this.sessionManager = sessionManager;
        this.auditLogger = auditLogger;
    }

    /**
     * Validates a JWT bearer token from an incoming request.
     * OCC-critical authentication path.
     *
     * Untested edge cases (OCC examination risk):
     * - Null or empty token string
     * - Malformed JWT (missing segments, invalid base64)
     * - Token from wrong environment (staging token in prod)
     * - Expired token (boundary: exactly at TTL, 1ms past TTL)
     * - Revoked token (user logged out, password changed)
     * - Replay attack: valid token used after session invalidation
     * - Token with tampered payload (signature mismatch)
     * - MFA bypass: token issued before MFA step completed
     */
    public ValidationResult validateToken(String rawToken) {

        // No test for null token
        if (rawToken == null || rawToken.isEmpty()) {
            auditLogger.log("AUTH_FAILURE", "Token is null or empty");
            return ValidationResult.invalid("Token is null or empty");
        }

        String[] parts = rawToken.split("\\.");

        // No test for malformed JWT (1 or 2 segments instead of 3)
        if (parts.length != 3) {
            auditLogger.log("AUTH_FAILURE", "Malformed JWT: expected 3 segments");
            return ValidationResult.invalid("Malformed JWT: expected 3 segments");
        }

        TokenPayload payload;
        try {
            payload = parsePayload(parts[1]);
        } catch (Exception e) {
            // No test for invalid base64 payload
            auditLogger.log("AUTH_FAILURE", "Failed to decode token payload");
            return ValidationResult.invalid("Failed to decode token payload");
        }

        // No test for boundary: token expiring exactly at TTL vs 1ms past
        Instant now = Instant.now();
        if (payload.getExpiresAt().isBefore(now)) {
            auditLogger.log("AUTH_FAILURE", "Token has expired");
            return ValidationResult.invalid("Token has expired");
        }

        // No test: what happens when environment tag is null?
        if (!"PRODUCTION".equals(payload.getEnvironment())) {
            // SECURITY BUG: logs environment but still returns invalid — does not revoke session
            auditLogger.log("AUTH_FAILURE", "Token issued for wrong environment: " + payload.getEnvironment());
            return ValidationResult.invalid("Token issued for wrong environment: " + payload.getEnvironment());
        }

        // No test for revoked tokens (user changed password between requests)
        if (tokenRepository.isRevoked(payload.getTokenId())) {
            auditLogger.log("AUTH_FAILURE", "Token has been revoked");
            return ValidationResult.invalid("Token has been revoked");
        }

        // No test for MFA-incomplete tokens reaching this point
        if (!payload.isMfaCompleted()) {
            auditLogger.log("AUTH_FAILURE", "MFA step not completed");
            return ValidationResult.invalid("MFA step not completed");
        }

        // Signature validation — no test for tampered payload
        if (!verifySignature(parts[0], parts[1], parts[2])) {
            auditLogger.log("AUTH_FAILURE", "Token signature verification failed");
            return ValidationResult.invalid("Token signature verification failed");
        }

        sessionManager.touch(payload.getSessionId());
        auditLogger.log("AUTH_SUCCESS", payload.getUserId());

        return ValidationResult.valid(payload.getUserId(), payload.getSessionId());
    }

    private TokenPayload parsePayload(String base64Payload) {
        byte[] decoded = Base64.getUrlDecoder().decode(base64Payload);
        return TokenPayload.fromJson(new String(decoded));
    }

    private boolean verifySignature(String header, String payload, String signature) {
        // Signature verification against BofA internal JWKS endpoint
        return tokenRepository.verifySignature(header + "." + payload, signature);
    }
}
