package com.bofa.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TokenValidationServiceTest {

    @Mock
    private TokenRepository tokenRepository;

    @Mock
    private SessionManager sessionManager;

    @Mock
    private AuditLogger auditLogger;

    private TokenValidationService service;

    private static final long EXPIRES_AT_EPOCH = 1718452800L;

    @BeforeEach
    void setUp() {
        service = new TokenValidationService(tokenRepository, sessionManager, auditLogger);
    }

    // ---- 1. Null token ----

    @Test
    void should_returnInvalid_when_tokenIsNull() {
        ValidationResult result = service.validateToken(null);

        assertFalse(result.isValid());
        assertEquals("Token is null or empty", result.getErrorMessage());
        verify(auditLogger).log("AUTH_FAILURE", "Token is null or empty");
    }

    // ---- 2. Empty string token ----

    @Test
    void should_returnInvalid_when_tokenIsEmptyString() {
        ValidationResult result = service.validateToken("");

        assertFalse(result.isValid());
        assertEquals("Token is null or empty", result.getErrorMessage());
        verify(auditLogger).log("AUTH_FAILURE", "Token is null or empty");
    }

    // ---- 3. Malformed JWT — 1 segment (no dots) ----

    @Test
    void should_returnInvalid_when_tokenHasOneSegment() {
        ValidationResult result = service.validateToken("singlesegment");

        assertFalse(result.isValid());
        assertEquals("Malformed JWT: expected 3 segments", result.getErrorMessage());
        verify(auditLogger).log("AUTH_FAILURE", "Malformed JWT: expected 3 segments");
    }

    // ---- 4. Malformed JWT — 2 segments (one dot) ----

    @Test
    void should_returnInvalid_when_tokenHasTwoSegments() {
        ValidationResult result = service.validateToken("header.payload");

        assertFalse(result.isValid());
        assertEquals("Malformed JWT: expected 3 segments", result.getErrorMessage());
        verify(auditLogger).log("AUTH_FAILURE", "Malformed JWT: expected 3 segments");
    }

    // ---- 5. Malformed JWT — 4 segments (three dots) ----

    @Test
    void should_returnInvalid_when_tokenHasFourSegments() {
        ValidationResult result = service.validateToken("a.b.c.d");

        assertFalse(result.isValid());
        assertEquals("Malformed JWT: expected 3 segments", result.getErrorMessage());
        verify(auditLogger).log("AUTH_FAILURE", "Malformed JWT: expected 3 segments");
    }

    // ---- 6. Expired token — exactly at TTL boundary ----

    @Test
    void should_returnValid_when_tokenIsExactlyAtTtlBoundary() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "PRODUCTION", true, "token-boundary");
            when(tokenRepository.isRevoked("token-boundary")).thenReturn(false);
            when(tokenRepository.verifySignature(anyString(), anyString())).thenReturn(true);

            ValidationResult result = service.validateToken(token);

            assertTrue(result.isValid());
            verify(sessionManager).touch("sess-1");
            verify(auditLogger).log("AUTH_SUCCESS", "user-1");
        }
    }

    // ---- 7. Expired token — 1ms past TTL ----

    @Test
    void should_returnInvalid_when_tokenIsOneMsPastTtl() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH).plusMillis(1);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "PRODUCTION", true, "token-expired");

            ValidationResult result = service.validateToken(token);

            assertFalse(result.isValid());
            assertEquals("Token has expired", result.getErrorMessage());
            verify(auditLogger).log("AUTH_FAILURE", "Token has expired");
        }
    }

    // ---- 8. STAGING environment token used in PRODUCTION environment ----

    @Test
    void should_returnInvalid_when_stagingTokenUsedInProduction() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH - 100);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "STAGING", true, "token-staging");

            ValidationResult result = service.validateToken(token);

            assertFalse(result.isValid());
            assertTrue(result.getErrorMessage().contains("wrong environment"));
            assertTrue(result.getErrorMessage().contains("STAGING"));
            verify(auditLogger).log("AUTH_FAILURE", "Token issued for wrong environment: STAGING");
        }
    }

    // ---- 9. Revoked token (token exists in revocation list) ----

    @Test
    void should_returnInvalid_when_tokenIsRevoked() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH - 100);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "PRODUCTION", true, "token-revoked");
            when(tokenRepository.isRevoked("token-revoked")).thenReturn(true);

            ValidationResult result = service.validateToken(token);

            assertFalse(result.isValid());
            assertEquals("Token has been revoked", result.getErrorMessage());
            verify(auditLogger).log("AUTH_FAILURE", "Token has been revoked");
        }
    }

    // ---- 10. Token where MFA has not been completed ----

    @Test
    void should_returnInvalid_when_mfaNotCompleted() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH - 100);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "PRODUCTION", false, "token-no-mfa");
            when(tokenRepository.isRevoked("token-no-mfa")).thenReturn(false);

            ValidationResult result = service.validateToken(token);

            assertFalse(result.isValid());
            assertEquals("MFA step not completed", result.getErrorMessage());
            verify(auditLogger).log("AUTH_FAILURE", "MFA step not completed");
        }
    }

    // ---- 11. Signature verification failure ----

    @Test
    void should_returnInvalid_when_signatureVerificationFails() {
        Instant fixedNow = Instant.ofEpochSecond(EXPIRES_AT_EPOCH - 100);
        try (MockedStatic<Instant> mockedInstant = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            mockedInstant.when(Instant::now).thenReturn(fixedNow);

            String token = buildToken(EXPIRES_AT_EPOCH, "PRODUCTION", true, "token-bad-sig");
            when(tokenRepository.isRevoked("token-bad-sig")).thenReturn(false);
            when(tokenRepository.verifySignature(anyString(), anyString())).thenReturn(false);

            ValidationResult result = service.validateToken(token);

            assertFalse(result.isValid());
            assertEquals("Token signature verification failed", result.getErrorMessage());
            verify(auditLogger).log("AUTH_FAILURE", "Token signature verification failed");
        }
    }

    // ---- Helper ----

    private String buildToken(long expiresAtEpoch, String environment,
                              boolean mfaCompleted, String tokenId) {
        String headerJson = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        String payloadJson = String.format(
                "{\"tokenId\":\"%s\",\"userId\":\"user-1\",\"sessionId\":\"sess-1\","
                        + "\"environment\":\"%s\",\"expiresAt\":%d,\"mfaCompleted\":%b}",
                tokenId, environment, expiresAtEpoch, mfaCompleted);

        String header = base64Url(headerJson);
        String payload = base64Url(payloadJson);
        String signature = base64Url("fake-signature");
        return header + "." + payload + "." + signature;
    }

    private String base64Url(String value) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }
}
