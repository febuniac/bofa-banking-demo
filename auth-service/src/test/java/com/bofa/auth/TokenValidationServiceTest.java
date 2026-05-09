package com.bofa.auth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class TokenValidationServiceTest {

    @Mock
    private TokenRepository tokenRepository;

    @Mock
    private SessionManager sessionManager;

    private TokenValidationService service;

    @BeforeEach
    void setUp() {
        service = new TokenValidationService(tokenRepository, sessionManager);
    }

    // ---- helpers ----

    private String buildPayloadJson(Instant expiresAt, String environment,
                                     String tokenId, boolean mfaCompleted,
                                     String sessionId, String userId) {
        return String.format(
                "{\"expiresAt\":%d,\"environment\":\"%s\",\"tokenId\":\"%s\","
                        + "\"mfaCompleted\":%b,\"sessionId\":\"%s\",\"userId\":\"%s\"}",
                expiresAt.getEpochSecond(), environment, tokenId, mfaCompleted, sessionId, userId);
    }

    private String buildToken(String payloadJson) {
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"HS256\"}".getBytes());
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payloadJson.getBytes());
        String signature = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("fake-sig".getBytes());
        return header + "." + payload + "." + signature;
    }

    private String validToken() {
        return buildToken(buildPayloadJson(
                Instant.now().plusSeconds(600),
                "PRODUCTION",
                "tok-123",
                true,
                "sess-456",
                "user-789"));
    }

    // ---- null / empty ----

    @Nested
    @DisplayName("Null and empty tokens")
    class NullAndEmptyTokens {

        @Test
        @DisplayName("Null token returns invalid result")
        void nullToken_returnsInvalid() {
            ValidationResult result = service.validateToken(null);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("null or empty");
        }

        @Test
        @DisplayName("Empty token returns invalid result")
        void emptyToken_returnsInvalid() {
            ValidationResult result = service.validateToken("");

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("null or empty");
        }
    }

    // ---- malformed JWT ----

    @Nested
    @DisplayName("Malformed JWT structure")
    class MalformedJwt {

        @Test
        @DisplayName("JWT with 1 segment returns invalid")
        void oneSegment_returnsInvalid() {
            ValidationResult result = service.validateToken("single-segment");

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("Malformed JWT");
        }

        @Test
        @DisplayName("JWT with 2 segments returns invalid")
        void twoSegments_returnsInvalid() {
            ValidationResult result = service.validateToken("header.payload");

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("Malformed JWT");
        }

        @Test
        @DisplayName("JWT with 4 segments returns invalid")
        void fourSegments_returnsInvalid() {
            ValidationResult result = service.validateToken("a.b.c.d");

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("Malformed JWT");
        }
    }

    // ---- expiration ----

    @Nested
    @DisplayName("Token expiration")
    class TokenExpiration {

        @Test
        @DisplayName("Expired token exactly at TTL boundary returns invalid")
        void expiredExactlyAtBoundary_returnsInvalid() {
            // Token whose expiresAt is exactly now (i.e. boundary — isBefore(now) is false
            // when expiresAt == now, so we set it 1 nanosecond in the past to be strictly before)
            Instant justExpired = Instant.now().minusNanos(1);
            String token = buildToken(buildPayloadJson(
                    justExpired, "PRODUCTION", "tok-exp", true, "sess-1", "user-1"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("expired");
        }

        @Test
        @DisplayName("Expired token 1ms past TTL returns invalid")
        void expiredOneMsPastTtl_returnsInvalid() {
            Instant pastTtl = Instant.now().minusMillis(1);
            String token = buildToken(buildPayloadJson(
                    pastTtl, "PRODUCTION", "tok-exp2", true, "sess-2", "user-2"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("expired");
        }
    }

    // ---- wrong environment ----

    @Nested
    @DisplayName("Environment mismatch")
    class EnvironmentMismatch {

        @Test
        @DisplayName("Token from STAGING environment returns invalid")
        void stagingToken_returnsInvalid() {
            String token = buildToken(buildPayloadJson(
                    Instant.now().plusSeconds(600),
                    "STAGING",
                    "tok-stg",
                    true,
                    "sess-3",
                    "user-3"));

            // mock needed because payload parses successfully and is not expired
            // but environment check fires before revocation / signature checks

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("wrong environment");
        }
    }

    // ---- revoked token ----

    @Nested
    @DisplayName("Revoked tokens")
    class RevokedTokens {

        @Test
        @DisplayName("Revoked token returns invalid")
        void revokedToken_returnsInvalid() {
            when(tokenRepository.isRevoked("tok-revoked")).thenReturn(true);

            String token = buildToken(buildPayloadJson(
                    Instant.now().plusSeconds(600),
                    "PRODUCTION",
                    "tok-revoked",
                    true,
                    "sess-4",
                    "user-4"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("revoked");
        }
    }

    // ---- MFA not completed ----

    @Nested
    @DisplayName("MFA validation")
    class MfaValidation {

        @Test
        @DisplayName("Token with MFA not completed returns invalid")
        void mfaNotCompleted_returnsInvalid() {
            when(tokenRepository.isRevoked("tok-nomfa")).thenReturn(false);

            String token = buildToken(buildPayloadJson(
                    Instant.now().plusSeconds(600),
                    "PRODUCTION",
                    "tok-nomfa",
                    false,
                    "sess-5",
                    "user-5"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("MFA");
        }
    }

    // ---- signature failure ----

    @Nested
    @DisplayName("Signature verification")
    class SignatureVerification {

        @Test
        @DisplayName("Signature verification failure returns invalid")
        void signatureFailure_returnsInvalid() {
            when(tokenRepository.isRevoked("tok-badsig")).thenReturn(false);
            when(tokenRepository.verifySignature(anyString(), anyString())).thenReturn(false);

            String token = buildToken(buildPayloadJson(
                    Instant.now().plusSeconds(600),
                    "PRODUCTION",
                    "tok-badsig",
                    true,
                    "sess-6",
                    "user-6"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isFalse();
            assertThat(result.getReason()).contains("signature");
        }
    }

    // ---- happy path ----

    @Nested
    @DisplayName("Valid token")
    class ValidToken {

        @Test
        @DisplayName("Valid token with all checks passing returns valid result")
        void validToken_returnsValidResult() {
            when(tokenRepository.isRevoked("tok-ok")).thenReturn(false);
            when(tokenRepository.verifySignature(anyString(), anyString())).thenReturn(true);

            String token = buildToken(buildPayloadJson(
                    Instant.now().plusSeconds(600),
                    "PRODUCTION",
                    "tok-ok",
                    true,
                    "sess-ok",
                    "user-ok"));

            ValidationResult result = service.validateToken(token);

            assertThat(result.isValid()).isTrue();
            assertThat(result.getUserId()).isEqualTo("user-ok");
            assertThat(result.getSessionId()).isEqualTo("sess-ok");
            verify(sessionManager).touch("sess-ok");
        }
    }
}
