package com.bofa.auth;

/**
 * Repository for token state (revocation checks, signature verification).
 */
public interface TokenRepository {

    boolean isRevoked(String tokenId);

    boolean verifySignature(String signingInput, String signature);
}
