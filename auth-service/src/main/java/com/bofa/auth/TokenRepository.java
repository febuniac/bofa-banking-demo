package com.bofa.auth;

public interface TokenRepository {

    boolean isRevoked(String tokenId);

    boolean verifySignature(String signingInput, String signature);
}
