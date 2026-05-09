package com.bofa.auth;

/**
 * Manages user session lifecycle.
 */
public interface SessionManager {

    void touch(String sessionId);

    void invalidateSession(String sessionId);
}
