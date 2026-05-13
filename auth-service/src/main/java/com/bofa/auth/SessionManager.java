package com.bofa.auth;

public interface SessionManager {

    void touch(String sessionId);

    void invalidate(String sessionId);
}
