package com.bofa.auth;

public interface AuditLogger {

    void log(String eventType, String detail);
}
