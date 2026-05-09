# bofa-banking-demo

Monorepo demo — simulates a financial services engineering environment
preparing for an OCC (Office of the Comptroller of the Currency) regulatory examination.

## Context

This repo contains 4 microservices that handle compliance-critical banking operations.
An upcoming OCC examination requires the team to demonstrate adequate test coverage
on regulated code paths, with a specific focus on:

- **Error handling** edge cases
- **Data validation** boundaries
- **PII handling** and masking
- **Audit logging** completeness

## Current State (pre-remediation)

| Service | Language | Overall Coverage | OCC-Critical Coverage |
|---|---|---|---|
| transaction-service | Java | ~12% | 0% |
| auth-service | Java | ~8% | 0% |
| audit-logger | Python | 0% | 0% |
| pii-data-service | TypeScript | ~10% | ~5% |

**Overall: ~28% — well below OCC examination threshold**

## OCC-Critical Paths (untested)

### transaction-service
- `TransactionService.processTransfer()` — validation edge cases, fraud detection, concurrent transfers
- `AuditLogger.logComplianceEvent()` — regulatory event recording

### auth-service
- `TokenValidationService.validateToken()` — expired/malformed/revoked tokens, MFA bypass
- `SessionManager.invalidateSession()` — session lifecycle edge cases

### audit-logger
- `AuditLogger._mask_pii_string()` — PII masking completeness (SSN, CC, account numbers)
- `AuditLogger.log_pii_access_event()` — known bug: customer_id not pseudonymized
- `AuditLogger._pseudonymize()` — hash determinism and collision resistance

### pii-data-service
- `CustomerDataService.getCustomerProfile()` — field-level masking
- `DataMaskingService.maskSensitiveFields()` — boundary cases

## Services

### transaction-service (Java · Spring Boot)
Core fund transfer and payment processing. Integrates with fraud detection
and audit logging. Handles millions of transactions daily.

### auth-service (Java · Spring Boot)
SSO/MFA token validation and session management. Integrates with
BofA's internal identity provider.

### audit-logger (Python)
Regulatory event recording with PII masking. No test infrastructure
currently configured (no pytest, no fixtures, no CI jobs).

### pii-data-service (TypeScript · Node.js)
Customer PII management with field-level masking and data validation.

## What needs to happen before the OCC exam

1. Configure test infrastructure for `audit-logger` (pytest + mocking)
2. Write edge case tests for all OCC-critical paths across all services
3. Reach minimum 80% coverage on compliance-critical code paths
4. Document test strategy for OCC examination review
