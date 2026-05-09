package com.bofa.transaction;

import org.springframework.stereotype.Service;
import java.math.BigDecimal;
import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Core transaction processing service.
 * Handles fund transfers, payment processing, and fraud detection.
 *
 * COMPLIANCE NOTE: This service handles OCC-regulated transaction paths.
 * Current test coverage: 0% — flagged for OCC examination remediation.
 */
@Service
public class TransactionService {

    private final AuditLogger auditLogger;
    private final FraudDetectionService fraudDetectionService;
    private final AccountRepository accountRepository;

    // Daily transfer limit per customer (regulatory requirement)
    private static final BigDecimal DAILY_LIMIT = new BigDecimal("25000.00");
    private static final BigDecimal MAX_SINGLE_TRANSFER = new BigDecimal("10000.00");

    public TransactionService(AuditLogger auditLogger,
                              FraudDetectionService fraudDetectionService,
                              AccountRepository accountRepository) {
        this.auditLogger = auditLogger;
        this.fraudDetectionService = fraudDetectionService;
        this.accountRepository = accountRepository;
    }

    /**
     * Processes a fund transfer between two accounts.
     * OCC-critical path: requires full edge case coverage.
     *
     * Known untested edge cases (OCC examination risk):
     * - Negative transfer amounts
     * - Amount exceeds single transfer limit
     * - Amount exceeds daily limit
     * - Source account has insufficient funds
     * - Destination account does not exist or is frozen
     * - Concurrent transfers causing race condition (double-spend)
     * - Network failure mid-transaction (partial commit)
     */
    public TransactionResult processTransfer(String sourceAccountId,
                                             String destinationAccountId,
                                             BigDecimal amount,
                                             String customerId) {

        String transactionId = UUID.randomUUID().toString();

        // TODO: No test coverage on any of the validation paths below
        if (amount == null) {
            throw new IllegalArgumentException("Transfer amount cannot be null");
        }

        // BUG: negative amounts pass this check — no test catches it
        if (amount.compareTo(BigDecimal.ZERO) == 0) {
            throw new IllegalArgumentException("Transfer amount cannot be zero");
        }

        // No test for amount > MAX_SINGLE_TRANSFER
        if (amount.compareTo(MAX_SINGLE_TRANSFER) > 0) {
            auditLogger.logComplianceEvent("TRANSFER_LIMIT_EXCEEDED", customerId, transactionId);
            throw new TransactionLimitException("Single transfer exceeds maximum allowed amount");
        }

        Account sourceAccount = accountRepository.findById(sourceAccountId);

        // No test for null source account
        if (sourceAccount == null) {
            throw new AccountNotFoundException("Source account not found: " + sourceAccountId);
        }

        // No test for frozen account state
        if (sourceAccount.isFrozen()) {
            auditLogger.logComplianceEvent("TRANSFER_FROM_FROZEN_ACCOUNT", customerId, transactionId);
            throw new AccountFrozenException("Source account is frozen");
        }

        // No test for insufficient funds
        if (sourceAccount.getBalance().compareTo(amount) < 0) {
            throw new InsufficientFundsException("Insufficient funds in source account");
        }

        // Fraud detection — no tests for when fraud is detected
        FraudCheckResult fraudCheck = fraudDetectionService.evaluate(customerId, amount, sourceAccountId);
        if (fraudCheck.isFraudulent()) {
            auditLogger.logSecurityEvent("FRAUD_DETECTED", customerId, transactionId);
            throw new FraudDetectedException("Transaction flagged as potentially fraudulent");
        }

        Account destinationAccount = accountRepository.findById(destinationAccountId);

        // No test for null destination account
        if (destinationAccount == null) {
            throw new AccountNotFoundException("Destination account not found: " + destinationAccountId);
        }

        // No test for destination account frozen
        if (destinationAccount.isFrozen()) {
            throw new AccountFrozenException("Destination account is frozen");
        }

        // RACE CONDITION: no synchronization — double-spend possible under concurrent load
        // No test exists for concurrent transfer scenario
        sourceAccount.debit(amount);
        destinationAccount.credit(amount);

        accountRepository.save(sourceAccount);
        accountRepository.save(destinationAccount);

        auditLogger.logTransactionEvent("TRANSFER_COMPLETED", customerId, transactionId, amount);

        return new TransactionResult(transactionId, TransactionStatus.SUCCESS, LocalDateTime.now());
    }

    /**
     * Calculates remaining daily transfer limit for a customer.
     * OCC-critical: must accurately reflect regulatory daily limits.
     * Current test coverage: 0%
     */
    public BigDecimal getRemainingDailyLimit(String customerId) {
        BigDecimal usedToday = accountRepository.getDailyTransferTotal(customerId);
        // No test for when usedToday > DAILY_LIMIT (edge case: limit changed retroactively)
        return DAILY_LIMIT.subtract(usedToday);
    }
}
