"""
Audit Logger — Regulatory Event Recording Service
Handles PII-sensitive audit trails for OCC compliance.

COMPLIANCE NOTE: This module records all regulated events.
Current state: ZERO test infrastructure configured.
- No pytest installed in requirements
- No conftest.py
- No fixtures
- No mocking patterns
OCC examination requires full coverage of PII masking paths.
"""

import re
import json
import hashlib
from datetime import datetime, timezone
from enum import Enum


class EventSeverity(Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"
    SECURITY = "SECURITY"


# PII patterns that must NEVER appear in logs (OCC requirement)
PII_PATTERNS = {
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b(?:\d{4}[- ]){3}\d{4}\b",
    "account_number": r"\b\d{8,17}\b",
    "routing_number": r"\b\d{9}\b",
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "phone": r"\b(\+\d{1,2}\s?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b",
}


class AuditLogger:
    """
    Records compliance-critical audit events with PII masking.

    Untested paths (OCC examination risk):
    - SSN in any position of event_data
    - Credit card number with and without spaces/dashes
    - Account number at boundary lengths (8 digits vs 7, 17 vs 18)
    - Multiple PII types in same payload
    - Nested PII inside JSON structures
    - PII in exception messages
    - Log entry serialization failure
    - Concurrent writes (thread safety)
    """

    def __init__(self, log_store, encryption_key: str):
        self.log_store = log_store
        self.encryption_key = encryption_key

    def log_transaction_event(self,
                               event_type: str,
                               customer_id: str,
                               transaction_id: str,
                               amount: float,
                               metadata: dict = None) -> str:
        """
        Logs a financial transaction event.
        customer_id is pseudonymized — raw PII must never reach this method.
        No tests verify the pseudonymization contract.
        """
        entry = {
            "event_type": event_type,
            "customer_id": self._pseudonymize(customer_id),
            "transaction_id": transaction_id,
            "amount": str(amount),  # No test: what if amount is None?
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "metadata": self._mask_pii(metadata or {}),
        }

        return self._persist(entry, EventSeverity.INFO)

    def log_security_event(self,
                            event_type: str,
                            customer_id: str,
                            details: str) -> str:
        """
        Logs security-related events (fraud, auth failures, anomalies).
        details field is free-text — PII masking is critical here.
        No tests verify masking of PII accidentally included in details.
        """
        entry = {
            "event_type": event_type,
            "customer_id": self._pseudonymize(customer_id),
            "details": self._mask_pii_string(details),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": EventSeverity.SECURITY.value,
        }

        return self._persist(entry, EventSeverity.SECURITY)

    def log_pii_access_event(self,
                              accessor_id: str,
                              customer_id: str,
                              fields_accessed: list) -> str:
        """
        Records every time PII fields are accessed — regulatory requirement.
        No tests verify that fields_accessed list is sanitized before logging.
        """
        entry = {
            "event_type": "PII_ACCESS",
            "accessor_id": accessor_id,
            # BUG: customer_id not pseudonymized here — missed in code review
            "customer_id": customer_id,
            "fields_accessed": fields_accessed,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        return self._persist(entry, EventSeverity.WARNING)

    def _mask_pii(self, data: dict) -> dict:
        """
        Recursively masks PII in a dictionary.
        Untested: nested dicts, lists inside dicts, None values.
        """
        if not isinstance(data, dict):
            return data

        masked = {}
        for key, value in data.items():
            if isinstance(value, str):
                masked[key] = self._mask_pii_string(value)
            elif isinstance(value, dict):
                masked[key] = self._mask_pii(value)
            else:
                # No test: what happens with list values containing PII strings?
                masked[key] = value

        return masked

    def _mask_pii_string(self, text: str) -> str:
        """
        Replaces PII patterns with masked equivalents.
        e.g. "4532-1234-5678-9012" → "****-****-****-9012"

        Untested edge cases:
        - Empty string
        - None input (will raise AttributeError)
        - Multiple PII types in same string
        - PII at start/end of string
        - Unicode characters surrounding PII
        """
        if not text:
            return text

        masked = text
        for pii_type, pattern in PII_PATTERNS.items():
            def replace_match(m):
                value = m.group()
                # Keep last 4 chars visible for debugging, mask the rest
                visible = value[-4:] if len(value) >= 4 else value
                return "*" * (len(value) - len(visible)) + visible

            masked = re.sub(pattern, replace_match, masked)

        return masked

    def _pseudonymize(self, customer_id: str) -> str:
        """
        One-way hash of customer_id for audit trail linkability without PII exposure.
        No test verifies the hash is consistent across calls (deterministic).
        No test verifies different IDs produce different hashes (collision resistance).
        """
        return hashlib.sha256(
            f"{customer_id}{self.encryption_key}".encode()
        ).hexdigest()[:16]

    def _persist(self, entry: dict, severity: EventSeverity) -> str:
        """
        Serializes and persists the audit entry.
        No test for serialization failure (e.g. non-serializable values in metadata).
        No test for log_store connection failure.
        """
        entry_id = hashlib.md5(
            json.dumps(entry, sort_keys=True).encode()
        ).hexdigest()

        entry["entry_id"] = entry_id
        entry["severity"] = severity.value

        self.log_store.write(entry_id, json.dumps(entry))

        return entry_id
