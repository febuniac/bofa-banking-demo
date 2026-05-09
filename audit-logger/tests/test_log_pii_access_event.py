"""
Tests for AuditLogger.log_pii_access_event()
Exposes known bug: customer_id is NOT pseudonymized before logging.

OCC COMPLIANCE REQUIREMENT:
  All customer identifiers in audit logs MUST be pseudonymized.
  Raw customer IDs in logs constitute a PII exposure violation.
"""

import json
import pytest
from audit_logger import AuditLogger


class TestLogPiiAccessEventPseudonymization:
    """
    Tests that expose the customer_id pseudonymization bug.
    These tests document expected behavior and FAIL on current code.
    """

    @pytest.mark.occ_critical
    @pytest.mark.known_bug
    def test_customer_id_is_pseudonymized_in_log_entry(self, audit_logger, mock_log_store):
        """
        BUG: log_pii_access_event() stores raw customer_id without pseudonymization.

        Expected behavior: customer_id should be hashed via _pseudonymize()
        before being written to the log store, consistent with
        log_transaction_event() and log_security_event().

        Current behavior: raw customer_id "CUST-12345" appears in the log entry.
        This is an OCC compliance violation — raw PII in audit logs.
        """
        raw_customer_id = "CUST-12345"
        accessor_id = "EMPLOYEE-789"
        fields_accessed = ["ssn", "account_number", "date_of_birth"]

        audit_logger.log_pii_access_event(
            accessor_id=accessor_id,
            customer_id=raw_customer_id,
            fields_accessed=fields_accessed,
        )

        # Verify log_store.write was called
        assert mock_log_store.write.called

        # Extract the persisted entry
        call_args = mock_log_store.write.call_args
        persisted_json = call_args[0][1]
        persisted_entry = json.loads(persisted_json)

        # The customer_id in the log MUST be pseudonymized (hashed)
        # This assertion FAILS on current code because of the bug
        assert persisted_entry["customer_id"] != raw_customer_id, (
            "OCC VIOLATION: Raw customer_id found in audit log. "
            "Expected pseudonymized hash, got raw PII."
        )

        # Verify it matches the expected pseudonymized value
        expected_pseudonymized = audit_logger._pseudonymize(raw_customer_id)
        assert persisted_entry["customer_id"] == expected_pseudonymized, (
            f"customer_id should be pseudonymized to '{expected_pseudonymized}', "
            f"but got '{persisted_entry['customer_id']}'"
        )

    @pytest.mark.occ_critical
    @pytest.mark.known_bug
    def test_pii_access_event_consistent_with_transaction_event(
        self, audit_logger, mock_log_store
    ):
        """
        Verifies that log_pii_access_event() pseudonymizes customer_id
        the same way log_transaction_event() does.

        This test documents the inconsistency between the two methods.
        """
        customer_id = "CUST-99999"

        # Log a transaction event (correctly pseudonymizes)
        audit_logger.log_transaction_event(
            event_type="TRANSFER",
            customer_id=customer_id,
            transaction_id="TXN-001",
            amount=100.00,
        )

        # Log a PII access event (bug: does NOT pseudonymize)
        audit_logger.log_pii_access_event(
            accessor_id="EMP-001",
            customer_id=customer_id,
            fields_accessed=["name"],
        )

        # Extract both persisted entries
        calls = mock_log_store.write.call_args_list
        transaction_entry = json.loads(calls[0][0][1])
        pii_access_entry = json.loads(calls[1][0][1])

        # Both should have the SAME pseudonymized customer_id
        assert transaction_entry["customer_id"] == pii_access_entry["customer_id"], (
            "INCONSISTENCY: log_transaction_event() pseudonymizes customer_id "
            f"to '{transaction_entry['customer_id']}', but log_pii_access_event() "
            f"stores raw '{pii_access_entry['customer_id']}'. "
            "This exposes PII in audit logs — OCC violation."
        )
