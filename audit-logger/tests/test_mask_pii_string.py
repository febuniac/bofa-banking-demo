"""
Comprehensive tests for AuditLogger._mask_pii_string()
Covers all OCC-critical PII masking edge cases.
"""

import pytest
from audit_logger import AuditLogger


class TestMaskPiiStringSSN:
    """SSN pattern: ###-##-####"""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_ssn_in_middle_of_text(self, audit_logger):
        text = "Customer SSN is 123-45-6789 on file"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "6789" in result  # last 4 visible

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_ssn_at_start_of_string(self, audit_logger):
        text = "123-45-6789 is the SSN"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "6789" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_ssn_at_end_of_string(self, audit_logger):
        text = "SSN: 123-45-6789"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "6789" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_multiple_ssns(self, audit_logger):
        text = "Primary: 123-45-6789, Secondary: 987-65-4321"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "987-65-4321" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_does_not_mask_non_ssn_pattern(self, audit_logger):
        text = "Reference number 123-456-789 is not an SSN"
        result = audit_logger._mask_pii_string(text)
        # This pattern doesn't match ###-##-####
        assert "123-456-789" in result


class TestMaskPiiStringCreditCard:
    """Credit card pattern: ####-####-####-#### or #### #### #### ####"""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_credit_card_with_dashes(self, audit_logger):
        text = "Card: 4532-1234-5678-9012"
        result = audit_logger._mask_pii_string(text)
        assert "4532-1234-5678-9012" not in result
        assert "9012" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_credit_card_with_spaces(self, audit_logger):
        text = "Card: 4532 1234 5678 9012"
        result = audit_logger._mask_pii_string(text)
        assert "4532 1234 5678 9012" not in result
        assert "9012" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_credit_card_at_start(self, audit_logger):
        text = "4532-1234-5678-9012 was charged"
        result = audit_logger._mask_pii_string(text)
        assert "4532-1234-5678-9012" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_credit_card_at_end(self, audit_logger):
        text = "Charged to 4532-1234-5678-9012"
        result = audit_logger._mask_pii_string(text)
        assert "4532-1234-5678-9012" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_multiple_credit_cards(self, audit_logger):
        text = "Old: 4532-1234-5678-9012, New: 5678-9012-3456-7890"
        result = audit_logger._mask_pii_string(text)
        assert "4532-1234-5678-9012" not in result
        assert "5678-9012-3456-7890" not in result


class TestMaskPiiStringAccountNumber:
    """Account number pattern: 8-17 consecutive digits"""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_8_digit_account_number(self, audit_logger):
        """Boundary: minimum length (8 digits) should be masked."""
        text = "Account 12345678 debited"
        result = audit_logger._mask_pii_string(text)
        assert "12345678" not in result
        assert "5678" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_does_not_mask_7_digit_number(self, audit_logger):
        """Boundary: 7 digits should NOT be masked (below threshold)."""
        text = "Ref 1234567 noted"
        result = audit_logger._mask_pii_string(text)
        assert "1234567" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_17_digit_account_number(self, audit_logger):
        """Boundary: maximum length (17 digits) should be masked."""
        text = "Account 12345678901234567 active"
        result = audit_logger._mask_pii_string(text)
        assert "12345678901234567" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_does_not_mask_18_digit_number(self, audit_logger):
        """Boundary: 18 digits should NOT be masked (above threshold)."""
        text = "Ref 123456789012345678 noted"
        result = audit_logger._mask_pii_string(text)
        assert "123456789012345678" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_account_number_at_boundary_9_digits(self, audit_logger):
        """Routing numbers are also 9 digits — should be masked."""
        text = "Routing: 123456789"
        result = audit_logger._mask_pii_string(text)
        assert "123456789" not in result


class TestMaskPiiStringMultiplePiiTypes:
    """Multiple PII types in the same string."""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_ssn_and_credit_card_in_same_string(self, audit_logger):
        text = "SSN: 123-45-6789, Card: 4532-1234-5678-9012"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "4532-1234-5678-9012" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_email_and_phone_in_same_string(self, audit_logger):
        text = "Contact: user@example.com, Phone: 555-123-4567"
        result = audit_logger._mask_pii_string(text)
        assert "user@example.com" not in result
        assert "555-123-4567" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masks_all_pii_types_combined(self, audit_logger):
        text = (
            "SSN: 123-45-6789, Card: 4532-1234-5678-9012, "
            "Account: 12345678, Email: test@bank.com, Phone: 555-867-5309"
        )
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "4532-1234-5678-9012" not in result
        assert "12345678" not in result
        assert "test@bank.com" not in result
        assert "555-867-5309" not in result


class TestMaskPiiStringEdgeCases:
    """Edge cases: empty string, None input, unicode."""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_empty_string_returns_empty(self, audit_logger):
        result = audit_logger._mask_pii_string("")
        assert result == ""

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_none_input_returns_none(self, audit_logger):
        """None input should be handled gracefully (currently returns None via falsy check)."""
        result = audit_logger._mask_pii_string(None)
        assert result is None

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_string_without_pii_unchanged(self, audit_logger):
        text = "Normal transaction completed successfully"
        result = audit_logger._mask_pii_string(text)
        assert result == text

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_unicode_surrounding_pii(self, audit_logger):
        text = "Código SSN: 123-45-6789 — confirmação"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_pii_only_string(self, audit_logger):
        """String containing only PII should be fully masked."""
        text = "123-45-6789"
        result = audit_logger._mask_pii_string(text)
        assert "123-45-6789" not in result
        assert "6789" in result

    @pytest.mark.occ_critical
    @pytest.mark.pii_masking
    def test_masking_preserves_last_4_chars(self, audit_logger):
        """Verify the masking algorithm keeps last 4 characters visible."""
        text = "SSN 123-45-6789 end"
        result = audit_logger._mask_pii_string(text)
        assert "6789" in result
        assert "123-45" not in result
