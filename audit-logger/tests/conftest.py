"""
Shared fixtures for audit-logger test suite.
Provides mock log_store and encryption_key for AuditLogger instantiation.
"""

import pytest
from unittest.mock import MagicMock

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from audit_logger import AuditLogger


@pytest.fixture
def mock_log_store():
    """Mock log_store that records all writes for assertion."""
    store = MagicMock()
    store.write = MagicMock(return_value=None)
    return store


@pytest.fixture
def encryption_key():
    """Fixed encryption key for deterministic pseudonymization in tests."""
    return "test-encryption-key-occ-2024"


@pytest.fixture
def audit_logger(mock_log_store, encryption_key):
    """Fully configured AuditLogger instance with mocked dependencies."""
    return AuditLogger(log_store=mock_log_store, encryption_key=encryption_key)
