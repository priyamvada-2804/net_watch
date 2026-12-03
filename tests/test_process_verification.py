
import json
from unittest.mock import patch, Mock

from backend.process_verification import (
    verify_executable_signature,
    _signature_cache,
    _cache_lock,
)

import pytest


@pytest.fixture(autouse=True)
def clear_signature_cache():
    with _cache_lock:
        _signature_cache.clear()


def test_missing_executable_path():
    result = verify_executable_signature(
        r"C:\NetWatch\missing_test.exe"
    )

    assert result["verified"] is False
    assert result["status"] == "FILE_NOT_FOUND"
    assert result["signer"] is None


def test_empty_executable_path():
    result = verify_executable_signature("")

    assert result["verified"] is False
    assert result["status"] == "FILE_NOT_FOUND"
    assert result["signer"] is None


def test_valid_signature():
    fake_result = Mock()
    fake_result.returncode = 0
    fake_result.stdout = json.dumps({
        "Status": "Valid",
        "Signer": "CN=Example Publisher"
    })

    with patch(
        "backend.process_verification.os.path.isfile",
        return_value=True
    ), patch(
        "backend.process_verification.subprocess.run",
        return_value=fake_result
    ):
        result = verify_executable_signature(
            r"C:\NetWatch\example.exe"
        )

    assert result["verified"] is True
    assert result["status"] == "Valid"
    assert result["signer"] == "CN=Example Publisher"


def test_unsigned_executable():
    fake_result = Mock()
    fake_result.returncode = 0
    fake_result.stdout = json.dumps({
        "Status": "NotSigned",
        "Signer": ""
    })

    with patch(
        "backend.process_verification.os.path.isfile",
        return_value=True
    ), patch(
        "backend.process_verification.subprocess.run",
        return_value=fake_result
    ):
        result = verify_executable_signature(
            r"C:\NetWatch\unsigned.exe"
        )

    assert result["verified"] is False
    assert result["status"] == "NotSigned"
    assert result["signer"] is None


def test_verification_command_failure():
    fake_result = Mock()
    fake_result.returncode = 1
    fake_result.stdout = ""

    with patch(
        "backend.process_verification.os.path.isfile",
        return_value=True
    ), patch(
        "backend.process_verification.subprocess.run",
        return_value=fake_result
    ):
        result = verify_executable_signature(
            r"C:\NetWatch\example.exe"
        )

    assert result["verified"] is False
    assert result["status"] == "VERIFICATION_ERROR"
    assert result["signer"] is None


def test_signature_result_is_cached():
    from backend.process_verification import (
        verify_executable_signature,
    )

    fake_result = Mock()
    fake_result.returncode = 0
    fake_result.stdout = json.dumps({
        "Status": "Valid",
        "Signer": "CN=Example Publisher",
    })

    with patch(
        "backend.process_verification.os.path.isfile",
        return_value=True,
    ), patch(
        "backend.process_verification.subprocess.run",
        return_value=fake_result,
    ) as mock_run:
        first = verify_executable_signature(
            r"C:\NetWatch\cache_test.exe"
        )
        second = verify_executable_signature(
            r"C:\NetWatch\cache_test.exe"
        )

    assert first == second
    assert mock_run.call_count == 1