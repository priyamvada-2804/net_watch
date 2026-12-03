
import os
import json
import subprocess
import time
from threading import Lock


# Reuse signature results for five minutes.
CACHE_TTL_SECONDS = 300

_signature_cache = {}
_cache_lock = Lock()


def verify_executable_signature(executable_path):
    """
    Check a Windows executable's digital signature.

    Cached results are reused for five minutes.
    A valid signature does not guarantee that a connection is safe.
    """

    if not executable_path or not os.path.isfile(executable_path):
        return {
            "verified": False,
            "status": "FILE_NOT_FOUND",
            "signer": None,
        }

    cache_key = os.path.normcase(os.path.abspath(executable_path))
    now = time.monotonic()

    with _cache_lock:
        cached = _signature_cache.get(cache_key)

        if cached and now - cached["timestamp"] < CACHE_TTL_SECONDS:
            return cached["result"].copy()

    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                (
                    "$sig = Get-AuthenticodeSignature "
                    "-LiteralPath $env:NETWATCH_EXE; "
                    "[PSCustomObject]@{"
                    "Status = [string]$sig.Status; "
                    "Signer = [string]$sig.SignerCertificate.Subject"
                    "} | ConvertTo-Json -Compress"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            env={**os.environ, "NETWATCH_EXE": executable_path},
            check=False,
        )

        if result.returncode != 0 or not result.stdout.strip():
            verification = {
                "verified": False,
                "status": "VERIFICATION_ERROR",
                "signer": None,
            }
        else:
            data = json.loads(result.stdout)
            status = data.get("Status", "UNKNOWN")

            verification = {
                "verified": status == "Valid",
                "status": status,
                "signer": data.get("Signer") or None,
            }

    except (OSError, subprocess.TimeoutExpired, ValueError):
        verification = {
            "verified": False,
            "status": "VERIFICATION_ERROR",
            "signer": None,
        }

    with _cache_lock:
        _signature_cache[cache_key] = {
            "timestamp": time.monotonic(),
            "result": verification.copy(),
        }

    return verification
