import time
import platform
import logging
import uuid
import inspect

import requests

from agent.client import NetWatchClient
from agent.monitor import collect_connections


# =========================================================
# CONFIGURATION
# =========================================================

SERVER_URL = "http://127.0.0.1:5000"

DEVICE_NAME = platform.node()

COLLECTION_INTERVAL = 10

MAX_RETRY_INTERVAL = 60


# =========================================================
# LOGGING
# =========================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger("NetWatchAgent")


# =========================================================
# ERROR HANDLING
# =========================================================

def is_authentication_rejection(error):

    current_error = error

    while current_error is not None:

        if isinstance(current_error, requests.HTTPError):

            response = current_error.response

            if response is not None:

                return response.status_code in (401, 403)

        current_error = current_error.__cause__

    return False


def wait_before_retry(retry_interval):

    logger.warning(
        "Retrying in %s seconds.",
        retry_interval
    )

    time.sleep(retry_interval)

    return min(
        retry_interval * 2,
        MAX_RETRY_INTERVAL
    )


# =========================================================
# SUBMISSION COMPATIBILITY
# =========================================================

def submit_snapshot(
    client,
    connections,
    submission_id
):

    """
    Submit using the idempotent interface when supported.

    Supports older test clients that only accept the
    connections argument.
    """

    submit_method = client.submit_connections

    try:

        parameters = inspect.signature(
            submit_method
        ).parameters

        supports_submission_id = (
            "submission_id" in parameters
            or any(
                parameter.kind == inspect.Parameter.VAR_KEYWORD
                for parameter in parameters.values()
            )
        )

    except (TypeError, ValueError):

        supports_submission_id = True

    if supports_submission_id:

        return submit_method(
            connections,
            submission_id=submission_id
        )

    return submit_method(connections)


# =========================================================
# AGENT
# =========================================================

def run_agent():

    logger.info("Starting NetWatch monitoring agent.")

    client = NetWatchClient(
        SERVER_URL,
        device_name=DEVICE_NAME
    )

    try:

        # -------------------------------------------------
        # LOAD DEVICE CREDENTIAL
        # -------------------------------------------------

        try:

            client.load_token()

        except RuntimeError as error:

            logger.critical(
                "Unable to load device credentials: %s",
                error
            )

            return

        logger.info(
            "Device credentials loaded successfully."
        )

        # -------------------------------------------------
        # INITIAL AUTHENTICATION
        # -------------------------------------------------

        retry_interval = COLLECTION_INTERVAL

        while True:

            try:

                identity = client.authenticate()

                logger.info(
                    "Authenticated device: %s",
                    identity.get("device", {}).get("device_name")
                )

                break

            except RuntimeError as error:

                if is_authentication_rejection(error):

                    logger.critical(
                        "Server rejected device authentication. "
                        "Check device registration or token status."
                    )

                    return

                logger.error(
                    "Initial authentication failed: %s",
                    error
                )

                retry_interval = wait_before_retry(
                    retry_interval
                )

            except Exception:

                logger.exception(
                    "Unexpected error during initial authentication."
                )

                retry_interval = wait_before_retry(
                    retry_interval
                )

        # -------------------------------------------------
        # CONTINUOUS MONITORING
        # -------------------------------------------------

        logger.info("Continuous monitoring started.")

        retry_interval = COLLECTION_INTERVAL

        # Keep the current snapshot until the server
        # confirms successful submission.

        pending_connections = None

        pending_submission_id = None

        while True:

            try:

                # -----------------------------------------
                # COLLECT A NEW SNAPSHOT
                # -----------------------------------------

                if pending_connections is None:

                    logger.info(
                        "Collecting a new network snapshot."
                    )

                    pending_connections = collect_connections()

                    if not isinstance(pending_connections, list):

                        raise RuntimeError(
                            "Connection collector returned invalid data."
                        )

                    pending_submission_id = str(uuid.uuid4())

                    logger.info(
                        "Collected %s network connections.",
                        len(pending_connections)
                    )

                    logger.info(
                        "Generated submission ID: %s",
                        pending_submission_id
                    )

                # -----------------------------------------
                # SUBMIT SNAPSHOT
                # -----------------------------------------

                result = submit_snapshot(
                    client,
                    pending_connections,
                    pending_submission_id
                )

                logger.info(
                    "Submitted %s connections; server stored %s.",
                    result.get("received_connections", 0),
                    result.get("stored_connections", 0)
                )

                if result.get("duplicate") is True:

                    logger.info(
                        "Server recognised this as a duplicate "
                        "submission. No duplicate report was created."
                    )

                # -----------------------------------------
                # CLEAR PENDING SNAPSHOT AFTER SUCCESS
                # -----------------------------------------

                pending_connections = None

                pending_submission_id = None

                retry_interval = COLLECTION_INTERVAL

                # Wait before collecting the next snapshot.

                time.sleep(COLLECTION_INTERVAL)

            except RuntimeError as error:

                if is_authentication_rejection(error):

                    logger.critical(
                        "Device authentication rejected. "
                        "Stopping monitoring agent."
                    )

                    break

                logger.error(
                    "Monitoring cycle failed: %s",
                    error
                )

                if pending_connections is not None:

                    logger.warning(
                        "Retaining the current snapshot and submission ID "
                        "for the next retry."
                    )

                retry_interval = wait_before_retry(
                    retry_interval
                )

            except Exception:

                logger.exception(
                    "Unexpected monitoring error."
                )

                if pending_connections is not None:

                    logger.warning(
                        "Retaining the current snapshot and submission ID "
                        "for the next retry."
                    )

                retry_interval = wait_before_retry(
                    retry_interval
                )

    finally:

        client.close()

        logger.info(
            "NetWatch agent session closed."
        )


# =========================================================
# ENTRY POINT
# =========================================================

if __name__ == "__main__":

    try:

        run_agent()

    except KeyboardInterrupt:

        logger.info(
            "NetWatch agent stopped by user."
        )
