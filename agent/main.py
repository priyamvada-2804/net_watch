import time
import platform
import logging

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
# AGENT
# =========================================================

def run_agent():

    logger.info("Starting NetWatch monitoring agent.")

    client = NetWatchClient(
        SERVER_URL,
        device_name=DEVICE_NAME
    )

    client.load_token()

    try:

        identity = client.authenticate()

    except RuntimeError as error:

        logger.critical(
            "Device authentication failed: %s",
            error
        )

        return

    logger.info(
        "Authenticated device: %s",
        identity.get("device", {}).get("device_name")
    )

    logger.info("Continuous monitoring started.")

    retry_interval = COLLECTION_INTERVAL

    while True:

        try:

            connections = collect_connections()

            logger.info(
                "Collected %s network connections.",
                len(connections)
            )

            result = client.submit_connections(
                connections
            )

            logger.info(
                "Submitted %s connections; server stored %s.",
                result.get("received_connections", 0),
                result.get("stored_connections", 0)
            )

            retry_interval = COLLECTION_INTERVAL

            time.sleep(COLLECTION_INTERVAL)

        except RuntimeError as error:

            error_message = str(error)

            if "401" in error_message or "403" in error_message:

                logger.critical(
                    "Device authentication rejected. "
                    "Stopping agent."
                )

                break

            logger.error(
                "Monitoring cycle failed: %s",
                error
            )

            logger.warning(
                "Retrying in %s seconds.",
                retry_interval
            )

            time.sleep(retry_interval)

            retry_interval = min(
                retry_interval * 2,
                MAX_RETRY_INTERVAL
            )

        except Exception:

            logger.exception(
                "Unexpected monitoring error."
            )

            time.sleep(retry_interval)

            retry_interval = min(
                retry_interval * 2,
                MAX_RETRY_INTERVAL
            )


# =========================================================
# ENTRY POINT
# =========================================================

if __name__ == "__main__":

    try:

        run_agent()

    except KeyboardInterrupt:

        logger.info("NetWatch agent stopped by user.")