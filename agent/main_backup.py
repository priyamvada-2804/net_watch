import time
import platform
import logging

from agent.client import NetWatchClient
from agent.monitor import collect_connections


# =========================================================
# CONFIGURATION
# =========================================================

SERVER_URL = "http://127.0.0.1:5000"

DEVICE_NAME = platform.node()

COLLECTION_INTERVAL = 10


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

    # Retrieve previously saved authentication token.
    client.load_token()

    # Verify device authentication.
    identity = client.authenticate()

    logger.info(
        "Authenticated device: %s",
        identity.get("device", {}).get("device_name")
    )

    logger.info("Continuous monitoring started.")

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

        except Exception as error:

            logger.error(
                "Monitoring cycle failed: %s",
                error
            )

        time.sleep(COLLECTION_INTERVAL)


# =========================================================
# ENTRY POINT
# =========================================================

if __name__ == "__main__":

    try:
        run_agent()

    except KeyboardInterrupt:

        logger.info("NetWatch agent stopped by user.")