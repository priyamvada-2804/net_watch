import requests
import keyring


class NetWatchClient:
    """
    Communicates with the central NetWatch server
    and securely stores the device authentication token.
    """

    SERVICE_NAME = "NetWatch"

    def __init__(self, server_url, device_name=None, device_token=None):

        self.server_url = server_url.rstrip("/")
        self.device_name = device_name
        self.device_token = device_token

        self.session = requests.Session()

    def save_token(self):

        if not self.device_name or not self.device_token:
            raise RuntimeError("Device name or token is missing.")

        keyring.set_password(
            self.SERVICE_NAME,
            self.device_name,
            self.device_token
        )

    def load_token(self):

        if not self.device_name:
            raise RuntimeError("Device name is missing.")

        self.device_token = keyring.get_password(
            self.SERVICE_NAME,
            self.device_name
        )

        if not self.device_token:
            raise RuntimeError("No saved device token found.")

        return self.device_token

    def register(self, device_name, enrollment_secret):

        url = f"{self.server_url}/api/agent/register"

        headers = {
            "X-NetWatch-Enrollment-Secret": enrollment_secret
        }

        payload = {
            "device_name": device_name
        }

        try:

            response = self.session.post(
                url,
                json=payload,
                headers=headers,
                timeout=15
            )

            response.raise_for_status()

            data = response.json()

            device = data["device"]

            self.device_name = device["device_name"]
            self.device_token = device["device_token"]

            self.save_token()

            return data

        except requests.RequestException as error:

            raise RuntimeError(
                f"Device registration failed: {error}"
            ) from error

        except (KeyError, ValueError) as error:

            raise RuntimeError(
                "Invalid registration response from server."
            ) from error

    def authenticate(self):

        if not self.device_token:
            self.load_token()

        url = f"{self.server_url}/api/agent/me"

        headers = {
            "Authorization": f"Bearer {self.device_token}"
        }

        try:

            response = self.session.get(
                url,
                headers=headers,
                timeout=15
            )

            response.raise_for_status()

            return response.json()

        except requests.RequestException as error:

            raise RuntimeError(
                f"Device authentication failed: {error}"
            ) from error

    def submit_connections(self, connections):

        if not self.device_token:
            self.load_token()

        url = f"{self.server_url}/api/agent/connections"

        headers = {
            "Authorization": f"Bearer {self.device_token}"
        }

        payload = {
            "connections": connections
        }

        try:

            response = self.session.post(
                url,
                json=payload,
                headers=headers,
                timeout=30
            )

            response.raise_for_status()

            return response.json()

        except requests.RequestException as error:

            raise RuntimeError(
                f"Connection submission failed: {error}"
            ) from error