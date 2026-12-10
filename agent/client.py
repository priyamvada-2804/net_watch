import ipaddress
import uuid

from urllib.parse import urlsplit

import requests
import keyring


class NetWatchClient:

    SERVICE_NAME = "NetWatch"

    REGISTRATION_TIMEOUT = 15
    AUTHENTICATION_TIMEOUT = 15
    SUBMISSION_TIMEOUT = 30

    # =====================================================
    # INITIALIZATION
    # =====================================================

    def __init__(
        self,
        server_url,
        device_name=None,
        device_token=None
    ):

        if not isinstance(server_url, str) or not server_url.strip():

            raise ValueError("Server URL must be a valid URL.")

        self.server_url = server_url.strip().rstrip("/")

        self.device_name = device_name
        self.device_token = device_token

        self._validate_server_url()

        self.session = requests.Session()

    # =====================================================
    # SERVER URL VALIDATION
    # =====================================================

    def _validate_server_url(self):

        try:

            parsed = urlsplit(self.server_url)

            if parsed.scheme not in ("http", "https"):
                raise ValueError("Server URL must use HTTP or HTTPS.")

            if not parsed.hostname:
                raise ValueError("Server URL must contain a hostname.")

            if any(character.isspace() for character in self.server_url):
                raise ValueError("Server URL cannot contain whitespace.")

            if parsed.username or parsed.password:
                raise ValueError("Server URL cannot contain credentials.")

            if parsed.path not in ("", "/"):
                raise ValueError("Server URL cannot contain a path.")

            if parsed.query or parsed.fragment:
                raise ValueError(
                    "Server URL cannot contain a query or fragment."
                )

            port = parsed.port

            if port is not None and not (1 <= port <= 65535):
                raise ValueError("Server URL contains an invalid port.")

            if parsed.scheme == "http":

                hostname = parsed.hostname.lower()

                is_loopback = hostname == "localhost"

                if not is_loopback:

                    try:
                        is_loopback = ipaddress.ip_address(
                            hostname
                        ).is_loopback

                    except ValueError:
                        is_loopback = False

                if not is_loopback:
                    raise ValueError(
                        "HTTP is only permitted for localhost. "
                        "Use HTTPS for remote servers."
                    )

        except ValueError as error:

            raise ValueError(
                f"Invalid server URL: {error}"
            ) from error

    # =====================================================
    # SUBMISSION ID GENERATION
    # =====================================================

    @staticmethod
    def generate_submission_id():

        return str(uuid.uuid4())

    # =====================================================
    # SUBMISSION ID VALIDATION
    # =====================================================

    @staticmethod
    def validate_submission_id(submission_id):

        if not isinstance(submission_id, str):
            raise ValueError("Submission ID must be a UUID string.")

        try:
            parsed_id = uuid.UUID(submission_id)

        except (ValueError, AttributeError, TypeError) as error:

            raise ValueError("Invalid submission ID.") from error

        if str(parsed_id) != submission_id.lower():
            raise ValueError("Submission ID must be a valid UUID.")

        return str(parsed_id)

    # =====================================================
    # TOKEN STORAGE
    # =====================================================

    def save_token(self, token=None):

        if token is not None:
            self.device_token = token

        if not self.device_token:
            raise RuntimeError("Device token is missing.")

        if not self.device_name:
            raise RuntimeError(
                "Device name is required to save the token."
            )

        try:

            keyring.set_password(
                self.SERVICE_NAME,
                self.device_name,
                self.device_token
            )

        except Exception as error:

            raise RuntimeError(
                f"Unable to save device token: {error}"
            ) from error

        return True

    # =====================================================
    # TOKEN LOADING
    # =====================================================

    def load_token(self):

        if not self.device_name:
            raise RuntimeError(
                "Device name is required to load the token."
            )

        try:

            token = keyring.get_password(
                self.SERVICE_NAME,
                self.device_name
            )

        except Exception as error:

            raise RuntimeError(
                f"Unable to load device token: {error}"
            ) from error

        if not token:
            raise RuntimeError("No saved device token was found.")

        self.device_token = token

        return token

    # =====================================================
    # JSON RESPONSE DECODING
    # =====================================================

    @staticmethod
    def decode_json(response):

        try:
            data = response.json()

        except (ValueError, requests.exceptions.JSONDecodeError) as error:

            raise RuntimeError(
                "Server returned an invalid JSON response."
            ) from error

        if not isinstance(data, dict):
            raise RuntimeError(
                "Server returned an invalid response format."
            )

        return data

    # =====================================================
    # DEVICE REGISTRATION
    # =====================================================

    def register(
        self,
        device_name,
        enrollment_secret
    ):

        if not isinstance(device_name, str) or not device_name.strip():

            raise RuntimeError("Device name cannot be empty.")

        if len(device_name) > 100:
            raise RuntimeError(
                "Device name cannot exceed 100 characters."
            )

        if not isinstance(enrollment_secret, str) or not enrollment_secret:

            raise RuntimeError("Enrollment secret is required.")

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
                timeout=self.REGISTRATION_TIMEOUT
            )

            response.raise_for_status()

        except requests.RequestException as error:

            raise RuntimeError(
                f"Device registration failed: {error}"
            ) from error

        data = self.decode_json(response)

        device = data.get("device")

        if not isinstance(device, dict):
            raise RuntimeError(
                "Server returned invalid device registration data."
            )

        returned_device_name = device.get("device_name")

        token = device.get("device_token")

        if not isinstance(token, str) or not token.strip():
            raise RuntimeError(
                "Server did not return a valid device token."
            )

        if returned_device_name != device_name:
            raise RuntimeError(
                "Registered device name does not match."
            )

        self.device_name = device_name
        self.device_token = token

        self.save_token()

        return data

    # =====================================================
    # DEVICE AUTHENTICATION
    # =====================================================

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
                timeout=self.AUTHENTICATION_TIMEOUT
            )

            response.raise_for_status()

        except requests.RequestException as error:

            raise RuntimeError(
                f"Device authentication failed: {error}"
            ) from error

        data = self.decode_json(response)

        device = data.get("device")

        if not isinstance(device, dict):
            raise RuntimeError(
                "Server returned invalid authentication data."
            )

        returned_device_name = device.get("device_name")

        if not returned_device_name:
            raise RuntimeError(
                "Server did not return the authenticated device name."
            )

        if self.device_name and returned_device_name != self.device_name:
            raise RuntimeError(
                "Authenticated device name does not match."
            )

        self.device_name = returned_device_name

        return data

    # =====================================================
    # CONNECTION SUBMISSION
    # =====================================================

    def submit_connections(
        self,
        connections,
        submission_id=None
    ):

        """
        Submit a network connection snapshot.

        A new UUID is generated for a new snapshot.

        When retrying the same snapshot, provide the original
        submission_id again.

        This allows the server to identify duplicate submissions.
        """

        if not self.device_token:
            self.load_token()

        if not isinstance(connections, list):
            raise RuntimeError(
                "Connections must be provided as a list."
            )

        # -------------------------------------------------
        # SUBMISSION ID
        # -------------------------------------------------

        if submission_id is None:

            submission_id = self.generate_submission_id()

        else:

            try:

                submission_id = self.validate_submission_id(
                    submission_id
                )

            except ValueError as error:

                raise RuntimeError(
                    "Invalid connection submission ID."
                ) from error

        # -------------------------------------------------
        # REQUEST DETAILS
        # -------------------------------------------------

        url = f"{self.server_url}/api/agent/connections"

        headers = {
            "Authorization": f"Bearer {self.device_token}"
        }

        payload = {
            "connections": connections,
            "submission_id": submission_id
        }

        # -------------------------------------------------
        # SEND REQUEST
        # -------------------------------------------------

        try:

            response = self.session.post(
                url,
                json=payload,
                headers=headers,
                timeout=self.SUBMISSION_TIMEOUT
            )

            response.raise_for_status()

        except requests.RequestException as error:

            raise RuntimeError(
                f"Connection submission failed: {error}"
            ) from error

        # -------------------------------------------------
        # VALIDATE RESPONSE
        # -------------------------------------------------

        data = self.decode_json(response)

        return data

    # =====================================================
    # CLOSE CLIENT
    # =====================================================

    def close(self):

        if self.session:
            self.session.close()

    # =====================================================
    # CONTEXT MANAGER
    # =====================================================

    def __enter__(self):

        return self

    def __exit__(
        self,
        exception_type,
        exception_value,
        traceback
    ):

        self.close()

        return False
