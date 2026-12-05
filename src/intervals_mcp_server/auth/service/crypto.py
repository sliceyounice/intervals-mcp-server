"""
Encryption of the Intervals.icu credentials stored in grants.
"""

import logging

from cryptography.fernet import Fernet, InvalidToken  # pylint: disable=import-error

logger = logging.getLogger("intervals_icu_mcp_server")


class SecretCipher:
    """Fernet encryption with a key from ``TOKEN_ENCRYPTION_KEY``."""

    def __init__(self, key: str) -> None:
        self._fernet = Fernet(key.encode())

    def encrypt(self, value: str) -> bytes:
        """Encrypt a string."""
        return self._fernet.encrypt(value.encode())

    def decrypt(self, value: bytes) -> str | None:
        """Decrypt a value, or return None if it wasn't encrypted with this key."""
        try:
            return self._fernet.decrypt(value).decode()
        except InvalidToken:
            logger.error(
                "Could not decrypt a stored credential (was TOKEN_ENCRYPTION_KEY changed?)."
            )
            return None
