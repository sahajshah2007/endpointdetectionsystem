import json
from typing import Any, Dict

from cryptography.fernet import Fernet


class FernetCipher:
    def __init__(self, key: bytes) -> None:
        self._fernet = Fernet(key)

    def encrypt_dict(self, data: Dict[str, Any]) -> str:
        payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
        token = self._fernet.encrypt(payload)
        return token.decode("utf-8")

    def decrypt_dict(self, token: str) -> Dict[str, Any]:
        payload = self._fernet.decrypt(token.encode("utf-8"))
        return json.loads(payload.decode("utf-8"))
