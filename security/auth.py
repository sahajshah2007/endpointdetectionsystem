import base64
import hashlib
import hmac
from typing import Dict, List, Optional

from security.roles import PERMISSIONS


def _parse_hash(stored: str):
    parts = stored.split("$")
    if len(parts) != 4:
        return None
    algo, iterations, salt_b64, hash_b64 = parts
    if algo != "pbkdf2_sha256":
        return None
    return int(iterations), base64.b64decode(salt_b64), base64.b64decode(hash_b64)


def verify_password(password: str, stored: str) -> bool:
    parsed = _parse_hash(stored)
    if not parsed:
        return False
    iterations, salt, expected = parsed
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(derived, expected)


def authenticate_user(username: str, password: str, users: List[Dict[str, str]]) -> Optional[Dict[str, object]]:
    for user in users:
        if user.get("username") != username:
            continue
        if verify_password(password, user.get("password_hash", "")):
            role = user.get("role")
            return {
                "username": username,
                "role": role,
                "permissions": PERMISSIONS.get(role, set()),
            }
    return None
