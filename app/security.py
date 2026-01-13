from __future__ import annotations

import os
import time
import uuid
import hmac
import hashlib
from typing import Any, Dict, Optional, Tuple, List

import jwt
from fastapi import HTTPException, Header


def _now() -> int:
    return int(time.time())


def new_id() -> str:
    return uuid.uuid4().hex


def _env(name: str, default: str = "") -> str:
    return (os.getenv(name, default) or "").strip()


def _env_int(name: str, default: int) -> int:
    v = _env(name, str(default))
    try:
        return int(v)
    except Exception:
        return default


def jwt_settings() -> Tuple[str, str, int]:
    secret = _env("JWT_SECRET", "")
    algo = _env("JWT_ALGORITHM", "HS256")
    expires = _env_int("JWT_EXPIRES_IN", 3600)
    return secret, algo, expires


def admin_settings() -> Tuple[str, List[str]]:
    key = _env("ADMIN_API_KEY", "")
    emails = [e.strip().lower() for e in _env("ADMIN_EMAILS", "").split(",") if e.strip()]
    return key, emails


def pbkdf2_hash(password: str, salt_hex: str, iters: int) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iters)
    return dk.hex()


def hash_password(password: str) -> Tuple[str, str]:
    iters = _env_int("PBKDF2_ITERS", 600000)
    salt = os.urandom(16).hex()
    return salt, pbkdf2_hash(password, salt, iters)


def verify_password(password: str, salt_hex: str, pw_hash_hex: str) -> bool:
    iters = _env_int("PBKDF2_ITERS", 600000)
    chk = pbkdf2_hash(password, salt_hex, iters)
    return hmac.compare_digest(chk, pw_hash_hex)


def encode_token(payload: Dict[str, Any]) -> str:
    secret, algo, expires = jwt_settings()
    if not secret:
        raise HTTPException(status_code=500, detail="JWT_SECRET ausente no servidor.")
    now = _now()
    full = dict(payload)
    full.setdefault("iat", now)
    full.setdefault("exp", now + expires)
    return jwt.encode(full, secret, algorithm=algo)


def decode_token(token: str) -> Dict[str, Any]:
    secret, algo, _ = jwt_settings()
    if not secret:
        raise HTTPException(status_code=500, detail="JWT_SECRET ausente no servidor.")
    try:
        return jwt.decode(token, secret, algorithms=[algo])
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expirado.")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token inválido.")


def require_admin_key(x_admin_key: Optional[str]) -> None:
    admin_key, _emails = admin_settings()
    if not admin_key:
        raise HTTPException(status_code=403, detail="Admin desabilitado (ADMIN_API_KEY ausente).")
    if not x_admin_key or not hmac.compare_digest(x_admin_key.strip(), admin_key):
        raise HTTPException(status_code=403, detail="Admin key inválida.")


def parse_bearer(auth: Optional[str]) -> str:
    if not auth:
        raise HTTPException(status_code=401, detail="Authorization ausente.")
    parts = auth.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authorization inválido.")
    return parts[1]


def get_current_user_claims(authorization: Optional[str]) -> Dict[str, Any]:
    token = parse_bearer(authorization)
    return decode_token(token)
