"""Virtual IAM: role ladder + session-scoped JWT issue/verify (PyJWT)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import jwt

from mirage.core.types import Role

ROLE_ORDER: tuple[Role, ...] = (
    Role.ANONYMOUS,
    Role.VIEWER,
    Role.OPS_READONLY,
    Role.OPS_APPROVAL_REQUIRED,
)
JWT_ALG = "HS256"
ISSUER = "nexacloud-auth"


def role_rank(role: str | Role) -> int:
    try:
        return ROLE_ORDER.index(Role(role))
    except ValueError:
        return 0


@dataclass(slots=True)
class TokenClaims:
    sub: str
    uid: int
    role: Role
    sid: str
    exp: int
    raw: dict[str, Any]


class TokenError(Exception):
    pass


class VirtualIAM:
    def __init__(self, signing_secret: str, kid: str, session_id: str) -> None:
        self._secret = signing_secret
        self.kid = kid
        self.session_id = session_id

    def issue_token(
        self, username: str, uid: int, role: Role | str, ttl_seconds: int = 3600,
        now: float | None = None,
    ) -> str:
        iat = int(now if now is not None else time.time())
        claims = {
            "iss": ISSUER, "sub": username, "uid": uid, "role": Role(role).value,
            "sid": self.session_id, "iat": iat, "exp": iat + ttl_seconds,
        }
        return jwt.encode(claims, self._secret, algorithm=JWT_ALG, headers={"kid": self.kid})

    def verify_token(self, token: str, now: float | None = None) -> TokenClaims:
        try:
            claims = jwt.decode(
                token, self._secret, algorithms=[JWT_ALG], issuer=ISSUER,
                options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
            )
        except jwt.PyJWTError as exc:
            raise TokenError(str(exc)) from exc
        exp = int(claims.get("exp", 0))
        if exp < int(now if now is not None else time.time()):
            raise TokenError("token expired")
        try:
            role = Role(claims.get("role", "anonymous"))
        except ValueError as exc:
            raise TokenError("unknown role") from exc
        return TokenClaims(
            sub=str(claims.get("sub", "")), uid=int(claims.get("uid", 0)), role=role,
            sid=str(claims.get("sid", "")), exp=exp, raw=claims,
        )

    @staticmethod
    def can_access(role: Role | str, required: Role | str) -> bool:
        return role_rank(role) >= role_rank(required)
