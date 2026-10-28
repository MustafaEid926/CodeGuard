"""Auth service — Clerk JWT verification + get_current_user (plan 3.5, 5)."""

import httpx
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from config.database import get_db
from config.settings import get_settings
from models.user import User
from repos.user_repo import UserRepository

settings = get_settings()
security = HTTPBearer(auto_error=False)


class JWKSClient:
    def __init__(self, jwks_url: str):
        self.jwks_url = jwks_url
        self._jwks = None

    async def get_jwks(self) -> dict:
        if self._jwks is None:
            async with httpx.AsyncClient() as client:
                resp = await client.get(self.jwks_url, timeout=10)
                resp.raise_for_status()
                self._jwks = resp.json()
        return self._jwks

    async def get_signing_key(self, kid: str) -> str:
        jwks = await self.get_jwks()
        for key in jwks.get("keys", []):
            if key.get("kid") == kid:
                return jwt.algorithms.RSAAlgorithm.from_jwk(key)
        raise HTTPException(401, "Signing key not found")


_jwks_client = JWKSClient(settings.CLERK_JWKS_URL)


async def verify_clerk_token(token: str) -> dict:
    try:
        unverified_header = jwt.get_unverified_header(token)
        signing_key = await _jwks_client.get_signing_key(unverified_header.get("kid"))
        claims = jwt.decode(
            token,
            signing_key,
            algorithms=["RS256"],
            audience=settings.CLERK_AUDIENCE,
            issuer=settings.CLERK_ISSUER,
        )
        return claims
    except jwt.PyJWTError as e:
        raise HTTPException(401, f"Invalid token: {e}")


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(security),
    db: Session = Depends(get_db),
) -> User:
    if not credentials:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing authorization header")

    claims = await verify_clerk_token(credentials.credentials)
    clerk_user_id = claims.get("sub")

    repo = UserRepository(db)
    user = repo.get_by_clerk_id(clerk_user_id)
    if not user:
        email = claims.get("email")
        user = repo.upsert(clerk_user_id, email)

    return user


async def upsert_user_from_webhook(db: Session, clerk_user_id: str, email: str | None):
    repo = UserRepository(db)
    repo.upsert(clerk_user_id, email)
