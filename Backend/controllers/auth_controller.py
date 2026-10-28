"""Auth controller — Clerk JWKS verification + webhook (plan 3.5)."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from config.database import get_db
from routes.auth_service import get_current_user
from schemas.user import UserRead

router = APIRouter(tags=["auth"])


@router.get("/me", response_model=UserRead)
async def get_me(current_user=Depends(get_current_user)):
    return current_user


@router.post("/webhook/clerk")
async def clerk_webhook(request: Request, db: Session = Depends(get_db)):
    from routes.auth_service import upsert_user_from_webhook

    payload = await request.json()
    event_type = payload.get("type")
    data = payload.get("data", {})

    if event_type == "user.created":
        clerk_id = data.get("id")
        email = data.get("email_addresses", [{}])[0].get("email_address")
        upsert_user_from_webhook(db, clerk_id, email)
        return {"status": "created"}
    elif event_type == "user.deleted":
        clerk_id = data.get("id")
        return {"status": "deleted"}

    return {"status": "ignored"}
