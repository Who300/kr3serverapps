import os

from fastapi import Depends, FastAPI
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from db import fake_users_db
from models import User, UserInDB
from security import auth_user, get_password_hash, verify_basic_credentials

MODE = os.getenv("MODE", "DEV").upper()
OPENAPI_URL = "/openapi.json" if MODE == "DEV" else None

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=OPENAPI_URL)
docs_security = HTTPBasic()


@app.post("/register")
async def register(user: User):
    if user.username in fake_users_db:
        return {"error": "User already exists"}

    user_in_db = UserInDB(
        username=user.username,
        hashed_password=get_password_hash(user.password),
    )
    fake_users_db[user.username] = user_in_db.model_dump()
    return {"message": f"User {user.username} registered successfully"}


@app.get("/login")
async def login(current_user: UserInDB = Depends(auth_user)):
    return {
        "message": f"Welcome, {current_user.username}!",
        "secret_message": "You got my secret, welcome",
    }


if MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    async def custom_docs(
        credentials: HTTPBasicCredentials = Depends(docs_security),
    ) -> HTMLResponse:
        verify_basic_credentials(
            credentials,
            expected_username=os.getenv("DOCS_USER", "admin"),
            expected_password=os.getenv("DOCS_PASSWORD", "admin"),
        )
        return get_swagger_ui_html(openapi_url=OPENAPI_URL, title="docs")
