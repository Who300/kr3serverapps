import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from passlib.context import CryptContext

from db import fake_users_db
from models import UserInDB

security = HTTPBasic()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_user(username: str) -> UserInDB | None:
    user_data = fake_users_db.get(username)
    if user_data is None:
        return None
    return UserInDB(**user_data)


def unauthorized_exception() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid credentials",
        headers={"WWW-Authenticate": "Basic"},
    )


def verify_basic_credentials(
    credentials: HTTPBasicCredentials,
    expected_username: str,
    expected_password: str,
) -> None:
    username_ok = secrets.compare_digest(credentials.username, expected_username)
    password_ok = secrets.compare_digest(credentials.password, expected_password)
    if not username_ok or not password_ok:
        raise unauthorized_exception()


def auth_user(credentials: HTTPBasicCredentials = Depends(security)) -> UserInDB:
    user = get_user(credentials.username)
    hashed_password = user.hashed_password if user is not None else get_password_hash(
        "dummy-password"
    )

    username_ok = user is not None and secrets.compare_digest(
        credentials.username, user.username
    )
    password_ok = verify_password(credentials.password, hashed_password)

    if not username_ok or not password_ok:
        raise unauthorized_exception()

    return user
