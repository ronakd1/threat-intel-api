from pwdlib import PasswordHash
from fastapi import HTTPException
import jwt
from datetime import datetime, timedelta, timezone
from config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES

password_hash = PasswordHash.recommended()

def hash_password(password: str):
    return password_hash.hash(password)

def verify_password(plain_password: str, hashed_password: str):
    return password_hash.verify(plain_password, hashed_password)

def create_access_token(user_id: int):
    exp_time = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    jwt_json = {"sub": str(user_id), "exp": exp_time}

    token = jwt.encode(jwt_json, SECRET_KEY, ALGORITHM)

    return token

def decode_access_token(token: str):
    try:
        decoded_token = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail= "expired token")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail= "invalid token")
    
    return decoded_token

def get_user_id_from_token(token: str):
    decoded_token = decode_access_token(token)
    try:
        user_id = int(decoded_token["sub"])
    except (TypeError, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="invalid token payload")

    return user_id