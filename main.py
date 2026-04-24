import re
import os
import secrets
import httpx
import shutil

from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, field_validator
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from jose import jwt, JWTError
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from datetime import datetime, timedelta, timezone
from typing import Optional
from twilio.rest import Client as TwilioClient

from database import engine, get_db, Base
import models

# ── Auto-create DB tables ──────────────────────────────────────────────────────
Base.metadata.create_all(bind=engine)

# ── Create uploads folder if not exists ───────────────────────────────────────
os.makedirs("uploads", exist_ok=True)

# ── App ────────────────────────────────────────────────────────────────────────
app = FastAPI(title="AI Bridge API")

app.mount("/uploads", StaticFiles(directory="uploads"), name="uploads")

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ✅ CORS: restrict to ALLOWED_ORIGIN env var in production; wildcard only in dev
_cors_origins = os.getenv("ALLOWED_ORIGIN", "*")
_origins_list = [o.strip() for o in _cors_origins.split(",")] if _cors_origins != "*" else ["*"]
app.add_middleware(CORSMiddleware, allow_origins=_origins_list, allow_methods=["*"], allow_headers=["*"])

# ── Config ─────────────────────────────────────────────────────────────────────
pwd               = CryptContext(schemes=["bcrypt"], deprecated="auto")
SECRET_KEY        = os.getenv("SECRET_KEY", "change-this-in-production")         # ✅ env var
REFRESH_SECRET    = os.getenv("REFRESH_SECRET", "change-this-refresh-secret")    # ✅ env var
ALGORITHM         = "HS256"
ACCESS_TOKEN_TTL  = timedelta(minutes=15)   # ✅ SECURITY #1 — short-lived access token
REFRESH_TOKEN_TTL = timedelta(days=7)       # ✅ SECURITY #1 — long-lived refresh token
AI_URL            = os.getenv("AI_URL", "https://your-ai-model-endpoint/predict") # ✅ env var
AI_KEY            = os.getenv("AI_KEY", "")                                       # ✅ env var

# ✅ SECURITY #2 — In-memory token blacklist (use Redis in production)
token_blacklist: set[str] = set()

# ✅ SECURITY #3 — In-memory failed login tracker: {identifier: (attempts, lockout_until)}
failed_logins: dict[str, tuple[int, datetime | None]] = {}
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION    = timedelta(minutes=15)

# Twilio — loaded from environment variables
TWILIO_SID   = os.getenv("TWILIO_SID", "")
TWILIO_TOKEN = os.getenv("TWILIO_TOKEN", "")
TWILIO_FROM  = os.getenv("TWILIO_FROM", "")

# ── Egyptian provinces ─────────────────────────────────────────────────────────
PROVINCES = [
    "القاهرة", "الجيزة", "الإسكندرية", "الدقهلية", "البحر الأحمر",
    "البحيرة", "الفيوم", "الغربية", "الإسماعيلية", "المنوفية",
    "المنيا", "القليوبية", "الوادي الجديد", "السويس", "أسوان",
    "أسيوط", "بني سويف", "بورسعيد", "دمياط", "جنوب سيناء",
    "كفر الشيخ", "مطروح", "الأقصر", "قنا", "شمال سيناء",
    "الشرقية", "سوهاج"
]

# ── Validators ─────────────────────────────────────────────────────────────────
def validate_password(value: str) -> str:
    pattern = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&]).{8,}$")
    if not pattern.match(value):
        raise ValueError("Password must be 8+ chars with uppercase, lowercase, digit, and special character.")
    return value

def validate_phone(value: str) -> str:
    pattern = re.compile(r"^\+201[0125]\d{8}$")
    if not pattern.match(value):
        raise ValueError("Phone must be a valid Egyptian number e.g. +201012345678")
    return value

# ── Schemas ────────────────────────────────────────────────────────────────────
class LoginSchema(BaseModel):
    identifier: str
    password: str

class OTPVerifySchema(BaseModel):
    phone: str
    code: str

class RefreshSchema(BaseModel):             # ✅ SECURITY #1
    refresh_token: str

class UpdateSchema(BaseModel):
    email: Optional[EmailStr] = None
    password: Optional[str]   = None
    city: Optional[str]       = None
    province: Optional[str]   = None

    @field_validator("password")
    @classmethod
    def check_password(cls, v):
        if v:
            return validate_password(v)
        return v

    @field_validator("province")
    @classmethod
    def check_province(cls, v):
        if v and v not in PROVINCES:
            raise ValueError("Invalid province.")
        return v

class AISchema(BaseModel):
    prompt: str


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  SECURITY FEATURE #1 — Refresh Token System                                ║
# ║  Access token: 15 min  |  Refresh token: 7 days  |  Separate secret key   ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def create_access_token(username: str) -> str:
    expire = datetime.now(timezone.utc) + ACCESS_TOKEN_TTL
    return jwt.encode(
        {"sub": username, "exp": expire, "type": "access"},
        SECRET_KEY, algorithm=ALGORITHM
    )

def create_refresh_token(username: str) -> str:
    expire = datetime.now(timezone.utc) + REFRESH_TOKEN_TTL
    return jwt.encode(
        {"sub": username, "exp": expire, "type": "refresh"},
        REFRESH_SECRET, algorithm=ALGORITHM        # ← different secret
    )

def get_current_user(request: Request, db: Session = Depends(get_db)) -> models.User:
    token = request.headers.get("Authorization", "").replace("Bearer ", "")

    # ✅ SECURITY #2 — Reject blacklisted tokens
    if token in token_blacklist:
        raise HTTPException(status_code=401, detail="Token has been revoked. Please log in again.")

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if payload.get("type") != "access":
            raise JWTError("Wrong token type.")
        username = payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token.")

    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")
    return user


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  SECURITY FEATURE #3 — Brute-Force Account Lockout                         ║
# ║  5 failed attempts → 15-minute lockout per identifier (email/phone)        ║
# ╚══════════════════════════════════════════════════════════════════════════════╝

def check_lockout(identifier: str):
    """Raise 429 if this identifier is currently locked out."""
    record = failed_logins.get(identifier)
    if not record:
        return
    attempts, locked_until = record
    if locked_until and datetime.now(timezone.utc) < locked_until:
        remaining = int((locked_until - datetime.now(timezone.utc)).total_seconds() / 60) + 1
        raise HTTPException(
            status_code=429,
            detail=f"Account locked due to too many failed attempts. Try again in {remaining} minute(s)."
        )
    # Fix: lockout has expired — reset counter so user gets a fresh 5 attempts
    if locked_until and datetime.now(timezone.utc) >= locked_until:
        failed_logins.pop(identifier, None)

def record_failed_login(identifier: str):
    """Increment failure counter; lock after MAX_FAILED_ATTEMPTS."""
    record = failed_logins.get(identifier, (0, None))
    attempts = record[0] + 1
    locked_until = None
    if attempts >= MAX_FAILED_ATTEMPTS:
        locked_until = datetime.now(timezone.utc) + LOCKOUT_DURATION
    failed_logins[identifier] = (attempts, locked_until)

def clear_failed_logins(identifier: str):
    """Reset counter on successful login."""
    failed_logins.pop(identifier, None)


# ── OTP Helpers ────────────────────────────────────────────────────────────────
def generate_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000}"   # Fix: cryptographically secure RNG

def send_otp_sms(phone: str, code: str):
    client = TwilioClient(TWILIO_SID, TWILIO_TOKEN)
    client.messages.create(
        body=f"Your verification code is: {code}",
        from_=TWILIO_FROM,
        to=phone
    )

def save_otp(phone: str, code: str, db: Session):
    db.query(models.OTP).filter(models.OTP.identifier == phone).delete()
    otp = models.OTP(
        identifier=phone,
        code=code,
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5)   # Fix: consistent aware UTC
    )
    db.add(otp)
    db.commit()


# ── Register ───────────────────────────────────────────────────────────────────
@app.post("/register", status_code=201)
@limiter.limit("5/minute")
async def register(
    request: Request,
    full_name: str  = Form(...),
    username: str   = Form(...),
    email: str      = Form(...),
    password: str   = Form(...),
    phone: str      = Form(...),
    city: str       = Form(...),
    province: str   = Form(...),
    photo: Optional[UploadFile] = File(None),
    db: Session     = Depends(get_db)
):
    try:
        validate_password(password)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    try:
        validate_phone(phone)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))

    if province not in PROVINCES:
        raise HTTPException(status_code=422, detail="Invalid province.")

    if db.query(models.User).filter(models.User.username == username).first():
        raise HTTPException(status_code=400, detail="Username is already taken.")
    if db.query(models.User).filter(models.User.email == email).first():
        raise HTTPException(status_code=400, detail="Email is already registered.")
    if db.query(models.User).filter(models.User.phone == phone).first():
        raise HTTPException(status_code=400, detail="Phone number is already registered.")

    photo_path = None
    MAX_PHOTO_SIZE = 5 * 1024 * 1024  # Fix: 5 MB cap
    if photo:
        allowed = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}
        if photo.content_type not in allowed:
            raise HTTPException(status_code=422, detail="Photo must be JPG, PNG, or WEBP.")
        photo_bytes = await photo.read()
        if len(photo_bytes) > MAX_PHOTO_SIZE:
            raise HTTPException(status_code=413, detail="Photo must be 5 MB or smaller.")
        ext = allowed[photo.content_type]          # derive ext from content_type, not filename
        filename = f"{username}.{ext}"
        save_path = f"uploads/{filename}"
        with open(save_path, "wb") as f:
            f.write(photo_bytes)
        photo_path = save_path

    new_user = models.User(
        full_name  = full_name,
        username   = username,
        email      = email,
        password   = pwd.hash(password),
        phone      = phone,
        city       = city,
        province   = province,
        photo_path = photo_path
    )
    db.add(new_user)
    db.commit()
    return {"message": "Account created successfully."}


# ── Login ──────────────────────────────────────────────────────────────────────
@app.post("/login")
@limiter.limit("10/minute")
async def login(request: Request, body: LoginSchema, db: Session = Depends(get_db)):

    # ✅ SECURITY #3 — Check lockout before even hitting the DB
    check_lockout(body.identifier)

    user = (
        db.query(models.User).filter(models.User.email == body.identifier).first()
        or
        db.query(models.User).filter(models.User.phone == body.identifier).first()
    )

    if not user or not pwd.verify(body.password, user.password):
        # ✅ SECURITY #3 — Record failure
        record_failed_login(body.identifier)
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    # ✅ SECURITY #3 — Clear counter on success
    clear_failed_logins(body.identifier)

    code = generate_otp()
    save_otp(user.phone, code, db)
    send_otp_sms(user.phone, code)

    return {"message": f"OTP sent to {user.phone}. Valid for 5 minutes."}


# ── Verify OTP ─────────────────────────────────────────────────────────────────
@app.post("/verify-otp")
@limiter.limit("10/minute")
async def verify_otp(request: Request, body: OTPVerifySchema, db: Session = Depends(get_db)):
    otp = (
        db.query(models.OTP)
        .filter(
            models.OTP.identifier == body.phone,
            models.OTP.code       == body.code,
            models.OTP.is_used    == False
        )
        .first()
    )

    if not otp:
        raise HTTPException(status_code=400, detail="Invalid OTP code.")

    if datetime.now(timezone.utc) > otp.expires_at:
        raise HTTPException(status_code=400, detail="OTP has expired.")

    otp.is_used = True
    db.commit()

    user = db.query(models.User).filter(models.User.phone == body.phone).first()
    if not user:                                               # Fix: guard against orphan OTP
        raise HTTPException(status_code=404, detail="User not found.")

    # ✅ SECURITY #1 — Return both access + refresh tokens
    return {
        "access_token":  create_access_token(user.username),
        "refresh_token": create_refresh_token(user.username),
        "token_type":    "bearer",
        "expires_in":    int(ACCESS_TOKEN_TTL.total_seconds())
    }


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  NEW ENDPOINT — POST /auth/refresh                                         ║
# ║  Use the refresh_token to get a new access_token without re-login          ║
# ╚══════════════════════════════════════════════════════════════════════════════╝
@app.post("/auth/refresh")
@limiter.limit("20/minute")
async def refresh_access_token(request: Request, body: RefreshSchema, db: Session = Depends(get_db)):
    # ✅ SECURITY #2 — Reject blacklisted refresh tokens too
    if body.refresh_token in token_blacklist:
        raise HTTPException(status_code=401, detail="Refresh token has been revoked.")

    try:
        payload = jwt.decode(body.refresh_token, REFRESH_SECRET, algorithms=[ALGORITHM])
        if payload.get("type") != "refresh":
            raise JWTError("Wrong token type.")
        username = payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token.")

    user = db.query(models.User).filter(models.User.username == username).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")

    return {
        "access_token": create_access_token(user.username),
        "token_type":   "bearer",
        "expires_in":   int(ACCESS_TOKEN_TTL.total_seconds())
    }


# ╔══════════════════════════════════════════════════════════════════════════════╗
# ║  NEW ENDPOINT — POST /auth/logout                                          ║
# ║  Blacklists the current access token so it can never be reused             ║
# ╚══════════════════════════════════════════════════════════════════════════════╝
class LogoutSchema(BaseModel):
    refresh_token: Optional[str] = None   # Fix: optionally revoke refresh token on logout too

@app.post("/auth/logout", status_code=200)
@limiter.limit("10/minute")
async def logout(
    request: Request,
    body: LogoutSchema = LogoutSchema(),
    current_user: models.User = Depends(get_current_user)
):
    # ✅ SECURITY #2 — Blacklist access token
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    token_blacklist.add(token)
    # Fix: also blacklist refresh token if provided
    if body.refresh_token:
        token_blacklist.add(body.refresh_token)
    return {"message": "Logged out successfully. Token(s) have been revoked."}


# ── Users CRUD ─────────────────────────────────────────────────────────────────
@app.get("/users")
@limiter.limit("30/minute")
async def get_all_users(request: Request, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin:
        raise HTTPException(status_code=403, detail="Admins only.")
    users = db.query(models.User).all()
    return [{"id": u.id, "username": u.username, "email": u.email, "phone": u.phone} for u in users]


@app.get("/users/{user_id}")
@limiter.limit("30/minute")
async def get_user(request: Request, user_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Access denied.")
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return {
        "id": user.id, "full_name": user.full_name, "username": user.username,
        "email": user.email, "phone": user.phone, "city": user.city,
        "province": user.province, "photo": user.photo_path
    }


@app.patch("/users/{user_id}")
@limiter.limit("10/minute")
async def modify_user(request: Request, user_id: int, body: UpdateSchema, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Access denied.")
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    if body.email:
        user.email = body.email
    if body.password:
        user.password = pwd.hash(body.password)
    if body.city:
        user.city = body.city
    if body.province:
        user.province = body.province
    db.commit()
    return {"message": "User updated."}


@app.delete("/users/{user_id}", status_code=204)
@limiter.limit("10/minute")
async def delete_user(request: Request, user_id: int, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if not current_user.is_admin and current_user.id != user_id:
        raise HTTPException(status_code=403, detail="Access denied.")
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    db.delete(user)
    db.commit()


# ── AI Endpoint ────────────────────────────────────────────────────────────────
@app.post("/ai/predict")
@limiter.limit("20/minute")
async def predict(request: Request, body: AISchema, current_user: models.User = Depends(get_current_user)):
    if not body.prompt.strip():
        raise HTTPException(status_code=400, detail="Prompt cannot be empty.")
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            res = await client.post(AI_URL, json={"prompt": body.prompt}, headers={"Authorization": f"Bearer {AI_KEY}"})
            res.raise_for_status()
            return {"response": res.json().get("output", "")}
    except httpx.TimeoutException:
        raise HTTPException(status_code=504, detail="AI model timed out.")
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"AI model error: {str(e)}")


# ── Health ─────────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok"}


# ── List provinces ─────────────────────────────────────────────────────────────
@app.get("/provinces")
def get_provinces():
    return {"provinces": PROVINCES}
