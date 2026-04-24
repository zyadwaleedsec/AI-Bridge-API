from sqlalchemy import Column, Integer, String, Boolean, DateTime
from sqlalchemy.sql import func
from database import Base


class User(Base):
    __tablename__ = "users"

    id         = Column(Integer, primary_key=True, index=True)
    full_name  = Column(String, nullable=False)
    username   = Column(String, unique=True, nullable=False)
    email      = Column(String, unique=True, nullable=False)
    password   = Column(String, nullable=False)
    phone      = Column(String, unique=True, nullable=False)   # +201XXXXXXXXX
    city       = Column(String, nullable=False)
    province   = Column(String, nullable=False)
    photo_path = Column(String, nullable=True)                 # path to uploaded photo
    is_admin   = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class OTP(Base):
    __tablename__ = "otps"

    id         = Column(Integer, primary_key=True, index=True)
    identifier = Column(String, nullable=False)   # phone number
    code       = Column(String, nullable=False)   # 6-digit code
    expires_at = Column(DateTime(timezone=True), nullable=False)
    is_used    = Column(Boolean, default=False)
