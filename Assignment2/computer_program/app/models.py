from . import db, bcrypt
from flask_login import UserMixin
from datetime import datetime, timezone, timedelta
import pyotp, re
from flask import current_app
from cryptography.fernet import Fernet

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    hashed_password = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default='user', nullable=False)
    bio = db.Column(db.Text, nullable=True)
    mfa_secret = db.Column(db.String(32), nullable=True)

    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True), nullable=True)

    # ----------------Password helpers------------------
    def set_password(self, plaintext: str) -> None:
        self.hashed_password = bcrypt.generate_password_hash(plaintext).decode('utf-8')

    def check_password(self, plaintext: str) -> bool:
        return bcrypt.check_password_hash(self.hashed_password, plaintext)

    # ----------------bio helpers--------------------
    def _get_fernet(self) -> Fernet:
        key = current_app.config["BIO_ENC_KEY"]
        if isinstance(key, str):
            key = key.encode()
        return Fernet(key)

    def set_bio(self, plaintext_bio: str | None) -> None:
        if not plaintext_bio:
            self.bio = None
            return
        f = self._get_fernet()
        token = f.encrypt(plaintext_bio.encode("utf-8"))
        self.bio = token.decode("utf-8")

    def get_bio(self) -> str:
        if not self.bio:
            return ""
        f = self._get_fernet()
        try:
            decrypted = f.decrypt(self.bio.encode("utf-8"))
            return decrypted.decode("utf-8")
        except Exception:
            # just in case if decryption fails, fail closed so don't crash the app
            return ""

    # -------- Adaptive Security helpers -----------------
    def is_locked(self) -> bool:
        if not self.locked_until:
            return False
        lu = self.locked_until
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=timezone.utc)
        return lu > datetime.now(timezone.utc)

    def register_failure(self) -> None:
        # increment failure counter, lock for 5 minutes on 5th failure
        self.failed_attempts = int(self.failed_attempts or 0) + 1
        if self.failed_attempts >= 5:
            self.locked_until = datetime.now(timezone.utc) + timedelta(minutes=5)

    def reset_failures(self) -> None:
        self.failed_attempts = 0
        self.locked_until = None

    def unlock_if_expired(self, now=None) -> bool:
        if not self.locked_until:
            return False
        if now is None:
            now = datetime.now(timezone.utc)
        lu = self.locked_until
        if lu.tzinfo is None:
            lu = lu.replace(tzinfo=timezone.utc)
        if lu <= now:
            self.reset_failures()
            return True
        return False

    # ------------ MFA helpers -------------------
    def ensure_mfa_secret(self) -> str:
        if not self.mfa_secret:
            self.mfa_secret = pyotp.random_base32()
        return self.mfa_secret

    def totp_uri(self, issuer: str = "Computer_Program") -> str:
        secret = self.ensure_mfa_secret()
        return pyotp.TOTP(secret, digits=6, interval=30).provisioning_uri(name=self.username, issuer_name=issuer)

    def verify_totp(self, code: str) -> bool:
        if not self.mfa_secret:
            return False
        totp = pyotp.TOTP(self.mfa_secret, digits=6, interval=30)
        candidate = re.sub(r"\D", "", code or "")  # keep only digits
        return bool(totp.verify(candidate, valid_window=1))









