from flask import Flask, request
from flask_sqlalchemy import SQLAlchemy
from config import DevelopmentConfig, ProductionConfig
from flask_wtf import CSRFProtect
from flask_bcrypt import Bcrypt
from flask_login import LoginManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_qrcode import QRcode
from .errors import register_error_handlers
import logging
from logging.handlers import RotatingFileHandler
import os

db = SQLAlchemy()
csrf = CSRFProtect()
bcrypt = Bcrypt()
login_manager = LoginManager()
limiter = Limiter(get_remote_address, storage_uri="memory://")

def create_app():
    app = Flask(__name__)
    if os.environ.get("FLASK_ENV") == "production":
        app.config.from_object(ProductionConfig)
    else:
        app.config.from_object(DevelopmentConfig)

    db.init_app(app)
    csrf.init_app(app)
    bcrypt.init_app(app)
    login_manager.init_app(app)
    limiter.init_app(app)
    QRcode(app)
    register_error_handlers(app)

    if not os.path.exists('logs'):
        os.mkdir('logs')

    file_handler = RotatingFileHandler(
        'logs/security.log',
        maxBytes=1 * 1024 * 1024,  # 1 MB per filee
        backupCount=5  # keep 5 old files
    )
    formatter = logging.Formatter('%(asctime)s %(levelname)s [%(name)s] %(message)s')
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.INFO)

    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)

    @login_manager.user_loader
    def load_user(user_id):
        from .models import User
        return User.query.get(int(user_id))

    login_manager.login_view = 'main.login'
    login_manager.login_message = 'Please log in to access this page.'
    login_manager.login_message_category = 'warning'

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), camera=(), microphone=()"
        )

        csp = (
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; "
            "style-src 'self' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https://www.google.com/ https://www.gstatic.com/; "
            "frame-src 'self' https://www.google.com/recaptcha/; "
        )
        response.headers.setdefault("Content-Security-Policy", csp)
        # only sending HSTS when using HTTPS
        if request.is_secure:
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains"
            )

        return response

    from .routes import main
    app.register_blueprint(main)


    with app.app_context():
        from .models import User
        db.drop_all()
        db.create_all()

        users = [
            {"username": "user1@email.com", "password": "Userpass!23", "role": "user", "bio": "I'm a basic user"},
            {"username": "mod1@email.com", "password": "Modpass!23", "role": "moderator", "bio": "I'm a moderator"},
            {"username": "admin1@email.com", "password": "Adminpass!23", "role": "admin", "bio": "I'm an administrator"}
        ]

        for data in users:
            user = User(
                username=data["username"],
                role=data["role"],
            )
            user.set_password(data["password"])
            user.set_bio(data["bio"])  # encrypt the seeded bio
            db.session.add(user)

        db.session.commit()

    return app

