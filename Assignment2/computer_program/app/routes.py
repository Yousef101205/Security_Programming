from flask import request, render_template, redirect, url_for, session, Blueprint, flash, abort, current_app
from app.forms import LoginForm, LoginFormWithCaptcha, MFACodeForm, RegisterForm, ChangePasswordForm
from app import db, limiter
from app.models import User
from flask_login import login_user, current_user, login_required, logout_user
from datetime import datetime, timezone
import bleach

main = Blueprint('main', __name__)

def _ip():
    return (request.headers.get('X-Forwarded-For') or request.remote_addr or '').split(',')[0].strip()

@main.route('/')
def home():
    return render_template('home.html')

@main.route('/login', methods=['GET', 'POST'])
@limiter.limit('7 per minute', methods=["POST"])
def login():
    ip = _ip()

    if request.method == 'POST':
        username_pre = (request.form.get('username') or '').strip()
        user_pre = User.query.filter_by(username=username_pre).first()
        user_pre_id = user_pre.id if user_pre else None

        if user_pre and user_pre.unlock_if_expired(datetime.now(timezone.utc)):
            db.session.commit()
            current_app.logger.info(f"Lock expired; counters reset user_id={user_pre_id} ip={ip}")

        # if known user is locked, block instantly
        if user_pre and user_pre.is_locked():
            # remaining time
            remaining = user_pre.locked_until
            if remaining and remaining.tzinfo is None:
                remaining = remaining.replace(tzinfo=timezone.utc)
            seconds_left = max(((remaining - datetime.now(timezone.utc)).total_seconds() if remaining else 0), 0)
            mins = int(seconds_left // 60) + (1 if seconds_left % 60 > 0 else 0)
            flash(f"Account locked. Try again in {mins} minute(s).")
            current_app.logger.warning(f"Lockout user_id={user_pre_id} ip={ip}")
            # force captcha while locked
            session['login_preview_user'] = username_pre
            return redirect(url_for('main.login'))

        failures = int(user_pre.failed_attempts) if user_pre else 0
        show_captcha = bool(user_pre and failures >= 3)
        form = LoginFormWithCaptcha() if show_captcha else LoginForm()

        if form.validate_on_submit():
            username = (form.username.data or '').strip()
            password = form.password.data
            user = User.query.filter_by(username=username).first()
            user_id = user.id if user else None

            if user:
                if user.is_locked():
                    flash("Account is locked. Try again later.")
                    current_app.logger.warning(f"Lockout user_id={user_id} ip={ip}")
                    session['login_preview_user'] = username
                    return redirect(url_for('main.login'))

                if user and user.check_password(password):
                    session.clear()
                    session['pending_mfa_user_id'] = user.id
                    user.reset_failures()
                    db.session.commit()
                    if user.mfa_secret:
                        flash('Enter your 6-digit code.')
                        return redirect(url_for('main.mfa_verify'))
                    else:
                        return redirect(url_for('main.mfa_setup'))

                # Wrong password for a real user
                user.register_failure()
                db.session.commit()
                current_app.logger.warning(
                    f"Failed login attempt user_id={user_id} ip={ip} count={user.failed_attempts}")

                if user.is_locked():
                    flash("Account is locked for 5min")
                    session['login_preview_user'] = username
                    return redirect(url_for('main.login'))
                elif int(user.failed_attempts) >= 3:
                    flash("please complete the CAPTCHA to continue")
                    current_app.logger.info(f"CAPTCHA trigger user_id={user_id} ip={ip}")
                    session['login_preview_user'] = username
                    return redirect(url_for('main.login'))
                else:
                    flash("invalid username or password")
                    session['login_preview_user'] = username
                    return redirect(url_for('main.login'))

            # we don't track attempts for Unknown usernames
            flash("invalid username or password")
            session.pop('login_preview_user', None)
            return redirect(url_for('main.login'))

        # validation failed (for example, missing captcha)
        flash("Please correct the errors and try again.")
        # if it's a real user, keep preview to compute CAPTCHA on GET, else clear it
        if user_pre:
            session['login_preview_user'] = username_pre
        else:
            session.pop('login_preview_user', None)
        current_app.logger.warning(f"Validation failed user_id={user_pre_id} ip={ip} errors={form.errors}")
        return redirect(url_for('main.login'))
    # GET
    preview = session.pop('login_preview_user', None)
    user_for_preview = User.query.filter_by(username=preview).first() if preview else None

    # clear expired lock here too (harmless on GET)
    if user_for_preview and user_for_preview.unlock_if_expired(datetime.now(timezone.utc)):
        db.session.commit()

    show_captcha = bool(user_for_preview and user_for_preview.failed_attempts >= 3 and not user_for_preview.is_locked())
    form = LoginFormWithCaptcha() if show_captcha else LoginForm()
    return render_template('login.html', form=form, show_captcha=show_captcha)


@main.route('/mfa_setup', methods=['GET', 'POST'])
@limiter.limit("7 per minute", methods=["POST"])
def mfa_setup():
    ip = _ip()
    user_id = session.get('pending_mfa_user_id')

    if not user_id:
        return redirect(url_for('main.login'))

    user = User.query.get(int(user_id))
    if not user:
        return redirect(url_for('main.login'))

    # ensure secret and build URI
    secret = user.ensure_mfa_secret()
    db.session.commit()
    uri = user.totp_uri(issuer='Computer_Program')

    form = MFACodeForm()
    if form.validate_on_submit():
        if user.verify_totp(form.code.data):
            session.clear()  # regenerate session to prevent fixation
            session.permanent = True
            login_user(user)  # now establish the authenticated session
            user.reset_failures()
            db.session.commit()
            current_app.logger.info(f"MFA enabled + verified user_id={user.id} ip={ip}")
            return redirect(url_for('main.dashboard'))
        else:
            flash('Invalid code. Please try again.')
            current_app.logger.warning(f"Invalid TOTP during setup user_id={user.id} ip={ip}")
            return redirect(url_for('main.mfa_setup'))

    return render_template('mfa_setup.html', secret=secret, uri=uri, form=form)


@main.route('/mfa_verify', methods=['GET', 'POST'])
@limiter.limit("7 per minute", methods=["POST"])
def mfa_verify():
    ip = _ip()
    user_id = session.get('pending_mfa_user_id')

    if not user_id:
        return redirect(url_for('main.login'))

    user = User.query.get(int(user_id))
    if not user:
        return redirect(url_for('main.login'))

    if not user.mfa_secret:
        return redirect(url_for('main.mfa_setup'))

    form = MFACodeForm()
    if form.validate_on_submit():
        if user.verify_totp(form.code.data):
            session.clear()
            session.permanent = True
            login_user(user)
            user.reset_failures()
            db.session.commit()
            current_app.logger.info(f"MFA verified user_id={user.id} ip={ip}")
            return redirect(url_for('main.dashboard'))
        else:
            flash('Invalid code. Please try again.')
            current_app.logger.warning(f"Invalid TOTP during verify user_id={user.id} ip={ip}")
            return redirect(url_for('main.mfa_verify'))

    return render_template('mfa_verify.html', form=form)

@main.route('/dashboard')
@login_required
def dashboard():
    bio = current_user.get_bio()
    return render_template('dashboard.html', username=current_user.username, bio=bio)

@main.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    ip = _ip()
    user_id = getattr(current_user, "id", None)

    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data
        bio = form.bio.data or ""

        # make sure the email is not already taken
        if User.query.filter_by(username=username).first():
            flash("An account with this email already exists.", "error")
            return render_template('register.html', form=form)

        # Sanitize user bio/comment with a strict allow-list; we only ever render this sanitized version (never the raw input)
        sanitized_bio = bleach.clean(
            form.bio.data,
            tags=['b', 'i', 'u', 'em', 'strong', 'a', 'p', 'ul', 'ol', 'li'],
            attributes={'a': ['href', 'title']},
            protocols=['http', 'https', 'mailto'],
            strip=True,
            strip_comments=True
        )

        # If sanitization changed the text, record a WARNING so we can audit stripped HTML.
        if sanitized_bio != (bio or ""):
            current_app.logger.warning(f"Bio sanitized (stripped HTML) user_id={user_id} ip={ip}")

        user = User(username=username, role='user', bio=sanitized_bio)
        user.set_password(password) # bcrypt hash
        user.set_bio(sanitized_bio)  # encrypt the sanitised bio
        db.session.add(user)
        db.session.commit()
        return redirect(url_for('main.login'))
    return render_template('register.html', form=form)

@main.route('/admin-panel')
@login_required
def admin():
    ip = _ip()
    user_id = getattr(current_user, "id", None)

    if current_user.role != 'admin':
        current_app.logger.warning(
            f"403 forbidden admin-panel user_id={user_id} ip={ip}"
        )
        abort(403)
    return render_template('admin.html')

@main.route('/moderator')
@login_required
def moderator():
    ip = _ip()
    user_id = getattr(current_user, "id", None)

    if current_user.role != 'moderator':
        current_app.logger.warning(
            f"403 forbidden moderator user_id={user_id} ip={ip}"
        )
        abort(403)
    return render_template('moderator.html')

@main.route('/user-dashboard')
@login_required
def user_dashboard():
    ip = _ip()
    user_id = getattr(current_user, "id", None)

    if current_user.role != 'user':
        current_app.logger.warning(
            f"403 forbidden user-dashboard user_id={user_id} ip={ip}"
        )
        abort(403)
    return render_template('user_dashboard.html')

@main.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    form = ChangePasswordForm()
    ip = _ip()
    user_id = getattr(current_user, "id", None)

    if form.validate_on_submit():
        current_password = form.current_password.data
        new_password = form.new_password.data

        if not current_user.check_password(current_password):
            current_app.logger.warning(f"Password change failed (wrong current password) user_id={user_id} ip={ip}")
            flash('Current password is incorrect', 'error')
            return render_template('change_password.html', form=form)

        if current_user.check_password(new_password):
            flash('New password must be different from the current password', 'error')
            return render_template('change_password.html', form=form)

        # Set and save new password
        current_user.set_password(new_password)
        db.session.commit()

        current_app.logger.info(f"Password changed successfully user_id={user_id} ip={ip}")
        flash('Password changed successfully', 'success')
        return redirect(url_for('main.change_password'))

    return render_template('change_password.html', form=form)

@main.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for('main.home'))

