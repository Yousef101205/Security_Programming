from flask_wtf import FlaskForm, RecaptchaField
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import Email, Regexp, DataRequired, Length, ValidationError, EqualTo
from flask_login import current_user

# reject passwords that contain the username or email (including the email’s local-part) or black_list passwords
def password_policy(form, field):
    pwd = field.data or ""
    pwd_lower = pwd.lower()
    uname = ""

    if hasattr(form, "username") and getattr(form, "username").data:
        uname = (form.username.data or "").strip().lower()

    elif current_user.is_authenticated and getattr(current_user, "username", None):
        uname = (current_user.username or "").strip().lower()

    black_list = ['Password123$', 'Qwerty123!', 'Adminadmin1@', 'welcome123!']

    # check email local-part
    local = uname.split('@', 1)[0] if uname else ""

    # build deny list safely; drop empty values
    deny_list = [w for w in black_list + [uname, local] if w]
    deny_list_lower = [w.lower() for w in deny_list]

    if any(w in pwd_lower for w in deny_list_lower):
        raise ValidationError('Password cannot contain your username/email or black_listed passwords.')

class RegisterForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(max=120), Email(message="Please enter a valid email address")])
    password = PasswordField('Password', validators=[DataRequired(), Regexp(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9])(?!.*(.)\1\1)(?!.*\s).{10,}$', message="10+ chars, 1+ upper, 1+ digit, 1+ special, no spaces, no repeated char !!!/111. "), password_policy])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo("password", message="Passwords must match")])  # Confirm password must exactly match the password (prevents typos at registration).
    bio = StringField('Bio', validators=[Length(max=500)])
    register = SubmitField('Register')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(max=120)])
    password = PasswordField('Password', validators=[DataRequired(), Length(max=128)])
    submit = SubmitField("Log In")

class LoginFormWithCaptcha(LoginForm):   # adds CAPTCHA only when needed
    recaptcha = RecaptchaField()

class MFACodeForm(FlaskForm):
    code = StringField('Authenticator code', validators=[DataRequired(), Length(min=6, max=6)])
    submit = SubmitField('Verify')

class ChangePasswordForm(FlaskForm):
    current_password = PasswordField('Current Password', validators=[DataRequired()])
    new_password = PasswordField('New Password', validators=[DataRequired(), Regexp(r'^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9])(?!.*(.)\1\1)(?!.*\s).{10,}$', message="10+ chars, 1+ upper, 1+ digit, 1+ special, no spaces, no repeated char !!!/111. "), password_policy])
    confirm_new_password = PasswordField('Confirm New Password', validators=[DataRequired(), EqualTo("new_password", message="Passwords must match")])
    submit = SubmitField("Change Password")