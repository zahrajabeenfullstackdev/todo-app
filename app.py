from flask_mail import Mail, Message
from dotenv import load_dotenv
import os
import secrets

load_dotenv()

print("MAIL HOST:", os.getenv("MAIL_HOST"))
print("MAIL PORT:", os.getenv("MAIL_PORT"))
print("MAIL USER:", os.getenv("MAIL_USERNAME"))
print("PASSWORD LOADED:", bool(os.getenv("MAIL_PASSWORD")))
print("PASSWORD LENGTH:", len(os.getenv("MAIL_PASSWORD", "")))


from flask import Flask, render_template, request, redirect, url_for, flash
from datetime import datetime, timedelta

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from flask_login import (
    login_user,
    logout_user,
    login_required,
    current_user
)

from extensions import db, login_manager

from models.user import User
from models.task import Task
from models.password_reset import PasswordResetToken


app = Flask(__name__)

@app.context_processor
def inject_current_year():
    return {
        "current_year": datetime.now().year
    }

# =========================
# Configuration
# =========================

app.config["SECRET_KEY"] = "your-secret-key-change-this-later"

app.config["SQLALCHEMY_DATABASE_URI"] = (
    "mysql+pymysql://root:@localhost/todo_app"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["REMEMBER_COOKIE_DURATION"] = timedelta(days=30)

app.config["REMEMBER_COOKIE_SECURE"] = False
app.config["REMEMBER_COOKIE_HTTPONLY"] = True


# =========================
# Email Configuration
# =========================

app.config["MAIL_SERVER"] = os.getenv("MAIL_HOST")
app.config["MAIL_PORT"] = int(os.getenv("MAIL_PORT", 465))

app.config["MAIL_USERNAME"] = os.getenv("MAIL_USERNAME")
app.config["MAIL_PASSWORD"] = os.getenv("MAIL_PASSWORD")

app.config["MAIL_USE_TLS"] = False
app.config["MAIL_USE_SSL"] = True

app.config["MAIL_DEFAULT_SENDER"] = (
    os.getenv("MAIL_FROM_NAME"),
    os.getenv("MAIL_FROM_ADDRESS")
)

mail = Mail(app)


# =========================
# Initialize Extensions
# =========================

db.init_app(app)

login_manager.init_app(app)

login_manager.login_view = "login"


# =========================
# User Loader
# =========================

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# =========================
# Routes
# =========================

@app.route("/")
@login_required
def home():

    tasks = Task.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Task.created_at.desc()
    ).all()

    return render_template(
        "home.html",
        tasks=tasks
    )


# =========================
# Signup
# =========================

@app.route("/signup", methods=["GET", "POST"])
def signup():

    if request.method == "POST":

        first_name = request.form["first_name"]
        last_name = request.form["last_name"]
        email = request.form["email"]
        phone = request.form["phone"]
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        # Check passwords
        if password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

            return redirect(url_for("signup"))

        # Check existing email
        existing_user = User.query.filter_by(
            email=email
        ).first()

        if existing_user:

            flash(
                "An account with this email already exists.",
                "error"
            )

            return redirect(url_for("signup"))

        # Hash password
        hashed_password = generate_password_hash(
            password
        )

        # Create user
        new_user = User(
            first_name=first_name,
            last_name=last_name,
            email=email,
            phone=phone,
            password=hashed_password
        )

        # Save user
        db.session.add(new_user)

        db.session.commit()

        flash(
            "Account created successfully! Please login.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("signup.html")


# =========================
# Login
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        # Check Remember Me
        remember = request.form.get("remember") == "1"

        # Debug
        # print("REMEMBER VALUE:", remember)

        # Find user
        user = User.query.filter_by(
            email=email
        ).first()

        # Check credentials
        if user and check_password_hash(
            user.password,
            password
        ):

            login_user(
                user,
                remember=remember
            )

            flash(
                "Login successful!",
                "success"
            )

            return redirect(
                url_for("home")
            )

        flash(
            "Invalid email or password.",
            "error"
        )

        return redirect(
            url_for("login")
        )

    return render_template(
        "login.html"
    )


    
    # =========================
    # Forgot Password
    # =========================

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form["email"].strip().lower()

        # Find user
        user = User.query.filter_by(
            email=email
        ).first()

        if not user:

            flash(
                "No account found with this email address.",
                "error"
            )

            return redirect(
                url_for("forgot_password")
            )

        # Generate secure token
        token = secrets.token_urlsafe(32)

        # Token expires after 30 minutes
        expires_at = datetime.utcnow() + timedelta(minutes=30)

        # Create reset token
        reset_token = PasswordResetToken(
            user_id=user.id,
            token=token,
            expires_at=expires_at
        )

        db.session.add(reset_token)
        db.session.commit()

        # Create reset URL
        reset_url = url_for(
            "reset_password",
            token=token,
            _external=True
        )

        # Create email
        msg = Message(
            subject="Reset Your To-Do App Password",
            recipients=[user.email],
            body=f"""Hello {user.first_name},

We received a request to reset your To-Do App password.

Click the link below to create a new password:

{reset_url}

This link will expire in 30 minutes.

If you did not request a password reset, you can safely ignore this email.

Regards,
bytewyftech
"""
        )

        try:

            mail.send(msg)

            flash(
                "Password reset link has been sent to your email.",
                "success"
            )

        except Exception as e:

            print(
                "PASSWORD RESET EMAIL ERROR:",
                repr(e)
            )

            # Remove token if email could not be sent
            db.session.delete(reset_token)
            db.session.commit()

            flash(
                "Unable to send password reset email. Please try again later.",
                "error"
            )

        return redirect(
            url_for("login")
        )

    return render_template(
        "forgot_password.html"
    )
    
    
    # =========================
    # Reset Password
    # =========================

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):

    # Find reset token
    reset_token = PasswordResetToken.query.filter_by(
        token=token
    ).first()

    # Check if token exists
    if not reset_token:

        flash(
            "Invalid or expired password reset link.",
            "error"
        )

        return redirect(
            url_for("forgot_password")
        )

    # Check if token has expired
    if reset_token.expires_at < datetime.utcnow():

        db.session.delete(reset_token)
        db.session.commit()

        flash(
            "This password reset link has expired.",
            "error"
        )

        return redirect(
            url_for("forgot_password")
        )

    # Find user
    user = User.query.get(
        reset_token.user_id
    )

    # Handle form submission
    if request.method == "POST":

        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        # Check passwords
        if password != confirm_password:

            flash(
                "Passwords do not match.",
                "error"
            )

            return redirect(
                url_for(
                    "reset_password",
                    token=token
                )
            )

        # Check password length
        if len(password) < 8:

            flash(
                "Password must be at least 8 characters long.",
                "error"
            )

            return redirect(
                url_for(
                    "reset_password",
                    token=token
                )
            )

        # Hash new password
        user.password = generate_password_hash(
            password
        )

        # Delete used token
        db.session.delete(reset_token)

        # Save changes
        db.session.commit()

        flash(
            "Your password has been reset successfully. Please login.",
            "success"
        )

        return redirect(
            url_for("login")
        )

    return render_template(
        "reset_password.html"
    )
    
# =========================
# Create Task
# =========================

@app.route("/create-task", methods=["GET", "POST"])
@login_required
def create_task():

    if request.method == "POST":

        title = request.form["title"]

        description = request.form["description"]

        status = request.form["status"]


        # Allowed statuses
        allowed_statuses = [
            "Pending",
            "In-progress",
            "Completed",
            "Postponed"
        ]


        # Validate status
        if status not in allowed_statuses:

            flash(
                "Invalid task status.",
                "error"
            )

            return redirect(
                url_for("create_task")
            )


        # Create task
        new_task = Task(
            title=title,
            description=description,
            status=status,
            user_id=current_user.id
        )


        # Save task
        db.session.add(new_task)

        db.session.commit()


        flash(
            "Task created successfully!",
            "success"
        )


        return redirect(
            url_for("home")
        )


    return render_template(
        "create_task.html"
    )


# =========================
# Logout
# =========================

@app.route("/logout")
@login_required
def logout():

    logout_user()

    flash(
        "You have been logged out.",
        "success"
    )

    return redirect(
        url_for("login")
    )


# =========================
# Edit Task
# =========================

@app.route("/edit-task/<int:task_id>", methods=["GET", "POST"])
@login_required
def edit_task(task_id):

    # Find task
    task = Task.query.filter_by(
        id=task_id,
        user_id=current_user.id
    ).first_or_404()


    if request.method == "POST":

        title = request.form["title"]

        description = request.form["description"]

        status = request.form["status"]


        # Allowed statuses

        allowed_statuses = [
            "Pending",
            "In-progress",
            "Completed",
            "Postponed"
        ]


        # Validate status

        if status not in allowed_statuses:

            flash(
                "Invalid task status.",
                "error"
            )

            return redirect(
                url_for(
                    "edit_task",
                    task_id=task.id
                )
            )


        # Update task

        task.title = title

        task.description = description

        task.status = status


        # Save changes

        db.session.commit()


        flash(
            "Task updated successfully!",
            "success"
        )


        return redirect(
            url_for("home")
        )


    return render_template(
        "edit_task.html",
        task=task
    )
    
    
   # =========================
# Test Email
# =========================

@app.route("/test-email")
def test_email():

    try:

        msg = Message(
            subject="To-Do App - Test Email",
            recipients=["pnoor0056@gmail.com"],
            body="This is a test email from your Flask To-Do application."
        )

        mail.send(msg)

        print("EMAIL SENT SUCCESSFULLY!")

        return "Test email sent successfully!"

    except Exception as e:

        print("EMAIL ERROR:", repr(e))

        return f"Email sending failed: {e}"
    
    
    # =========================
# Delete Task
# =========================

@app.route("/delete-task/<int:task_id>", methods=["POST"])
@login_required
def delete_task(task_id):

    # Find task belonging to current user
    task = Task.query.filter_by(
        id=task_id,
        user_id=current_user.id
    ).first_or_404()

    # Delete task
    db.session.delete(task)

    db.session.commit()

    flash(
        "Task deleted successfully!",
        "success"
    )

    return redirect(
        url_for("home")
    )
    
    
    
# =========================
# Run Application
# =========================

if __name__ == "__main__":

    with app.app_context():

        try:

            db.engine.connect()

            print(
                "MySQL database connected successfully!"
            )

            db.create_all()

            print(
                "Database tables created successfully!"
            )

        except Exception as e:

            print("Database error:")

            print(e)


    app.run(debug=True)