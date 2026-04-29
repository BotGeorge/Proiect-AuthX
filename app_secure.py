from flask import Flask, render_template, request, redirect, url_for, make_response, g, session, flash
import sqlite3
import bcrypt
import secrets
import time
from datetime import datetime, timedelta

app = Flask(__name__)
# Generate a strong secret key for Flask sessions
app.secret_key = secrets.token_hex(32)

# Secure Session Configuration
app.config.update(
    SESSION_COOKIE_SECURE=False, # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30)
)

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect("authx.db")
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()

def validate_password_complexity(password):
    if len(password) < 8:
        return False
    if not any(char.isdigit() for char in password):
        return False
    if not any(char.isupper() for char in password):
        return False
    return True

def validate_email_format(email):
    import re
    # Basic regex for email@domain.com
    regex = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.com$"
    if re.match(regex, email):
        return True
    return False


def get_current_user():
    session_token = request.cookies.get("secure_session_id")
    if not session_token:
        return None
    
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE session_token = ?", (session_token,))
    return cur.fetchone()

@app.route("/")
def index():
    user = get_current_user()
    if user:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form["email"]
        
        if not validate_email_format(email):
            flash("Please provide a valid email address ending in .com.")
            return render_template("forgot_password.html")
        password = request.form["password"]
        
        # FIX: Validate input and password policy
        if not email or not password:
            flash("Please provide all fields.")
            return render_template("register.html")
            
        if not validate_password_complexity(password):
            flash("Password must be at least 8 characters long, contain an uppercase letter and a number.")
            return render_template("register.html")
        
        # FIX: Modern Hash (Bcrypt) + Salt
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        
        db = get_db()
        cur = db.cursor()
        try:
            cur.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password_hash))
            db.commit()
            flash("Registration successful. Please login.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            # Generic error to prevent easy enumeration, though registration might leak it slightly differently
            flash("Registration failed or email already exists.")
    
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form["email"]
        
        if not validate_email_format(email):
            flash("Please provide a valid email address ending in .com.")
            return render_template("forgot_password.html")
        password = request.form["password"]
        
        # Add intentional slight delay to mitigate timing attacks (basic)
        time.sleep(0.1)
        
        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        
        # FIX: Generic error message (User Enumeration prevention)
        generic_error = "Invalid credentials or account locked."
        
        if not user:
            flash(generic_error)
            return render_template("login.html")
            
        # FIX: Rate Limiting & Account Lockout
        if user["locked"] or (user["locked_until"] and datetime.strptime(user["locked_until"], "%Y-%m-%d %H:%M:%S.%f") > datetime.now()):
            flash(generic_error)
            return render_template("login.html")
            
        if bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            # Login successful: Reset failed attempts
            session_token = secrets.token_urlsafe(64)
            cur.execute("UPDATE users SET failed_attempts = 0, locked_until = NULL, session_token = ? WHERE id = ?", (session_token, user["id"]))
            db.commit()
            
            # FIX: Secure Session Cookie (HttpOnly, SameSite, limited max_age)
            resp = make_response(redirect(url_for("dashboard")))
            resp.set_cookie(
                "secure_session_id", 
                session_token, 
                max_age=1800, # 30 minutes
                httponly=True, 
                samesite="Lax",
                # secure=True # Commented out for local testing without HTTPS
            )
            return resp
        else:
            # Login failed: Increment attempts
            failed_attempts = user["failed_attempts"] + 1
            locked_until = None
            if failed_attempts >= MAX_FAILED_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(minutes=LOCKOUT_MINUTES)).strftime("%Y-%m-%d %H:%M:%S.%f")
                
            cur.execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?", (failed_attempts, locked_until, user["id"]))
            db.commit()
            
            flash(generic_error)
            return render_template("login.html")
            
    return render_template("login.html")

@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=user)

@app.route("/logout")
def logout():
    user = get_current_user()
    resp = make_response(redirect(url_for("login")))
    
    if user:
        # FIX: Server-side Session Invalidation
        db = get_db()
        cur = db.cursor()
        cur.execute("UPDATE users SET session_token = NULL WHERE id = ?", (user["id"],))
        db.commit()
        
    resp.set_cookie("secure_session_id", "", expires=0)
    return resp

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]
        
        if not validate_email_format(email):
            flash("Please provide a valid email address ending in .com.")
            return render_template("forgot_password.html")
        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT id FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        
        # Always display the same message (prevents user enumeration)
        flash("If the email exists, a reset link has been sent.")
        
        if user:
            # FIX: Strong, random token + Expiration time (15 mins)
            token = secrets.token_urlsafe(32)
            expiration = (datetime.now() + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S.%f")
            
            cur.execute("UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?", (token, expiration, user["id"]))
            db.commit()
            
            # In a real app, send email here. For lab, display it.
            flash(f"LAB MODE - Reset Link: /reset_password?token={token}")
            
    return render_template("forgot_password.html")

@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    token = request.args.get("token")
    if not token:
        flash("Invalid request.")
        return redirect(url_for("login"))
        
    db = get_db()
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE reset_token = ?", (token,))
    user = cur.fetchone()
    
    # FIX: Token validation & expiration check
    if not user or not user["reset_token_expires"]:
        flash("Invalid or expired token.")
        return redirect(url_for("login"))
        
    expires_at = datetime.strptime(user["reset_token_expires"], "%Y-%m-%d %H:%M:%S.%f")
    if datetime.now() > expires_at:
        flash("Token has expired.")
        return redirect(url_for("login"))
        
    if request.method == "POST":
        new_password = request.form["password"]
        
        if not validate_password_complexity(new_password):
            flash("Password must be at least 8 characters long, contain an uppercase letter and a number.")
            return render_template("reset_password.html", token=token)
            
        password_hash = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
        
        # FIX: Update password AND invalidate the token!
        cur.execute("UPDATE users SET password_hash = ?, reset_token = NULL, reset_token_expires = NULL, session_token = NULL WHERE id = ?", (password_hash, user["id"]))
        db.commit()
        
        flash("Password successfully reset. Please login.")
        return redirect(url_for("login"))
        
    return render_template("reset_password.html", token=token)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001) # Port 5001 for the secure version
