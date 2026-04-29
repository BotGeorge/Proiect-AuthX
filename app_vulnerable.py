from flask import Flask, render_template, request, redirect, url_for, make_response, g
import sqlite3
import hashlib
import time

app = Flask(__name__)
app.secret_key = "super_secret_key" # Flask session not strictly used for auth to show vulnerability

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

def get_current_user():
    user_id = request.cookies.get("user_id")
    if user_id:
        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        return user
    return None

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
        password = request.form["password"]
        
        # VULNERABILITY: Weak Password Hash (MD5)
        password_hash = hashlib.md5(password.encode()).hexdigest()
        
        db = get_db()
        cur = db.cursor()
        try:
            cur.execute("INSERT INTO users (email, password_hash) VALUES (?, ?)", (email, password_hash))
            db.commit()
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            return "Email already exists", 400
    
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        email = request.form["email"]
        password = request.form["password"]
        
        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        
        # VULNERABILITY: User Enumeration (Different messages)
        if not user:
            error = "Invalid user"
        else:
            password_hash = hashlib.md5(password.encode()).hexdigest()
            if user["password_hash"] != password_hash:
                error = "Invalid password"
            else:
                # VULNERABILITY: Insecure Session Management
                resp = make_response(redirect(url_for("dashboard")))
                resp.set_cookie("user_id", str(user["id"]), max_age=60*60*24*365) # 1 year expiration
                return resp
                
    return render_template("login.html", error=error)

@app.route("/dashboard")
def dashboard():
    user = get_current_user()
    if not user:
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=user)

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.set_cookie("user_id", "", expires=0)
    return resp

reset_tokens = {}

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    message = None
    if request.method == "POST":
        email = request.form["email"]
        db = get_db()
        cur = db.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        
        if user:
            # VULNERABILITY: Predictable Reset Token
            token = hashlib.md5(email.encode()).hexdigest()
            reset_tokens[token] = email
            message = f"Reset link generated: /reset_password?token={token}"
        else:
            message = "If the email exists, a reset link has been sent."
            
    return render_template("forgot_password.html", message=message)

@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    token = request.args.get("token")
    if not token or token not in reset_tokens:
        return "Invalid or expired token", 400
        
    if request.method == "POST":
        new_password = request.form["password"]
        email = reset_tokens[token]
        
        password_hash = hashlib.md5(new_password.encode()).hexdigest()
        db = get_db()
        cur = db.cursor()
        cur.execute("UPDATE users SET password_hash = ? WHERE email = ?", (password_hash, email))
        db.commit()
        
        return redirect(url_for("login"))
        
    return render_template("reset_password.html", token=token)

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
