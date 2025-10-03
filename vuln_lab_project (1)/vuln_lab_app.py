"""
VULNLAB: intentionally vulnerable Flask app for Burp Suite demos / student lab.

This single-file app is ready to upload to GitHub as `vuln_lab_app.py`.

Usage (local):
  1. Create a virtualenv: python3 -m venv .venv
  2. Activate it: source .venv/bin/activate  (or .venv\Scripts\activate on Windows)
  3. Install dependencies: pip install -r requirements.txt
     (requirements.txt contents shown below in this file)
  4. Run: python vuln_lab_app.py

Security notice: This project is intentionally insecure for educational purposes. Do NOT deploy this to a public/production environment.

requirements.txt (suggested):
# -----------------------
Flask>=2.0
PyJWT>=2.0
# -----------------------

.gitignore (suggested):
# -----------------------
__pycache__/
.venv/
uploads/
*.pyc
# -----------------------

You can upload this file directly to GitHub or create a repo and push it; see the instructions after this file.
"""

from flask import Flask, request, redirect, render_template_string, make_response, jsonify, abort, url_for
import jwt, time, os, base64
from functools import wraps

app = Flask(__name__)
app.secret_key = "dev_secret_key_change_me"

# simple in-memory "DB"
COMMENTS = []
UPLOAD_FOLDER = "./uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# templates (kept minimal for teaching)
INDEX_HTML = """
<h1>Burp Lab</h1>
<ul>
  <li><a href="/login">Login (insecure)</a></li>
  <li><a href="/search?q=test">Search (SQLi-like)</a></li>
  <li><a href="/reflect?name=Student">Reflected XSS</a></li>
  <li><a href="/comment">Stored XSS (comments)</a></li>
  <li><a href="/upload">File upload</a></li>
  <li><a href="/admin">Admin page (basic auth demo)</a></li>
  <li><a href="/token">Get JWT token (Sequencer)</a></li>
  <li><a href="/api/json">API (JSON)</a></li>
</ul>
<p>Tip: Use Burp Proxy on 127.0.0.1:8080 and point your browser to http://127.0.0.1:5000</p>
"""

LOGIN_HTML = """
<h2>Login</h2>
<form method="post">
  Username: <input name="username"><br>
  Password: <input name="password" type="password"><br>
  <input type="submit" value="Login">
</form>
<p>Hint: password for any user is "password123" in this lab.</p>
"""

DASH_HTML = """
<h2>Dashboard</h2>
<p>Welcome, {{user}}! Your session cookie: <code>{{cookie}}</code></p>
<p><a href="/">Back</a></p>
"""

SEARCH_HTML = """
<h2>Search results for '{{q}}'</h2>
<p>Results (simulated):</p>
<ul>
{% for r in results %}
  <li>{{r}}</li>
{% endfor %}
</ul>
<p>Try SQL-like payloads in the q parameter with Burp.</p>
"""

REFLECT_HTML = """
<h2>Hi {{name}}</h2>
<p>This page reflects the 'name' parameter directly back (unsafe).</p>
"""

COMMENT_HTML = """
<h2>Comments</h2>
<form method="post">
  Name: <input name="name"><br>
  Comment:<br>
  <textarea name="comment" rows=4 cols=40></textarea><br>
  <input type="submit" value="Post">
</form>
<hr>
<h3>All comments (stored unsafely)</h3>
<ul>
{% for c in comments %}
  <li><strong>{{c[0]}}</strong>: {{c[1]|safe}}</li>
{% endfor %}
</ul>
"""

UPLOAD_HTML = """
<h2>Upload file</h2>
<form method="post" enctype="multipart/form-data">
  File: <input type="file" name="file"><br>
  <input type="submit" value="Upload">
</form>
<ul>
{% for f in files %}
  <li><a href="{{url_for('serve_file', fname=f)}}">{{f}}</a></li>
{% endfor %}
</ul>
"""

API_JSON = {
    "status": "ok",
    "items": [
        {"id": 1, "name": "alpha"},
        {"id": 2, "name": "beta"},
    ]
}

# helpers

def require_session(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        # Accept identity from the simple cookie "session_user"
        user = request.cookies.get("session_user")
        if not user:
            return redirect(url_for('login'))
        return f(user, *args, **kwargs)
    return wrapper

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "GET":
        return LOGIN_HTML
    username = request.form.get("username", "").strip() or "guest"
    password = request.form.get("password", "")
    # intentionally weak auth for the lab
    if password == "password123":
        resp = make_response(redirect("/dashboard"))
        # set the simple session cookie that will be copied in Burp for hijacking demo
        # cookie is not HttpOnly or Secure here intentionally so it can be read/intercepted
        resp.set_cookie("session_user", username)
        # set an additional weak token cookie (optional)
        resp.set_cookie("auth_token", base64.b64encode(f"{username}:{int(time.time())}".encode()).decode())
        return resp
    return "<p>Bad login — try password123</p>" + LOGIN_HTML

@app.route("/dashboard")
@require_session
def dashboard(user):
    # show the username taken directly from the cookie
    cookie = request.cookies.get("auth_token")
    return render_template_string(DASH_HTML, user=user, cookie=cookie)

@app.route("/logout")
def logout():
    resp = make_response(redirect("/"))
    # clear demo cookies
    resp.set_cookie("session_user", "", expires=0)
    resp.set_cookie("auth_token", "", expires=0)
    return resp
@app.route("/search")
def search():
    # Simulate an app that builds a SQL-like query unsafely (DO NOT use eval in real apps!)
    q = request.args.get("q","")
    # naive "parser": split on spaces and pretend to produce results
    results = []
    tokens = q.split()
    # intentionally weird behavior: if q contains "OR 1=1" return many results
    if "OR" in [t.upper() for t in tokens] and "1=1" in q:
        results = ["result A", "result B", "result C", "ADMIN-SECRETS"]
    else:
        results = [f"result for {q}"]
    return render_template_string(SEARCH_HTML, q=q, results=results)

@app.route("/reflect")
def reflect():
    name = request.args.get("name","Guest")
    # deliberately reflect without escaping for demo
    return render_template_string(REFLECT_HTML, name=name)

@app.route("/comment", methods=["GET","POST"])
def comment():
    if request.method == "POST":
        n = request.form.get("name","Anon")
        c = request.form.get("comment","")
        # store raw comment (stored XSS)
        COMMENTS.append((n, c))
        return redirect("/comment")
    return render_template_string(COMMENT_HTML, comments=COMMENTS)

@app.route("/upload", methods=["GET","POST"])
def upload():
    if request.method == "POST":
        f = request.files.get("file")
        if f:
            fn = f.filename
            path = os.path.join(UPLOAD_FOLDER, fn)
            f.save(path)
            return redirect("/upload")
    files = os.listdir(UPLOAD_FOLDER)
    return render_template_string(UPLOAD_HTML, files=files)

@app.route("/files/<path:fname>")
def serve_file(fname):
    path = os.path.join(UPLOAD_FOLDER, fname)
    if not os.path.exists(path):
        return "Not found", 404
    # intentionally serve files unsafely
    with open(path,"rb") as fh:
        data = fh.read()
    resp = make_response(data)
    resp.headers['Content-Type'] = 'application/octet-stream'
    return resp

@app.route("/admin")
def admin():
    # basic-auth-like protection via header (students can intercept and replay)
    auth = request.headers.get("X-Admin-Auth")
    if auth == "letmein":
        return "<h2>Admin console</h2><p>super secret admin page</p>"
    return "<h2>Admin</h2><p>Send header X-Admin-Auth: letmein to view admin console</p>"

@app.route("/token")
def token():
    # create a JWT signed with weak key and short expiry for Sequencer/token analysis
    payload = {"user":"student", "iat": int(time.time()), "exp": int(time.time())+300}
    token = jwt.encode(payload, "weak_jwt_secret", algorithm="HS256")
    return jsonify({"token": token})

@app.route("/api/json")
def api_json():
    # simple JSON endpoint useful for Scanner/Extender
    return jsonify(API_JSON)

@app.route("/compare", methods=["GET","POST"])
def compare():
    # small endpoint to echo posted body for Comparer exercises
    if request.method == "POST":
        return make_response(request.get_data(as_text=True), 200, {"Content-Type":"text/plain"})
    sample = "Send two different requests via Repeater and compare differences with Burp Comparer."
    return f"<pre>{sample}</pre>"



if __name__ == "__main__":
    # NOTE: binding to 0.0.0.0 makes the app reachable from other devices on the local network.
    # If you specifically want a particular local IP (e.g. 172.16.1.10) you can replace "0.0.0.0"
    # with that IP — but that IP must be assigned to one of your machine's network interfaces.
    host_to_bind = "0.0.0.0"   # or "172.16.1.10" if that IP is assigned on this machine
    port_to_use = 5000

    print(f"Running VulnLab on http://{host_to_bind}:{port_to_use} (visible on LAN)")
    # WARNING: do NOT enable debug=True when exposing to untrusted networks.
    app.run(debug=False, host=host_to_bind, port=port_to_use)
