from flask import Flask, render_template, request, redirect, url_for, session, send_file
import paramiko, bcrypt, sqlite3, os, io, pyotp, qrcode, re

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "supersecret")

DB_PATH = "/app/users.db"
SSH_SERVER = os.environ.get("SSH_SERVER", "ssh-server")
SSH_ADMIN_USER = "root"
SSH_KEY_PATH = "/home/root/.ssh/web-gui-key"  # private volume path for the web-gui key

# ---------- DB INIT ----------
def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(
        """CREATE TABLE IF NOT EXISTS web_users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT UNIQUE,
            password   TEXT,
            role       TEXT,
            mfa_secret TEXT
        )"""
    )
    c.execute(
        """CREATE TABLE IF NOT EXISTS acl_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT,
            dst        TEXT,       -- IP, subnet (CIDR), or IP range (A-B)
            port_from  INTEGER,    -- first port
            port_to    INTEGER     -- last port (== port_from for single port)
        )"""
    )
    conn.commit()
    # Seed Admin user if missing
    c.execute("SELECT 1 FROM web_users WHERE username=?", ("Admin",))
    if not c.fetchone():
        hashed = bcrypt.hashpw("Admin123".encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        c.execute(
            "INSERT INTO web_users (username, password, role) VALUES (?, ?, ?)",
            ("Admin", hashed, "admin"),
        )
        conn.commit()
    conn.close()

def get_db():
    return sqlite3.connect(DB_PATH)

init_db()

# ---------- HELPERS ----------
FORBIDDEN_USER_PATTERN = re.compile(r"(root|admin)", re.IGNORECASE)

def is_forbidden_username(u: str) -> bool:
    # Disallow if "root" or "admin" appears anywhere (case-insensitive)
    return bool(FORBIDDEN_USER_PATTERN.search(u or ""))

def is_valid_unix_username(u: str) -> bool:
    # Simple, portable username rule: starts with [a-z_], then [a-z0-9_-], up to 32 chars
    return bool(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", u or ""))

def password_strength(password: str) -> str:
    if len(password) < 8:
        return "weak"
    score = sum([
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password))
    ])
    if score >= 3:
        return "strong"
    elif score == 2:
        return "medium"
    return "weak"

def ssh_client():
    key = paramiko.RSAKey.from_private_key_file(SSH_KEY_PATH)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(SSH_SERVER, username=SSH_ADMIN_USER, pkey=key, timeout=10)
    return client

def ssh_run_checked(ssh, cmd: str) -> str:
    stdin, stdout, stderr = ssh.exec_command(cmd)
    rc = stdout.channel.recv_exit_status()
    out = stdout.read().decode()
    err = stderr.read().decode().strip()
    if rc != 0:
        raise RuntimeError(f"CMD failed ({rc}): {cmd}\nSTDERR: {err}")
    return out

# ---------- ACL PARSING ----------
def parse_acl_line(line: str):
    """
    Formats (whitespace or ':' between dst and ports):
      - 10.0.0.1 22
      - 10.0.0.0/24 80-443
      - 203.0.113.10-203.0.113.20 8000-8100
      - 198.51.100.7:22
      - 10.1.2.0/23:443
    Returns (dst, pfrom, pto) or raises ValueError.
    """
    s = line.strip()
    if not s:
        raise ValueError("empty line")
    parts = re.split(r"[\s:]+", s)
    if len(parts) != 2:
        raise ValueError("must contain destination and port/port-range")
    dst, prt = parts[0], parts[1]

    # ports
    if "-" in prt:
        a, b = prt.split("-", 1)
        pfrom, pto = int(a), int(b)
        if not (1 <= pfrom <= 65535 and 1 <= pto <= 65535 and pfrom <= pto):
            raise ValueError("invalid port range")
    else:
        pfrom = pto = int(prt)
        if not (1 <= pfrom <= 65535):
            raise ValueError("invalid port")

    # destination: IPv4 single, CIDR, or A-B range
    if "/" in dst:             # CIDR
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}/\d{1,2}", dst):
            raise ValueError("invalid CIDR")
    elif "-" in dst:           # IP range
        a, b = dst.split("-", 1)
        ip_re = r"\d{1,3}(\.\d{1,3}){3}"
        if not (re.fullmatch(ip_re, a) and re.fullmatch(ip_re, b)):
            raise ValueError("invalid IP range")
    else:                      # single IP
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", dst):
            raise ValueError("invalid IPv4")

    return dst, pfrom, pto

def load_acl_from_db(username: str):
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT dst, port_from, port_to FROM acl_rules WHERE username=? ORDER BY id ASC", (username,))
    rows = c.fetchall()
    conn.close()
    return rows

def save_acl_to_db(username: str, rules):
    conn = get_db()
    c = conn.cursor()
    c.execute("DELETE FROM acl_rules WHERE username=?", (username,))
    for dst, pfrom, pto in rules:
        c.execute("INSERT INTO acl_rules (username, dst, port_from, port_to) VALUES (?, ?, ?, ?)",
                  (username, dst, pfrom, pto))
    conn.commit()
    conn.close()

# ---------- NFTABLES ENFORCEMENT ----------
NFT_TABLE = "sshvpn"
NFT_CHAIN = "out"

def _get_uid(ssh, username: str) -> str:
    out = ssh_run_checked(ssh, f"id -u {username}")
    return out.strip()

def _ensure_nft_base(ssh):
    # Ensure table exists
    ssh_run_checked(ssh, "nft list table inet sshvpn || nft add table inet sshvpn")
    # Ensure base OUTPUT chain exists (quote braces so shell doesn't interpret them)
    try:
        ssh_run_checked(ssh, "nft list chain inet sshvpn out")
    except Exception:
        ssh_run_checked(
            ssh,
            "nft add chain inet sshvpn out '{ type filter hook output priority 0; policy accept; }'"
        )

def _delete_rules_for_user(ssh, username: str):
    # Delete any rules tagged with comment "ACL-<username>" using handles
    ssh_run_checked(
        ssh,
        "sh -lc \"nft -a list chain inet sshvpn out | "
        "awk '/comment \\\"ACL-%s\\\"/ {for(i=1;i<=NF;i++) if(\\$i==\\\"handle\\\") {print \\$(i+1)}}' | "
        "xargs -r -I{} nft delete rule inet sshvpn out handle {}\"" % username
    )

def apply_acl(username: str):
    """
    Whitelist rules for this user’s UID via nftables:
      - add ACCEPT rules for each (dst, ports)
      - add a per-user catch-all REJECT for TCP
    Rules are tagged via comment 'ACL-<username>' so we can refresh cleanly.
    """
    rules = load_acl_from_db(username)
    ssh = ssh_client()
    try:
        uid = _get_uid(ssh, username)
        _ensure_nft_base(ssh)
        _delete_rules_for_user(ssh, username)

        # Add allow rules
        for dst, pfrom, pto in rules:
            if "/" in dst:
                dsel = f"ip daddr {dst}"
            elif "-" in dst:
                a, b = dst.split("-", 1)
                dsel = f"ip daddr {a}-{b}"
            else:
                dsel = f"ip daddr {dst}"

            dport = f"{pfrom}" if pfrom == pto else f"{pfrom}-{pto}"

            cmd = (
                "nft add rule inet sshvpn out "
                f"meta skuid {uid} ip protocol tcp {dsel} tcp dport {dport} "
                f"accept comment \"ACL-{username}\""
            )
            ssh_run_checked(ssh, cmd)

        # Final per-user TCP reject (ensures default deny for other TCP dests/ports)
        ssh_run_checked(
            ssh,
            f"nft add rule inet sshvpn out meta skuid {uid} ip protocol tcp reject comment \"ACL-{username}\""
        )
    finally:
        ssh.close()

def remove_acl(username: str):
    ssh = ssh_client()
    try:
        _ensure_nft_base(ssh)
        _delete_rules_for_user(ssh, username)
    finally:
        ssh.close()

# ---------- AUTH ----------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"].encode("utf-8")

        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT password, role, mfa_secret FROM web_users WHERE username=?", (username,))
        row = c.fetchone()
        conn.close()

        if not row or not bcrypt.checkpw(password, row[0].encode("utf-8")):
            return render_template("login.html", error="Invalid credentials")

        session["temp_user"] = username
        session["temp_role"] = row[1]
        if row[2]:  # MFA required
            session["expected_mfa"] = row[2]
            return redirect(url_for("verify_mfa"))
        else:
            session["user"] = username
            session["role"] = row[1]
            return redirect(url_for("dashboard"))

    return render_template("login.html")

@app.route("/verify_mfa", methods=["GET", "POST"])
def verify_mfa():
    if request.method == "POST":
        code = request.form["code"]
        secret = session.get("expected_mfa")
        if secret and pyotp.TOTP(secret).verify(code):
            session["user"] = session.pop("temp_user")
            session["role"] = session.pop("temp_role")
            session.pop("expected_mfa", None)
            return redirect(url_for("dashboard"))
        return render_template("verify_mfa.html", error="Invalid code")
    return render_template("verify_mfa.html")

@app.route("/mfa_setup")
def mfa_setup():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    secret = pyotp.random_base32()
    otp_uri = pyotp.totp.TOTP(secret).provisioning_uri(
        name=session["user"], issuer_name="SSHVPN WebGUI"
    )

    img = qrcode.make(otp_uri)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    buf.seek(0)

    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE web_users SET mfa_secret=? WHERE username=?", (secret, session["user"]))
    conn.commit()
    conn.close()

    return send_file(buf, mimetype="image/png")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------- DIAGNOSTICS ----------
@app.route("/diag")
def diag():
    try:
        ssh = ssh_client()
        out = ssh_run_checked(ssh, "whoami")
        ssh.close()
        return f"OK: Connected as {out.strip()}"
    except Exception as e:
        return f"ERROR: {e}", 500

# ---------- DASHBOARD ----------
@app.route("/dashboard")
def dashboard():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    users = []
    try:
        ssh = ssh_client()
        out = ssh_run_checked(ssh, "ls -1 /home || true")
        users = [u for u in out.splitlines() if u and u not in ("lost+found",)]
        ssh.close()
    except Exception as e:
        users = [f"Error fetching users: {e}"]

    return render_template("dashboard.html", user=session["user"], ssh_users=users)

# ---------- USER CREATE ----------
@app.route("/create_user", methods=["GET", "POST"])
def create_user():
    if "role" not in session or session.get("role") != "admin":
        return "Access Denied", 403

    message = ""
    if request.method == "POST":
        new_user = request.form["new_user"].strip()
        new_pass = request.form["new_pass"]
        pubkey   = request.form["pubkey"]

        if is_forbidden_username(new_user):
            message = "That username is not allowed."
            return render_template("create_user.html", message=message)
        if not is_valid_unix_username(new_user):
            message = "Invalid username format."
            return render_template("create_user.html", message=message)

        try:
            ssh = ssh_client()
            cmds = [
                f"id -u {new_user} || useradd -m -s /bin/bash {new_user}",
                f"echo '{new_user}:{new_pass}' | chpasswd",
                f"mkdir -p /home/{new_user}/.ssh",
                f"printf '%s\\n' '{pubkey}' > /home/{new_user}/.ssh/authorized_keys",
                f"chown -R {new_user}:{new_user} /home/{new_user}/.ssh",
                f"chmod 700 /home/{new_user}/.ssh",
                f"chmod 600 /home/{new_user}/.ssh/authorized_keys",
            ]
            for cmd in cmds:
                ssh_run_checked(ssh, cmd)

            out = ssh_run_checked(ssh, f"getent passwd {new_user} || true")
            ssh.close()

            if out.strip():
                message = f"SSH user '{new_user}' created successfully!"
            else:
                message = f"User '{new_user}' not found after creation — check logs."
        except Exception as e:
            message = f"Error creating user: {e}"

    return render_template("create_user.html", message=message)

# ---------- USER EDIT ----------
@app.route("/edit_user/<username>", methods=["GET", "POST"])
def edit_user(username):
    if "role" not in session or session.get("role") != "admin":
        return "Access Denied", 403

    if is_forbidden_username(username):
        return "Forbidden username.", 400

    message = ""
    if request.method == "POST":
        new_pass   = request.form.get("new_pass")
        new_pubkey = request.form.get("pubkey")

        try:
            ssh = ssh_client()
            if new_pass:
                ssh_run_checked(ssh, f"echo '{username}:{new_pass}' | chpasswd")

            if new_pubkey:
                cmds = [
                    f"mkdir -p /home/{username}/.ssh",
                    f"printf '%s\\n' '{new_pubkey}' > /home/{username}/.ssh/authorized_keys",
                    f"chown -R {username}:{username} /home/{username}/.ssh",
                    f"chmod 700 /home/{username}/.ssh",
                    f"chmod 600 /home/{username}/.ssh/authorized_keys",
                ]
                for cmd in cmds:
                    ssh_run_checked(ssh, cmd)

            out = ssh_run_checked(ssh, f"getent passwd {username} || true")
            ssh.close()

            message = "User updated successfully!" if out.strip() else f"User '{username}' not found."
        except Exception as e:
            message = f"Error updating user: {e}"

    return render_template("edit_user.html", username=username, message=message)

# ---------- USER DELETE ----------
@app.route("/delete_user", methods=["POST"])
def delete_user():
    if "role" not in session or session.get("role") != "admin":
        return "Access Denied", 403

    username = request.form["username"].strip()

    if is_forbidden_username(username):
        return "Forbidden username.", 400

    try:
        remove_acl(username)  # remove nft rules first
        ssh = ssh_client()
        ssh_run_checked(ssh, f"userdel -r {username}")
        ssh.close()
    except Exception as e:
        print(f"Error deleting user: {e}")

    return redirect(url_for("dashboard"))

# ---------- ACL PAGE ----------
@app.route("/acl/<username>", methods=["GET", "POST"])
def acl(username):
    if "role" not in session or session.get("role") != "admin":
        return "Access Denied", 403
    if is_forbidden_username(username):
        return "Forbidden username.", 400

    message = ""
    existing = load_acl_from_db(username)
    initial_text = "\n".join(
        f"{dst} {p1}" if p1 == p2 else f"{dst} {p1}-{p2}"
        for (dst, p1, p2) in existing
    )

    if request.method == "POST":
        text = request.form.get("rules", "")
        parsed = []
        errors = []
        for i, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                dst, pfrom, pto = parse_acl_line(line)
                parsed.append((dst, pfrom, pto))
            except ValueError as ve:
                errors.append(f"Line {i}: {ve}")

        if errors:
            message = "Errors:\n" + "\n".join(errors)
        else:
            save_acl_to_db(username, parsed)
            try:
                apply_acl(username)
                message = "ACL updated and applied."
            except Exception as e:
                message = f"Saved, but failed to apply on server: {e}"

        initial_text = "\n".join(
            f"{dst} {p1}" if p1 == p2 else f"{dst} {p1}-{p2}"
            for (dst, p1, p2) in parsed
        )

    return render_template("acl.html", username=username, rules_text=initial_text, message=message)

# ---------- ADMIN PASSWORD CHANGE ----------
@app.route("/change_password", methods=["GET", "POST"])
def change_password():
    if "user" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    message = ""
    if request.method == "POST":
        current_pass = request.form["current_pass"].encode("utf-8")
        new_pass     = request.form["new_pass"].encode("utf-8")
        confirm_pass = request.form["confirm_pass"].encode("utf-8")

        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT password FROM web_users WHERE username=?", ("Admin",))
        row = c.fetchone()

        if not row or not bcrypt.checkpw(current_pass, row[0].encode("utf-8")):
            message = "Current password is incorrect."
        elif new_pass != confirm_pass:
            message = "New passwords do not match."
        else:
            strength = password_strength(new_pass.decode("utf-8"))
            if strength == "weak":
                message = "Password too weak. Use upper/lowercase, number, and special char."
            else:
                hashed = bcrypt.hashpw(new_pass, bcrypt.gensalt()).decode("utf-8")
                c.execute("UPDATE web_users SET password=? WHERE username=?", (hashed, "Admin"))
                conn.commit()
                conn.close()
                return render_template("change_admin_password.html", message="Password changed successfully.", success=True)
        conn.close()

    return render_template("change_admin_password.html", message=message)

# ---------- RUN ----------
if __name__ == "__main__":
    # Runs with self-signed certs created in the Dockerfile
    app.run(host="0.0.0.0", port=443, ssl_context=("/certs/cert.pem", "/certs/key.pem"))

