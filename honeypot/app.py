from flask import Flask, request, render_template, redirect, Response
import sqlite3
from datetime import datetime, timedelta
import csv
import io

from config import DB_NAME
from database import init_db
from threat_intel import check_ip

app = Flask(__name__)


# ------------------ GET REAL CLIENT IP ------------------
def get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()

    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip.strip()

    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip.strip()

    return request.remote_addr


# ------------------ BRUTE FORCE DETECTION ------------------
def detect_bruteforce(real_ip):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    two_minutes_ago = datetime.now() - timedelta(minutes=2)

    cursor.execute("""
        SELECT COUNT(*) FROM logs
        WHERE real_ip = ? AND timestamp >= ?
    """, (real_ip, str(two_minutes_ago)))

    attempts = cursor.fetchone()[0]
    conn.close()

    if attempts >= 2:
        return "YES"

    return "NO"


# ------------------ LOGIN HONEYPOT ------------------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        local_ip = request.remote_addr
        real_ip = get_client_ip()

        intel = check_ip(real_ip)
        brute_force = detect_bruteforce(real_ip)

        if brute_force == "YES":
            print(f"[!] BRUTE FORCE DETECTED from {real_ip}")

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO logs (
                ip, real_ip, username, password,
                country, isp, domain, usage_type,
                total_reports, last_reported, abuse_score,
                risk_level, brute_force, timestamp
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            local_ip,
            real_ip,
            username,
            password,
            intel["country"],
            intel["isp"],
            intel["domain"],
            intel["usage_type"],
            intel["total_reports"],
            intel["last_reported"],
            intel["abuse_score"],
            intel["risk_level"],
            brute_force,
            str(datetime.now())
        ))

        conn.commit()
        conn.close()

        return redirect("/")

    return render_template("login.html")


# ------------------ ADMIN PANEL ------------------
@app.route("/admin")
def admin():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM logs ORDER BY id DESC")
    logs = cursor.fetchall()
    conn.close()

    return render_template("admin.html", logs=logs)


# ------------------ LIVE ATTACK MONITOR ------------------
@app.route("/live")
def live():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT id, real_ip, username, password,
               country, isp, abuse_score,
               risk_level, brute_force, timestamp
        FROM logs
        ORDER BY id DESC
        LIMIT 20
    """)

    logs = cursor.fetchall()
    conn.close()

    return render_template("live.html", logs=logs)


# ------------------ DASHBOARD ------------------
@app.route("/dashboard")
def dashboard():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT country, COUNT(*) FROM logs GROUP BY country")
    country_data = cursor.fetchall()

    cursor.execute("SELECT risk_level, COUNT(*) FROM logs GROUP BY risk_level")
    risk_data = cursor.fetchall()

    cursor.execute("SELECT DATE(timestamp), COUNT(*) FROM logs GROUP BY DATE(timestamp)")
    time_data = cursor.fetchall()

    cursor.execute("SELECT real_ip, COUNT(*) FROM logs GROUP BY real_ip ORDER BY COUNT(*) DESC LIMIT 5")
    top_ips = cursor.fetchall()

    conn.close()

    return render_template(
        "dashboard.html",
        country_data=country_data,
        risk_data=risk_data,
        time_data=time_data,
        top_ips=top_ips
    )


# ------------------ MANUAL IP CHECK ------------------
@app.route("/check-ip", methods=["GET", "POST"])
def manual_check():
    result = None
    ip = None

    if request.method == "POST":
        ip = request.form.get("ip")
        result = check_ip(ip)

    return render_template("check_ip.html", result=result, ip=ip)


# ------------------ CSV / EXCEL DOWNLOAD ------------------
@app.route("/export")
def export_csv():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM logs")
    data = cursor.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID",
        "Local IP",
        "Real IP",
        "Username",
        "Password",
        "Country",
        "ISP",
        "Domain",
        "Usage Type",
        "Total Reports",
        "Last Reported",
        "Abuse Score",
        "Risk Level",
        "Brute Force",
        "Timestamp"
    ])

    writer.writerows(data)

    response = Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition": "attachment; filename=honeypot_report.csv"
        }
    )

    return response


# ------------------ RUN APP ------------------
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)