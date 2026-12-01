import sqlite3
from config import DB_NAME

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            real_ip TEXT,
            username TEXT,
            password TEXT,
            country TEXT,
            isp TEXT,
            domain TEXT,
            usage_type TEXT,
            total_reports INTEGER,
            last_reported TEXT,
            abuse_score INTEGER,
            risk_level TEXT,
            brute_force TEXT,
            timestamp TEXT
        )
    """)

    conn.commit()
    conn.close()