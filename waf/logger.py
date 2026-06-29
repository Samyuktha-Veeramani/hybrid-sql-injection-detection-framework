import sqlite3
from datetime import datetime

DB_PATH = "data/attacks.db"

def log_attack(ip, endpoint, payload, rule_score, ml_score, decision, patterns):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO attack_logs
        (timestamp, ip, endpoint, payload, rule_score, ml_score, decision, patterns)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ip,
        endpoint,
        payload,
        rule_score,
        ml_score,
        decision,
        ",".join(patterns)
    ))

    conn.commit()
    conn.close()
