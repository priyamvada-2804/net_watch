
import os
import sys
import sqlite3

PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

sys.path.insert(0, PROJECT_ROOT)

from backend.database import DATABASE_PATH

conn = sqlite3.connect(DATABASE_PATH)
cursor = conn.cursor()

print("\n========== NETWATCH DATABASE REPORT ==========")
print("Database:", DATABASE_PATH)

cursor.execute("""
    SELECT name
    FROM sqlite_master
    WHERE type = 'table'
    AND name NOT LIKE 'sqlite_%'
    ORDER BY name
""")

tables = [row[0] for row in cursor.fetchall()]

print("\nTOTAL TABLES:", len(tables))

for table in tables:
    print("\n--------------------------------")
    print("TABLE:", table)

    cursor.execute(f'PRAGMA table_info("{table}")')
    columns = cursor.fetchall()

    print("COLUMNS:")

    for column in columns:
        print("  -", column[1])

    cursor.execute(f'SELECT COUNT(*) FROM "{table}"')
    count = cursor.fetchone()[0]

    print("RECORD COUNT:", count)

print("\n========== VERIFICATION COMPLETE ==========")

conn.close()
