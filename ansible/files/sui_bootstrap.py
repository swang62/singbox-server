#!/usr/bin/env python3
import os
import sqlite3
import sys


def main():
    if len(sys.argv) != 4:
        print(
            "usage: sui_bootstrap.py /path/to/s-ui.db panel_hostname proxy_hostname",
            file=sys.stderr,
        )
        return 2

    db_path, web_domain, sub_domain = sys.argv[1:4]
    if not os.path.isfile(db_path):
        print(f"database not found: {db_path}", file=sys.stderr)
        return 1
    if not web_domain or not sub_domain:
        print("panel_hostname and proxy_hostname are required", file=sys.stderr)
        return 1

    settings = {
        "webListen": "127.0.0.1",
        "webPort": "2095",
        "webPath": "/app/",
        "webDomain": web_domain,
        "subListen": "127.0.0.1",
        "subPort": "2096",
        "subPath": "/sub/",
        "subDomain": sub_domain,
    }

    connection = sqlite3.connect(db_path, timeout=10)
    try:
        connection.execute("PRAGMA busy_timeout = 10000")
        columns = {row[1] for row in connection.execute("PRAGMA table_info(settings)")}
        if not {"key", "value"}.issubset(columns):
            print("settings table is missing key or value columns", file=sys.stderr)
            return 1

        changed = False
        with connection:
            for key, value in settings.items():
                rows = connection.execute(
                    'SELECT value FROM settings WHERE "key" = ?', (key,)
                ).fetchall()
                if not rows:
                    connection.execute(
                        'INSERT INTO settings ("key", value) VALUES (?, ?)',
                        (key, value),
                    )
                    changed = True
                elif any(row[0] != value for row in rows):
                    connection.execute(
                        'UPDATE settings SET value = ? WHERE "key" = ?',
                        (value, key),
                    )
                    changed = True
    finally:
        connection.close()

    print("changed" if changed else "unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
