#!/usr/bin/env python3
# Initial schema bootstrap for isolated fresh installs.
from pathlib import Path
import sqlite3


def initialize_nodes_db(path: Path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as conn:
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('''CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            protocol TEXT NOT NULL,
            server TEXT NOT NULL,
            server_port INTEGER NOT NULL,
            outbound_json TEXT NOT NULL,
            exit_ip TEXT,
            country_code TEXT,
            country_name TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            enabled INTEGER NOT NULL DEFAULT 1,
            group_id INTEGER,
            checked_at TEXT,
            last_success_at TEXT,
            created_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL
        )''')
        cols = {r[1] for r in conn.execute('PRAGMA table_info(nodes)')}
        if 'enabled' not in cols:
            conn.execute('ALTER TABLE nodes ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1')
        if 'group_id' not in cols:
            conn.execute('ALTER TABLE nodes ADD COLUMN group_id INTEGER')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_nodes_country ON nodes(country_code)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status)')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_nodes_group ON nodes(group_id)')
        conn.execute('''CREATE TABLE IF NOT EXISTS country_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            country_code TEXT NOT NULL UNIQUE,
            created_at TEXT NOT NULL
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS country_selections (
            group_id INTEGER PRIMARY KEY,
            node_id INTEGER NOT NULL,
            selected_at TEXT NOT NULL,
            FOREIGN KEY(group_id) REFERENCES country_groups(id) ON DELETE CASCADE,
            FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
        )''')
        conn.execute('''CREATE TABLE IF NOT EXISTS upstream_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profile_key TEXT NOT NULL UNIQUE,
            group_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            node_id INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(group_id, name),
            FOREIGN KEY(group_id) REFERENCES country_groups(id) ON DELETE CASCADE,
            FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE
        )''')
        conn.execute('''INSERT OR IGNORE INTO upstream_profiles
            (profile_key, group_id, name, node_id, enabled, created_at, updated_at)
            SELECT 'default-' || cs.group_id, cs.group_id, '上游1', cs.node_id, 1,
                   cs.selected_at, cs.selected_at
            FROM country_selections cs
        ''')
        conn.execute('CREATE INDEX IF NOT EXISTS idx_upstream_profiles_group ON upstream_profiles(group_id, enabled)')
        conn.execute('''CREATE TABLE IF NOT EXISTS proxy_endpoints (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            group_id INTEGER NOT NULL,
            protocol TEXT NOT NULL CHECK(protocol IN ('socks5','http')),
            enabled INTEGER NOT NULL DEFAULT 0,
            listen_host TEXT NOT NULL DEFAULT '127.0.0.1',
            listen_port INTEGER,
            username TEXT NOT NULL DEFAULT 'localproxy',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE(group_id, protocol),
            FOREIGN KEY(group_id) REFERENCES country_groups(id) ON DELETE CASCADE
        )''')
        endpoint_cols = {r[1] for r in conn.execute('PRAGMA table_info(proxy_endpoints)')}
        for column, definition in (
            ('internal_enabled', 'INTEGER NOT NULL DEFAULT 0'),
            ('internal_port', 'INTEGER'),
            ('external_enabled', 'INTEGER NOT NULL DEFAULT 0'),
            ('external_port', 'INTEGER'),
        ):
            if column not in endpoint_cols:
                conn.execute(f'ALTER TABLE proxy_endpoints ADD COLUMN {column} {definition}')
        conn.execute("""
            UPDATE proxy_endpoints
            SET internal_enabled=enabled,
                internal_port=COALESCE(internal_port, listen_port)
            WHERE internal_port IS NULL OR internal_enabled=0
        """)
        conn.execute('CREATE INDEX IF NOT EXISTS idx_proxy_endpoints_enabled ON proxy_endpoints(enabled, listen_host, listen_port)')
        conn.commit()


def initialize_account_db(path: Path):
    from account_gateway_multicountry import init_db
    init_db(Path(path))
