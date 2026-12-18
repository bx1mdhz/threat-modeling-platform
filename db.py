#!/usr/bin/env python3
"""SQLite store for the Threat Modeling Platform.

Tables: projects (systems), assets, trust_boundaries, data_flows,
threats (STRIDE), mitigations, threat_mitigations (links),
attack_nodes (attack trees), audit_log (history).

For systems you OWN or are authorised to model only. It records only
data you enter yourself — it never scans, connects to, or attacks
any system, and works fully offline.
"""
import os
import sqlite3
from datetime import date

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.path.join(BASE_DIR, "threat_model.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    methodology TEXT NOT NULL DEFAULT 'STRIDE'
        CHECK (methodology IN ('STRIDE','STRIDE+DREAD','attack-tree','custom')),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft','in_review','approved','archived')),
    created_at TEXT NOT NULL DEFAULT (date('now'))
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    asset_type TEXT NOT NULL DEFAULT 'process'
        CHECK (asset_type IN ('actor','process','data_store','external_service','device','other')),
    criticality TEXT NOT NULL DEFAULT 'medium'
        CHECK (criticality IN ('low','medium','high','critical')),
    description TEXT NOT NULL DEFAULT '',
    UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS trust_boundaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS data_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    source_asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    dest_asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    boundary_id INTEGER REFERENCES trust_boundaries(id) ON DELETE SET NULL,
    protocol TEXT NOT NULL DEFAULT '',
    data_class TEXT NOT NULL DEFAULT 'internal'
        CHECK (data_class IN ('public','internal','confidential','restricted')),
    encrypted INTEGER NOT NULL DEFAULT 0 CHECK (encrypted IN (0,1)),
    description TEXT NOT NULL DEFAULT '',
    UNIQUE(project_id, name)
);
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    flow_id INTEGER REFERENCES data_flows(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    stride TEXT NOT NULL DEFAULT 'tampering'
        CHECK (stride IN ('spoofing','tampering','repudiation',
               'information_disclosure','denial_of_service',
               'elevation_of_privilege')),
    description TEXT NOT NULL DEFAULT '',
    likelihood INTEGER NOT NULL DEFAULT 3 CHECK (likelihood BETWEEN 1 AND 5),
    impact INTEGER NOT NULL DEFAULT 3 CHECK (impact BETWEEN 1 AND 5),
    residual_likelihood INTEGER NOT NULL DEFAULT 3
        CHECK (residual_likelihood BETWEEN 1 AND 5),
    residual_impact INTEGER NOT NULL DEFAULT 3
        CHECK (residual_impact BETWEEN 1 AND 5),
    dread_damage INTEGER CHECK (dread_damage BETWEEN 1 AND 10),
    dread_repro INTEGER CHECK (dread_repro BETWEEN 1 AND 10),
    dread_exploit INTEGER CHECK (dread_exploit BETWEEN 1 AND 10),
    dread_users INTEGER CHECK (dread_users BETWEEN 1 AND 10),
    dread_discover INTEGER CHECK (dread_discover BETWEEN 1 AND 10),
    status TEXT NOT NULL DEFAULT 'identified'
        CHECK (status IN ('identified','analyzing','mitigating',
               'mitigated','accepted','closed')),
    owner TEXT NOT NULL DEFAULT '',
    review_date TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (date('now')),
    UNIQUE(project_id, title)
);
CREATE TABLE IF NOT EXISTS mitigations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    mitigation_type TEXT NOT NULL DEFAULT 'preventive'
        CHECK (mitigation_type IN ('preventive','detective','corrective')),
    effectiveness TEXT NOT NULL DEFAULT 'medium'
        CHECK (effectiveness IN ('ineffective','low','medium','high')),
    status TEXT NOT NULL DEFAULT 'planned'
        CHECK (status IN ('planned','in_progress','implemented','retired')),
    owner TEXT NOT NULL DEFAULT '',
    due_date TEXT,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (date('now'))
);
CREATE TABLE IF NOT EXISTS threat_mitigations (
    threat_id INTEGER NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    mitigation_id INTEGER NOT NULL REFERENCES mitigations(id) ON DELETE CASCADE,
    PRIMARY KEY (threat_id, mitigation_id)
);
CREATE TABLE IF NOT EXISTS attack_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id INTEGER NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    parent_id INTEGER REFERENCES attack_nodes(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    node_type TEXT NOT NULL DEFAULT 'leaf'
        CHECK (node_type IN ('goal','and','or','leaf')),
    notes TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def get_db(path=None):
    conn = sqlite3.connect(path or DEFAULT_DB)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    init_db(conn)
    return conn


def init_db(conn):
    conn.executescript(SCHEMA)
    conn.commit()


def audit(conn, action, detail="", actor=""):
    conn.execute("INSERT INTO audit_log (action, detail, actor) VALUES (?,?,?)",
                 (action, detail, actor))
    conn.commit()


def recent_audit(conn, limit=10):
    return conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def parse_date(value):
    """Parse YYYY-MM-DD -> date, or None for empty. Raises ValueError."""
    if value is None or value == "":
        return None
    if isinstance(value, date):
        return value
    return date.fromisoformat(str(value).strip())
