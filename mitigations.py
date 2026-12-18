#!/usr/bin/env python3
"""Mitigations / controls linked to threats (many-to-many)."""
import sqlite3
from datetime import date

import db as dbmod
import systems
import threats as threatmod

TYPES = ("preventive", "detective", "corrective")
EFFECTIVENESS = ("ineffective", "low", "medium", "high")
STATUSES = ("planned", "in_progress", "implemented", "retired")


def add_mitigation(conn, name, mitigation_type="preventive",
                   effectiveness="medium", status="planned", owner="",
                   due_date=None, description=""):
    name = systems._clean(name, "mitigation name")
    mitigation_type = systems._choice(mitigation_type, TYPES, "mitigation_type")
    effectiveness = systems._choice(effectiveness, EFFECTIVENESS, "effectiveness")
    status = systems._choice(status, STATUSES, "status")
    due = dbmod.parse_date(due_date)
    try:
        cur = conn.execute(
            "INSERT INTO mitigations (name, mitigation_type, effectiveness,"
            " status, owner, due_date, description) VALUES (?,?,?,?,?,?,?)",
            (name, mitigation_type, effectiveness, status,
             str(owner or "").strip(), due.isoformat() if due else None,
             str(description or "").strip()))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"mitigation already exists: {name}") from None
    dbmod.audit(conn, "mitigation_added", name)
    return cur.lastrowid


def get_mitigation(conn, mitigation_id):
    return conn.execute("SELECT * FROM mitigations WHERE id=?",
                        (mitigation_id,)).fetchone()


def annotate(row, today=None):
    item = dict(row)
    item["overdue"] = bool(today and row["due_date"]
                           and row["status"] in ("planned", "in_progress")
                           and row["due_date"] < str(today))
    return item


def list_mitigations(conn, search="", status="", today=None):
    q = f"%{str(search).strip()}%"
    sql = ("SELECT m.*, (SELECT COUNT(*) FROM threat_mitigations tm"
           " WHERE tm.mitigation_id=m.id) AS threat_count FROM mitigations m"
           " WHERE (m.name LIKE ? OR m.description LIKE ? OR m.owner LIKE ?)")
    args = [q, q, q]
    if status:
        sql += " AND m.status=?"
        args.append(systems._choice(status, STATUSES, "status"))
    rows = conn.execute(sql + " ORDER BY m.name", args).fetchall()
    return [annotate(r, today) for r in rows]


def set_status(conn, mitigation_id, status):
    if get_mitigation(conn, mitigation_id) is None:
        raise ValueError("mitigation not found")
    status = systems._choice(status, STATUSES, "status")
    conn.execute("UPDATE mitigations SET status=? WHERE id=?",
                 (status, mitigation_id))
    conn.commit()
    dbmod.audit(conn, "mitigation_status", f"mitigation {mitigation_id} -> {status}")


def delete_mitigation(conn, mitigation_id):
    row = get_mitigation(conn, mitigation_id)
    if row is None:
        raise ValueError("mitigation not found")
    conn.execute("DELETE FROM mitigations WHERE id=?", (mitigation_id,))
    conn.commit()
    dbmod.audit(conn, "mitigation_deleted", row["name"])


def link(conn, threat_id, mitigation_id):
    if threatmod.get_threat(conn, threat_id) is None:
        raise ValueError("threat not found")
    if get_mitigation(conn, mitigation_id) is None:
        raise ValueError("mitigation not found")
    try:
        conn.execute("INSERT INTO threat_mitigations VALUES (?,?)",
                     (int(threat_id), int(mitigation_id)))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError("mitigation is already linked to this threat") from None
    dbmod.audit(conn, "mitigation_linked",
                f"mitigation {mitigation_id} -> threat {threat_id}")


def unlink(conn, threat_id, mitigation_id):
    cur = conn.execute(
        "DELETE FROM threat_mitigations WHERE threat_id=? AND mitigation_id=?",
        (int(threat_id), int(mitigation_id)))
    conn.commit()
    if cur.rowcount == 0:
        raise ValueError("link not found")
    dbmod.audit(conn, "mitigation_unlinked",
                f"mitigation {mitigation_id} -x threat {threat_id}")


def mitigations_for_threat(conn, threat_id, today=None):
    rows = conn.execute(
        "SELECT m.* FROM mitigations m JOIN threat_mitigations tm"
        " ON tm.mitigation_id=m.id WHERE tm.threat_id=? ORDER BY m.name",
        (threat_id,)).fetchall()
    return [annotate(r, today) for r in rows]


def threats_for_mitigation(conn, mitigation_id):
    rows = conn.execute(
        "SELECT t.* FROM threats t JOIN threat_mitigations tm"
        " ON tm.threat_id=t.id WHERE tm.mitigation_id=? ORDER BY t.title",
        (mitigation_id,)).fetchall()
    return [threatmod.annotate(r) for r in rows]


def overdue_mitigations(conn, today=None):
    today = str(today or date.today().isoformat())
    return [m for m in list_mitigations(conn, today=today) if m["overdue"]]
