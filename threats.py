#!/usr/bin/env python3
"""Threats: STRIDE entries linked to a project, asset and/or data flow,
with likelihood x impact, optional DREAD, residual risk and a status
workflow (identified -> analyzing -> mitigating -> mitigated/accepted
-> closed; reopening a closed threat goes back to identified)."""
import sqlite3
from datetime import date

import db as dbmod
import scoring
import systems

STATUSES = ("identified", "analyzing", "mitigating", "mitigated", "accepted", "closed")
OPEN_STATUSES = ("identified", "analyzing", "mitigating")
TRANSITIONS = {
    "identified": ("analyzing", "mitigating", "accepted", "closed"),
    "analyzing": ("identified", "mitigating", "accepted", "closed"),
    "mitigating": ("analyzing", "mitigated", "accepted", "closed"),
    "mitigated": ("mitigating", "closed"),
    "accepted": ("analyzing", "mitigating", "closed"),
    "closed": ("identified",),
}


def _dread_kwargs(kwargs):
    out = {}
    for field in scoring.DREAD_FIELDS:
        value = kwargs.get(field)
        out[field] = (None if value in (None, "")
                      else scoring.validate_dread(value, field))
    present = [v for v in out.values() if v is not None]
    if present and len(present) != len(out):
        raise ValueError("DREAD needs all five factors, or none")
    return out


def add_threat(conn, project_id, title, stride="tampering", description="",
               asset_id=None, flow_id=None, likelihood=3, impact=3,
               residual_likelihood=None, residual_impact=None,
               status="identified", owner="", review_date=None, notes="",
               **dread):
    systems._require_project(conn, project_id)
    title = systems._clean(title, "threat title")
    stride = scoring.validate_stride(stride)
    if status not in STATUSES:
        raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
    likelihood = scoring.validate_scale(likelihood, "likelihood")
    impact = scoring.validate_scale(impact, "impact")
    res_l = (likelihood if residual_likelihood in (None, "")
             else scoring.validate_scale(residual_likelihood, "residual_likelihood"))
    res_i = (impact if residual_impact in (None, "")
             else scoring.validate_scale(residual_impact, "residual_impact"))
    asset = systems._asset_in_project(conn, asset_id, int(project_id), "threat")
    flow = None
    if flow_id not in (None, ""):
        row = systems.get_flow(conn, int(flow_id))
        if row is None:
            raise ValueError("flow not found")
        if row["project_id"] != int(project_id):
            raise ValueError("flow belongs to another project")
        flow = int(flow_id)
    review = dbmod.parse_date(review_date)
    dread_values = _dread_kwargs(dread)
    try:
        cur = conn.execute(
            "INSERT INTO threats (project_id, asset_id, flow_id, title, stride,"
            " description, likelihood, impact, residual_likelihood,"
            " residual_impact, dread_damage, dread_repro, dread_exploit,"
            " dread_users, dread_discover, status, owner, review_date, notes)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (int(project_id), asset, flow, title, stride,
             str(description or "").strip(), likelihood, impact, res_l, res_i,
             dread_values["dread_damage"], dread_values["dread_repro"],
             dread_values["dread_exploit"], dread_values["dread_users"],
             dread_values["dread_discover"], status,
             str(owner or "").strip(),
             review.isoformat() if review else None,
             str(notes or "").strip()))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"threat already exists in this project: {title}") from None
    dbmod.audit(conn, "threat_added", title)
    return cur.lastrowid


def get_threat(conn, threat_id):
    return conn.execute(
        "SELECT t.*, p.name AS project_name, a.name AS asset_name,"
        " f.name AS flow_name FROM threats t JOIN projects p ON p.id=t.project_id"
        " LEFT JOIN assets a ON a.id=t.asset_id"
        " LEFT JOIN data_flows f ON f.id=t.flow_id WHERE t.id=?",
        (threat_id,)).fetchone()


def annotate(threat, today=None):
    item = dict(threat)
    item.update(scoring.annotate(threat))
    item["is_open"] = threat["status"] in OPEN_STATUSES
    item["overdue_review"] = bool(
        today and threat["review_date"] and item["is_open"]
        and threat["review_date"] < str(today))
    return item


def list_threats(conn, project_id=None, search="", stride="", status="",
                 level="", today=None):
    q = f"%{str(search).strip()}%"
    sql = ("SELECT t.*, p.name AS project_name, a.name AS asset_name,"
           " f.name AS flow_name FROM threats t"
           " JOIN projects p ON p.id=t.project_id"
           " LEFT JOIN assets a ON a.id=t.asset_id"
           " LEFT JOIN data_flows f ON f.id=t.flow_id"
           " WHERE (t.title LIKE ? OR t.description LIKE ? OR t.owner LIKE ?)")
    args = [q, q, q]
    if project_id:
        sql += " AND t.project_id=?"
        args.append(int(project_id))
    if stride:
        sql += " AND t.stride=?"
        args.append(scoring.validate_stride(stride))
    if status:
        if status not in STATUSES:
            raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
        sql += " AND t.status=?"
        args.append(status)
    rows = conn.execute(sql + " ORDER BY t.likelihood*t.impact DESC, t.title",
                        args).fetchall()
    items = [annotate(r, today) for r in rows]
    if level:
        if level not in scoring.LEVELS:
            raise ValueError(f"level must be one of: {', '.join(scoring.LEVELS)}")
        items = [i for i in items if i["inherent_level"] == level]
    return items


def set_status(conn, threat_id, status):
    threat = get_threat(conn, threat_id)
    if threat is None:
        raise ValueError("threat not found")
    if status not in STATUSES:
        raise ValueError(f"status must be one of: {', '.join(STATUSES)}")
    if status == threat["status"]:
        return
    if status not in TRANSITIONS[threat["status"]]:
        raise ValueError(
            f"cannot move a {threat['status']} threat to {status}; allowed: "
            + ", ".join(TRANSITIONS[threat["status"]]))
    conn.execute("UPDATE threats SET status=? WHERE id=?", (status, threat_id))
    conn.commit()
    dbmod.audit(conn, "threat_status", f"{threat['title']} -> {status}")


def set_residual(conn, threat_id, residual_likelihood, residual_impact):
    if get_threat(conn, threat_id) is None:
        raise ValueError("threat not found")
    res_l = scoring.validate_scale(residual_likelihood, "residual_likelihood")
    res_i = scoring.validate_scale(residual_impact, "residual_impact")
    conn.execute("UPDATE threats SET residual_likelihood=?, residual_impact=?"
                 " WHERE id=?", (res_l, res_i, threat_id))
    conn.commit()
    dbmod.audit(conn, "threat_residual", f"threat {threat_id} residual {res_l}x{res_i}")


def set_dread(conn, threat_id, **dread):
    if get_threat(conn, threat_id) is None:
        raise ValueError("threat not found")
    values = _dread_kwargs(dread)
    if all(v is None for v in values.values()):
        raise ValueError("DREAD needs all five factors")
    conn.execute(
        "UPDATE threats SET dread_damage=?, dread_repro=?, dread_exploit=?,"
        " dread_users=?, dread_discover=? WHERE id=?",
        (values["dread_damage"], values["dread_repro"], values["dread_exploit"],
         values["dread_users"], values["dread_discover"], threat_id))
    conn.commit()
    dbmod.audit(conn, "threat_dread", f"threat {threat_id} DREAD set")


def delete_threat(conn, threat_id):
    threat = get_threat(conn, threat_id)
    if threat is None:
        raise ValueError("threat not found")
    conn.execute("DELETE FROM threats WHERE id=?", (threat_id,))
    conn.commit()
    dbmod.audit(conn, "threat_deleted", threat["title"])


def overdue_reviews(conn, today=None):
    today = str(today or date.today().isoformat())
    return [t for t in list_threats(conn, today=today) if t["overdue_review"]]


def threats_without_mitigation(conn, project_id=None):
    items = list_threats(conn, project_id=project_id)
    linked = {r[0] for r in conn.execute(
        "SELECT DISTINCT threat_id FROM threat_mitigations")}
    return [t for t in items if t["is_open"] and t["id"] not in linked]
