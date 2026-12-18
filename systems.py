#!/usr/bin/env python3
"""Projects (systems), assets, trust boundaries and data flows."""
import sqlite3

import db as dbmod

METHODOLOGIES = ("STRIDE", "STRIDE+DREAD", "attack-tree", "custom")
PROJECT_STATUSES = ("draft", "in_review", "approved", "archived")
ASSET_TYPES = ("actor", "process", "data_store", "external_service", "device", "other")
CRITICALITIES = ("low", "medium", "high", "critical")
DATA_CLASSES = ("public", "internal", "confidential", "restricted")


def _clean(value, label, required=True):
    v = str(value or "").strip()
    if required and not v:
        raise ValueError(f"{label} is required")
    return v


def _choice(value, options, label):
    v = str(value or "").strip()
    if v not in options:
        raise ValueError(f"{label} must be one of: {', '.join(options)}")
    return v


# ------------------------------------------------------------------ projects
def add_project(conn, name, description="", owner="", methodology="STRIDE",
                status="draft"):
    name = _clean(name, "project name")
    methodology = _choice(methodology, METHODOLOGIES, "methodology")
    status = _choice(status, PROJECT_STATUSES, "status")
    try:
        cur = conn.execute(
            "INSERT INTO projects (name, description, owner, methodology, status)"
            " VALUES (?,?,?,?,?)",
            (name, _clean(description, "description", False),
             _clean(owner, "owner", False), methodology, status))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"project already exists: {name}") from None
    dbmod.audit(conn, "project_added", name)
    return cur.lastrowid


def get_project(conn, project_id):
    return conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()


def get_project_by_name(conn, name):
    return conn.execute("SELECT * FROM projects WHERE name=?",
                        (str(name).strip(),)).fetchone()


def list_projects(conn, search=""):
    q = f"%{str(search).strip()}%"
    return conn.execute(
        "SELECT p.*, (SELECT COUNT(*) FROM threats t WHERE t.project_id=p.id)"
        " AS threat_count, (SELECT COUNT(*) FROM assets a WHERE a.project_id=p.id)"
        " AS asset_count FROM projects p WHERE p.name LIKE ? OR p.description LIKE ?"
        " ORDER BY p.name", (q, q)).fetchall()


def set_project_status(conn, project_id, status):
    status = _choice(status, PROJECT_STATUSES, "status")
    if get_project(conn, project_id) is None:
        raise ValueError("project not found")
    conn.execute("UPDATE projects SET status=? WHERE id=?", (status, project_id))
    conn.commit()
    dbmod.audit(conn, "project_status", f"project {project_id} -> {status}")


def delete_project(conn, project_id):
    if get_project(conn, project_id) is None:
        raise ValueError("project not found")
    conn.execute("DELETE FROM projects WHERE id=?", (project_id,))
    conn.commit()
    dbmod.audit(conn, "project_deleted", f"project {project_id}")


def _require_project(conn, project_id):
    if get_project(conn, project_id) is None:
        raise ValueError("project not found")
    return int(project_id)


# -------------------------------------------------------------------- assets
def add_asset(conn, project_id, name, asset_type="process",
              criticality="medium", description=""):
    project_id = _require_project(conn, project_id)
    name = _clean(name, "asset name")
    asset_type = _choice(asset_type, ASSET_TYPES, "asset_type")
    criticality = _choice(criticality, CRITICALITIES, "criticality")
    try:
        cur = conn.execute(
            "INSERT INTO assets (project_id, name, asset_type, criticality, description)"
            " VALUES (?,?,?,?,?)",
            (project_id, name, asset_type, criticality,
             _clean(description, "description", False)))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"asset already exists in this project: {name}") from None
    dbmod.audit(conn, "asset_added", name)
    return cur.lastrowid


def list_assets(conn, project_id=None, search=""):
    q = f"%{str(search).strip()}%"
    sql = ("SELECT a.*, p.name AS project_name FROM assets a"
           " JOIN projects p ON p.id=a.project_id"
           " WHERE (a.name LIKE ? OR a.description LIKE ?)")
    args = [q, q]
    if project_id:
        sql += " AND a.project_id=?"
        args.append(int(project_id))
    return conn.execute(sql + " ORDER BY p.name, a.name", args).fetchall()


def get_asset(conn, asset_id):
    return conn.execute("SELECT * FROM assets WHERE id=?", (asset_id,)).fetchone()


def delete_asset(conn, asset_id):
    if get_asset(conn, asset_id) is None:
        raise ValueError("asset not found")
    conn.execute("DELETE FROM assets WHERE id=?", (asset_id,))
    conn.commit()
    dbmod.audit(conn, "asset_deleted", f"asset {asset_id}")


# ----------------------------------------------------------- trust boundaries
def add_boundary(conn, project_id, name, description=""):
    project_id = _require_project(conn, project_id)
    name = _clean(name, "boundary name")
    try:
        cur = conn.execute(
            "INSERT INTO trust_boundaries (project_id, name, description) VALUES (?,?,?)",
            (project_id, name, _clean(description, "description", False)))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"boundary already exists in this project: {name}") from None
    dbmod.audit(conn, "boundary_added", name)
    return cur.lastrowid


def list_boundaries(conn, project_id=None):
    sql = ("SELECT b.*, p.name AS project_name FROM trust_boundaries b"
           " JOIN projects p ON p.id=b.project_id")
    args = []
    if project_id:
        sql += " WHERE b.project_id=?"
        args.append(int(project_id))
    return conn.execute(sql + " ORDER BY p.name, b.name", args).fetchall()


def delete_boundary(conn, boundary_id):
    row = conn.execute("SELECT * FROM trust_boundaries WHERE id=?",
                       (boundary_id,)).fetchone()
    if row is None:
        raise ValueError("boundary not found")
    conn.execute("DELETE FROM trust_boundaries WHERE id=?", (boundary_id,))
    conn.commit()
    dbmod.audit(conn, "boundary_deleted", row["name"])


# ---------------------------------------------------------------- data flows
def _asset_in_project(conn, asset_id, project_id, label):
    if asset_id in (None, ""):
        return None
    asset = get_asset(conn, int(asset_id))
    if asset is None:
        raise ValueError(f"{label} asset not found")
    if asset["project_id"] != project_id:
        raise ValueError(f"{label} asset belongs to another project")
    return int(asset_id)


def add_flow(conn, project_id, name, source_asset_id=None, dest_asset_id=None,
             boundary_id=None, protocol="", data_class="internal",
             encrypted=False, description=""):
    project_id = _require_project(conn, project_id)
    name = _clean(name, "flow name")
    data_class = _choice(data_class, DATA_CLASSES, "data_class")
    source = _asset_in_project(conn, source_asset_id, project_id, "source")
    dest = _asset_in_project(conn, dest_asset_id, project_id, "destination")
    if source is not None and source == dest:
        raise ValueError("source and destination must be different assets")
    boundary = None
    if boundary_id not in (None, ""):
        row = conn.execute("SELECT * FROM trust_boundaries WHERE id=?",
                           (int(boundary_id),)).fetchone()
        if row is None:
            raise ValueError("boundary not found")
        if row["project_id"] != project_id:
            raise ValueError("boundary belongs to another project")
        boundary = int(boundary_id)
    try:
        cur = conn.execute(
            "INSERT INTO data_flows (project_id, name, source_asset_id,"
            " dest_asset_id, boundary_id, protocol, data_class, encrypted,"
            " description) VALUES (?,?,?,?,?,?,?,?,?)",
            (project_id, name, source, dest, boundary,
             _clean(protocol, "protocol", False), data_class,
             1 if encrypted in (True, 1, "1", "yes", "on") else 0,
             _clean(description, "description", False)))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ValueError(f"flow already exists in this project: {name}") from None
    dbmod.audit(conn, "flow_added", name)
    return cur.lastrowid


def list_flows(conn, project_id=None, search=""):
    q = f"%{str(search).strip()}%"
    sql = ("SELECT f.*, p.name AS project_name, s.name AS source_name,"
           " d.name AS dest_name, b.name AS boundary_name FROM data_flows f"
           " JOIN projects p ON p.id=f.project_id"
           " LEFT JOIN assets s ON s.id=f.source_asset_id"
           " LEFT JOIN assets d ON d.id=f.dest_asset_id"
           " LEFT JOIN trust_boundaries b ON b.id=f.boundary_id"
           " WHERE (f.name LIKE ? OR f.protocol LIKE ?)")
    args = [q, q]
    if project_id:
        sql += " AND f.project_id=?"
        args.append(int(project_id))
    return conn.execute(sql + " ORDER BY p.name, f.name", args).fetchall()


def get_flow(conn, flow_id):
    return conn.execute("SELECT * FROM data_flows WHERE id=?", (flow_id,)).fetchone()


def delete_flow(conn, flow_id):
    if get_flow(conn, flow_id) is None:
        raise ValueError("flow not found")
    conn.execute("DELETE FROM data_flows WHERE id=?", (flow_id,))
    conn.commit()
    dbmod.audit(conn, "flow_deleted", f"flow {flow_id}")


def unencrypted_sensitive_flows(conn, project_id=None):
    """Confidential/restricted flows that are not marked encrypted."""
    return [f for f in list_flows(conn, project_id)
            if not f["encrypted"] and f["data_class"] in ("confidential", "restricted")]
