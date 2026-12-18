#!/usr/bin/env python3
"""Attack trees: goal / AND / OR / leaf nodes hanging off a threat.

A tree sketches how an attacker goal could be reached (for a system
you own, so you can defend it). AND = every child needed,
OR = any one child is enough, leaf = a concrete step.
"""
import db as dbmod
import systems
import threats as threatmod

NODE_TYPES = ("goal", "and", "or", "leaf")


def add_node(conn, threat_id, label, node_type="leaf", parent_id=None, notes=""):
    if threatmod.get_threat(conn, threat_id) is None:
        raise ValueError("threat not found")
    label = systems._clean(label, "node label")
    node_type = systems._choice(node_type, NODE_TYPES, "node_type")
    parent = None
    if parent_id not in (None, ""):
        row = get_node(conn, int(parent_id))
        if row is None:
            raise ValueError("parent node not found")
        if row["threat_id"] != int(threat_id):
            raise ValueError("parent node belongs to another threat's tree")
        parent = int(parent_id)
    elif node_type != "goal":
        # non-goal nodes need a parent once a goal exists for this threat
        goal = conn.execute(
            "SELECT id FROM attack_nodes WHERE threat_id=? AND node_type='goal'",
            (threat_id,)).fetchone()
        if goal is not None:
            raise ValueError("non-goal nodes need a parent node")
    cur = conn.execute(
        "INSERT INTO attack_nodes (threat_id, parent_id, label, node_type, notes)"
        " VALUES (?,?,?,?,?)",
        (int(threat_id), parent, label, node_type, str(notes or "").strip()))
    conn.commit()
    dbmod.audit(conn, "attack_node_added", label)
    return cur.lastrowid


def get_node(conn, node_id):
    return conn.execute("SELECT * FROM attack_nodes WHERE id=?",
                        (node_id,)).fetchone()


def list_nodes(conn, threat_id):
    return conn.execute(
        "SELECT * FROM attack_nodes WHERE threat_id=? ORDER BY id",
        (threat_id,)).fetchall()


def tree_lines(conn, threat_id):
    """Indented text lines: [(depth, node_dict), ...] depth-first."""
    nodes = [dict(n) for n in list_nodes(conn, threat_id)]
    children = {}
    roots = []
    for node in nodes:
        if node["parent_id"] is None:
            roots.append(node)
        else:
            children.setdefault(node["parent_id"], []).append(node)
    lines = []

    def walk(node, depth):
        lines.append((depth, node))
        for child in children.get(node["id"], []):
            walk(child, depth + 1)

    for root in roots:
        walk(root, 0)
    return lines


def render_text(conn, threat_id):
    lines = tree_lines(conn, threat_id)
    if not lines:
        return "(no attack tree yet)"
    return "\n".join(
        f"{'  ' * depth}- [{node['node_type'].upper()}] {node['label']}"
        for depth, node in lines)


def tree_stats(conn, threat_id):
    nodes = list_nodes(conn, threat_id)
    lines = tree_lines(conn, threat_id)
    return {
        "nodes": len(nodes),
        "leaves": sum(1 for n in nodes if n["node_type"] == "leaf"),
        "and_nodes": sum(1 for n in nodes if n["node_type"] == "and"),
        "or_nodes": sum(1 for n in nodes if n["node_type"] == "or"),
        "max_depth": max((d for d, _ in lines), default=0),
    }


def delete_node(conn, node_id):
    row = get_node(conn, node_id)
    if row is None:
        raise ValueError("node not found")
    conn.execute("DELETE FROM attack_nodes WHERE id=?", (node_id,))
    conn.commit()
    dbmod.audit(conn, "attack_node_deleted", row["label"])
