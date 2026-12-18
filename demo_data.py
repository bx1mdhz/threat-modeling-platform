#!/usr/bin/env python3
"""Invented DEMO data: a small Agadir e-commerce shop + a home-lab
system. Everything is labelled DEMO and safe to delete. Idempotent:
loading twice does not duplicate rows."""
from datetime import date, timedelta

import attack_tree
import db as dbmod
import mitigations as mitmod
import systems
import threats as threatmod


def _get_or_add_project(conn, name, **kw):
    row = systems.get_project_by_name(conn, name)
    return row["id"] if row else systems.add_project(conn, name, **kw)


def _asset(conn, pid, name, **kw):
    for a in systems.list_assets(conn, pid):
        if a["name"] == name:
            return a["id"]
    return systems.add_asset(conn, pid, name, **kw)


def _boundary(conn, pid, name, **kw):
    for b in systems.list_boundaries(conn, pid):
        if b["name"] == name:
            return b["id"]
    return systems.add_boundary(conn, pid, name, **kw)


def _flow(conn, pid, name, **kw):
    for f in systems.list_flows(conn, pid):
        if f["name"] == name:
            return f["id"]
    return systems.add_flow(conn, pid, name, **kw)


def _threat(conn, pid, title, **kw):
    for t in threatmod.list_threats(conn, project_id=pid):
        if t["title"] == title:
            return t["id"]
    return threatmod.add_threat(conn, pid, title, **kw)


def _mitigation(conn, name, **kw):
    for m in mitmod.list_mitigations(conn):
        if m["name"] == name:
            return m["id"]
    return mitmod.add_mitigation(conn, name, **kw)


def load_demo(conn, today=None):
    today = dbmod.parse_date(today) or date.today()
    soon = (today + timedelta(days=30)).isoformat()
    overdue = (today - timedelta(days=10)).isoformat()

    pid = _get_or_add_project(
        conn, "DEMO Agadir Shop Web Store",
        description="DEMO: small e-commerce site for a shop in Agadir "
                    "(invented data).",
        owner="DEMO owner", methodology="STRIDE+DREAD", status="in_review")
    customer = _asset(conn, pid, "DEMO Customer browser", asset_type="actor",
                      criticality="medium", description="Shopper on the internet.")
    admin = _asset(conn, pid, "DEMO Shop admin", asset_type="actor",
                   criticality="high", description="Manages products and orders.")
    web = _asset(conn, pid, "DEMO Web storefront", asset_type="process",
                 criticality="high", description="Public website and checkout.")
    api = _asset(conn, pid, "DEMO Orders API", asset_type="process",
                 criticality="critical", description="Handles orders and accounts.")
    db_asset = _asset(conn, pid, "DEMO Orders database", asset_type="data_store",
                      criticality="critical",
                      description="Customers, orders, password hashes.")
    payment = _asset(conn, pid, "DEMO Payment provider",
                     asset_type="external_service", criticality="high",
                     description="Third-party card payments.")
    _asset(conn, pid, "DEMO Admin laptop", asset_type="device",
           criticality="high", description="Laptop used to manage the shop.")
    internet_b = _boundary(conn, pid, "DEMO Internet boundary",
                           description="Untrusted internet vs our servers.")
    internal_b = _boundary(conn, pid, "DEMO Internal boundary",
                           description="Web tier vs database tier.")
    _boundary(conn, pid, "DEMO Third-party boundary",
              description="Our systems vs the payment provider.")
    browse = _flow(conn, pid, "DEMO Browse and checkout",
                   source_asset_id=customer, dest_asset_id=web,
                   boundary_id=internet_b, protocol="HTTPS",
                   data_class="confidential", encrypted=True,
                   description="Login, cart and checkout pages.")
    orders = _flow(conn, pid, "DEMO Storefront to API",
                   source_asset_id=web, dest_asset_id=api,
                   boundary_id=internal_b, protocol="HTTPS",
                   data_class="confidential", encrypted=True)
    dbflow = _flow(conn, pid, "DEMO API to database",
                   source_asset_id=api, dest_asset_id=db_asset,
                   boundary_id=internal_b, protocol="SQL/TLS",
                   data_class="restricted", encrypted=True)
    pay = _flow(conn, pid, "DEMO Payment request",
                source_asset_id=api, dest_asset_id=payment,
                protocol="HTTPS", data_class="restricted", encrypted=True)
    _flow(conn, pid, "DEMO Admin management",
          source_asset_id=admin, dest_asset_id=web, boundary_id=internet_b,
          protocol="HTTPS", data_class="confidential", encrypted=True)
    _flow(conn, pid, "DEMO Nightly backup copy",
          source_asset_id=db_asset, dest_asset_id=api,
          protocol="FTP", data_class="restricted", encrypted=False,
          description="DEMO bad example: backup over plain FTP.")

    t_spoof = _threat(
        conn, pid, "DEMO Attacker logs in as admin (weak password)",
        stride="spoofing", asset_id=web, flow_id=browse, likelihood=4, impact=5,
        residual_likelihood=2, residual_impact=5, status="mitigating",
        owner="DEMO owner", review_date=soon,
        description="Credential stuffing against the admin login.",
        dread_damage=9, dread_repro=8, dread_exploit=7, dread_users=6,
        dread_discover=8)
    t_tamper = _threat(
        conn, pid, "DEMO Customer changes order price in the browser",
        stride="tampering", asset_id=api, flow_id=orders, likelihood=3, impact=4,
        residual_likelihood=1, residual_impact=4, status="analyzing",
        owner="DEMO dev", review_date=soon,
        description="Prices must be checked on the server, not the browser.")
    _threat(conn, pid, "DEMO Admin denies changing a refund (no audit log)",
            stride="repudiation", asset_id=api, likelihood=2, impact=3,
            status="identified", owner="DEMO owner")
    t_leak = _threat(
        conn, pid, "DEMO Database leak exposes customer emails",
        stride="information_disclosure", asset_id=db_asset, flow_id=dbflow,
        likelihood=3, impact=5, residual_likelihood=2, residual_impact=4,
        status="mitigating", owner="DEMO dev", review_date=overdue,
        description="SQL injection or stolen backup could leak customer data.",
        dread_damage=9, dread_repro=5, dread_exploit=6, dread_users=9,
        dread_discover=5)
    _threat(conn, pid, "DEMO Checkout flooded during a sale (DoS)",
            stride="denial_of_service", asset_id=web, flow_id=browse,
            likelihood=3, impact=3, status="accepted", owner="DEMO owner")
    t_eop = _threat(
        conn, pid, "DEMO Normal customer becomes admin via API bug",
        stride="elevation_of_privilege", asset_id=api, flow_id=orders,
        likelihood=2, impact=5, residual_likelihood=1, residual_impact=5,
        status="analyzing", owner="DEMO dev", review_date=soon)
    _threat(conn, pid, "DEMO Payment callback faked to mark order paid",
            stride="spoofing", asset_id=api, flow_id=pay, likelihood=2, impact=4,
            status="identified", owner="DEMO dev")
    _threat(conn, pid, "DEMO Backup stolen from unencrypted FTP copy",
            stride="information_disclosure", asset_id=db_asset, likelihood=3,
            impact=4, status="identified", owner="DEMO owner",
            review_date=overdue)

    pid2 = _get_or_add_project(
        conn, "DEMO Home Lab Network",
        description="DEMO: small home lab with a NAS and cameras (invented).",
        owner="DEMO owner", methodology="STRIDE", status="draft")
    nas = _asset(conn, pid2, "DEMO Home NAS", asset_type="data_store",
                 criticality="high", description="Family photos and backups.")
    _asset(conn, pid2, "DEMO IP camera", asset_type="device",
           criticality="medium", description="Front-door camera.")
    _boundary(conn, pid2, "DEMO Home LAN boundary",
              description="Internet vs home network.")
    _threat(conn, pid2, "DEMO Camera default password lets stranger watch",
            stride="spoofing", asset_id=nas, likelihood=4, impact=3,
            status="mitigating", owner="DEMO owner", review_date=soon)
    _threat(conn, pid2, "DEMO Ransomware encrypts NAS backups",
            stride="tampering", asset_id=nas, likelihood=2, impact=5,
            residual_likelihood=1, residual_impact=3, status="analyzing",
            owner="DEMO owner")

    m_mfa = _mitigation(conn, "DEMO MFA for admin accounts",
                        mitigation_type="preventive", effectiveness="high",
                        status="in_progress", owner="DEMO owner", due_date=soon,
                        description="Second factor on every admin login.")
    m_lock = _mitigation(conn, "DEMO Login rate limiting and lockout",
                         mitigation_type="preventive", effectiveness="medium",
                         status="implemented", owner="DEMO dev")
    m_server_price = _mitigation(
        conn, "DEMO Server-side price calculation",
        mitigation_type="preventive", effectiveness="high",
        status="planned", owner="DEMO dev", due_date=overdue)
    m_param = _mitigation(conn, "DEMO Parameterised SQL queries",
                          mitigation_type="preventive", effectiveness="high",
                          status="implemented", owner="DEMO dev")
    m_encrypt_backup = _mitigation(
        conn, "DEMO Encrypted backups over SFTP",
        mitigation_type="corrective", effectiveness="high",
        status="planned", owner="DEMO owner", due_date=soon)
    m_audit = _mitigation(conn, "DEMO Admin audit log",
                          mitigation_type="detective", effectiveness="medium",
                          status="planned", owner="DEMO dev", due_date=soon)
    m_rbac = _mitigation(conn, "DEMO Role checks on every API route",
                         mitigation_type="preventive", effectiveness="high",
                         status="in_progress", owner="DEMO dev", due_date=soon)
    _mitigation(conn, "DEMO WAF / rate limit in front of checkout",
                mitigation_type="detective", effectiveness="medium",
                status="implemented", owner="DEMO dev")

    for threat_id, mitigation_id in (
            (t_spoof, m_mfa), (t_spoof, m_lock), (t_tamper, m_server_price),
            (t_leak, m_param), (t_leak, m_encrypt_backup), (t_eop, m_rbac),
            (t_eop, m_audit)):
        try:
            mitmod.link(conn, threat_id, mitigation_id)
        except ValueError:
            pass  # already linked (idempotent reload)

    if not attack_tree.list_nodes(conn, t_spoof):
        goal = attack_tree.add_node(
            conn, t_spoof, "DEMO Goal: log in as shop admin", node_type="goal")
        either = attack_tree.add_node(
            conn, t_spoof, "DEMO Any one path works", node_type="or",
            parent_id=goal)
        attack_tree.add_node(conn, t_spoof,
                             "DEMO Guess / stuff a weak admin password",
                             node_type="leaf", parent_id=either)
        both = attack_tree.add_node(
            conn, t_spoof, "DEMO Steal session (needs both steps)",
            node_type="and", parent_id=either)
        attack_tree.add_node(conn, t_spoof, "DEMO Phish the admin",
                             node_type="leaf", parent_id=both)
        attack_tree.add_node(conn, t_spoof, "DEMO Replay the stolen cookie",
                             node_type="leaf", parent_id=both)

    dbmod.audit(conn, "demo_loaded", "DEMO Agadir shop + home lab data")
    return {"projects": len(systems.list_projects(conn)),
            "assets": len(systems.list_assets(conn)),
            "flows": len(systems.list_flows(conn)),
            "boundaries": len(systems.list_boundaries(conn)),
            "threats": len(threatmod.list_threats(conn)),
            "mitigations": len(mitmod.list_mitigations(conn)),
            "attack_nodes": len(attack_tree.list_nodes(conn, t_spoof))}
