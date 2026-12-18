#!/usr/bin/env python3
"""Dashboard stats and Markdown / CSV reports."""
import csv
import io
from datetime import date

import attack_tree
import mitigations as mitmod
import scoring
import systems
import threats as threatmod


def dashboard_stats(conn, today=None):
    today = str(today or date.today().isoformat())
    projects = systems.list_projects(conn)
    assets = systems.list_assets(conn)
    flows = systems.list_flows(conn)
    boundaries = systems.list_boundaries(conn)
    threats = threatmod.list_threats(conn, today=today)
    mitigations = mitmod.list_mitigations(conn, today=today)
    open_threats = [t for t in threats if t["is_open"]]
    by_level = {level: 0 for level in scoring.LEVELS}
    by_residual = {level: 0 for level in scoring.LEVELS}
    by_status = {s: 0 for s in threatmod.STATUSES}
    for t in threats:
        by_status[t["status"]] += 1
    for t in open_threats:
        by_level[t["inherent_level"]] += 1
        by_residual[t["residual_level"]] += 1
    dread = [t["dread_score"] for t in threats if t["dread_score"] is not None]
    return {
        "today": today,
        "projects": len(projects), "assets": len(assets),
        "flows": len(flows), "boundaries": len(boundaries),
        "threats": len(threats), "open_threats": len(open_threats),
        "mitigations": len(mitigations),
        "implemented_mitigations": sum(
            1 for m in mitigations if m["status"] == "implemented"),
        "overdue_mitigations": sum(1 for m in mitigations if m["overdue"]),
        "overdue_reviews": sum(1 for t in threats if t["overdue_review"]),
        "unmitigated_open": len(threatmod.threats_without_mitigation(conn)),
        "unencrypted_sensitive_flows": len(
            systems.unencrypted_sensitive_flows(conn)),
        "by_level": by_level, "by_residual_level": by_residual,
        "by_status": by_status,
        "stride_coverage": scoring.stride_coverage(threats),
        "uncovered_stride": scoring.uncovered_stride(threats),
        "avg_dread": round(sum(dread) / len(dread), 2) if dread else None,
        "top_threats": sorted(open_threats,
                              key=lambda t: -t["inherent_score"])[:5],
        "heatmap": scoring.heatmap_matrix(open_threats),
        "residual_heatmap": scoring.heatmap_matrix(open_threats, residual=True),
    }


def _csv(rows, header):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    writer.writerows(rows)
    return buf.getvalue()


def threats_csv(conn):
    rows = []
    for t in threatmod.list_threats(conn):
        rows.append([t["id"], t["project_name"], t["title"], t["stride"],
                     t["asset_name"] or "", t["flow_name"] or "",
                     t["likelihood"], t["impact"], t["inherent_score"],
                     t["inherent_level"], t["residual_likelihood"],
                     t["residual_impact"], t["residual_score"],
                     t["residual_level"],
                     t["dread_score"] if t["dread_score"] is not None else "",
                     t["status"], t["owner"], t["review_date"] or ""])
    return _csv(rows, ["id", "project", "title", "stride", "asset", "flow",
                       "likelihood", "impact", "score", "level",
                       "residual_likelihood", "residual_impact",
                       "residual_score", "residual_level", "dread",
                       "status", "owner", "review_date"])


def mitigations_csv(conn):
    rows = [[m["id"], m["name"], m["mitigation_type"], m["effectiveness"],
             m["status"], m["owner"], m["due_date"] or "", m["threat_count"]]
            for m in mitmod.list_mitigations(conn)]
    return _csv(rows, ["id", "name", "type", "effectiveness", "status",
                       "owner", "due_date", "linked_threats"])


def flows_csv(conn):
    rows = [[f["id"], f["project_name"], f["name"], f["source_name"] or "",
             f["dest_name"] or "", f["boundary_name"] or "", f["protocol"],
             f["data_class"], "yes" if f["encrypted"] else "no"]
            for f in systems.list_flows(conn)]
    return _csv(rows, ["id", "project", "name", "source", "destination",
                       "trust_boundary", "protocol", "data_class", "encrypted"])


def markdown_report(conn, today=None, project_id=None):
    today = str(today or date.today().isoformat())
    stats = dashboard_stats(conn, today)
    projects = systems.list_projects(conn)
    if project_id:
        projects = [p for p in projects if p["id"] == int(project_id)]
        if not projects:
            raise ValueError("project not found")
    lines = ["# Threat Modeling Report", "",
             f"Generated: {today} · Threat Modeling Platform by KADIM Mohamed",
             "", "Threat model for systems you own / are authorised to model.",
             "Scores: likelihood × impact (1–5 each); DREAD average (1–10).",
             "", "## Summary", "",
             f"- Projects: {stats['projects']} · Assets: {stats['assets']} · "
             f"Data flows: {stats['flows']} · Trust boundaries: {stats['boundaries']}",
             f"- Threats: {stats['threats']} ({stats['open_threats']} open) · "
             f"Mitigations: {stats['mitigations']} "
             f"({stats['implemented_mitigations']} implemented)",
             f"- Open threats with no mitigation: {stats['unmitigated_open']} · "
             f"Overdue mitigations: {stats['overdue_mitigations']} · "
             f"Overdue reviews: {stats['overdue_reviews']}",
             f"- Unencrypted sensitive flows: "
             f"{stats['unencrypted_sensitive_flows']}",
             "- STRIDE coverage: " + ", ".join(
                 f"{k}={v}" for k, v in stats["stride_coverage"].items()),
             ""]
    if stats["uncovered_stride"]:
        lines += ["⚠️ STRIDE categories with no threat yet: "
                  + ", ".join(stats["uncovered_stride"]), ""]
    for project in projects:
        pid = project["id"]
        lines += [f"## Project: {project['name']}", "",
                  f"- Methodology: {project['methodology']} · "
                  f"Status: {project['status']} · Owner: {project['owner'] or '-'}",
                  f"- {project['description']}", "", "### Assets", ""]
        for a in systems.list_assets(conn, pid):
            lines.append(f"- **{a['name']}** ({a['asset_type']}, "
                         f"{a['criticality']}) — {a['description']}")
        lines += ["", "### Trust boundaries", ""]
        for b in systems.list_boundaries(conn, pid):
            lines.append(f"- **{b['name']}** — {b['description']}")
        lines += ["", "### Data flows", ""]
        for f in systems.list_flows(conn, pid):
            lines.append(
                f"- **{f['name']}**: {f['source_name'] or '?'} → "
                f"{f['dest_name'] or '?'} via {f['protocol'] or '-'} "
                f"({f['data_class']}, "
                f"{'encrypted' if f['encrypted'] else 'NOT encrypted'}"
                + (f", crosses {f['boundary_name']}" if f["boundary_name"] else "")
                + ")")
        lines += ["", "### Threats", "",
                  "| Threat | STRIDE | Score | Residual | DREAD | Status | Owner |",
                  "|---|---|---|---|---|---|---|"]
        project_threats = threatmod.list_threats(conn, project_id=pid, today=today)
        for t in project_threats:
            lines.append(
                f"| {t['title']} | {t['stride']} | {t['inherent_score']} "
                f"({t['inherent_level']}) | {t['residual_score']} "
                f"({t['residual_level']}) | "
                f"{t['dread_score'] if t['dread_score'] is not None else '-'} | "
                f"{t['status']} | {t['owner'] or '-'} |")
        lines.append("")
        for t in project_threats:
            linked = mitmod.mitigations_for_threat(conn, t["id"], today)
            tree = attack_tree.render_text(conn, t["id"])
            if linked or tree != "(no attack tree yet)":
                lines += [f"#### {t['title']}", ""]
                if t["description"]:
                    lines += [t["description"], ""]
                for m in linked:
                    lines.append(f"- Mitigation: **{m['name']}** "
                                 f"({m['mitigation_type']}, {m['status']}, "
                                 f"effectiveness {m['effectiveness']})")
                if tree != "(no attack tree yet)":
                    lines += ["", "Attack tree:", "", "```", tree, "```"]
                lines.append("")
    lines += ["---", "BY: KADIM Mohamed", ""]
    return "\n".join(lines)
