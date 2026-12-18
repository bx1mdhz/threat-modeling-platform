#!/usr/bin/env python3
"""CLI for the Threat Modeling Platform.

Examples:
  python3 cli.py init-demo
  python3 cli.py stats
  python3 cli.py list-projects
  python3 cli.py list-threats --stride spoofing --level critical
  python3 cli.py add-project "My Shop" --owner "Me"
  python3 cli.py add-threat 1 "Admin login spoofed" --stride spoofing -l 4 -i 5
  python3 cli.py add-mitigation "MFA for admins" --threat 1
  python3 cli.py tree 1
  python3 cli.py report --out report.md
  python3 cli.py search backup
For systems you own / are authorised to model only; fully offline.
"""
import argparse
import sys
from datetime import date

import attack_tree
import db as dbmod
import demo_data
import mitigations as mitmod
import reports as rep
import scoring
import systems
import threats as threatmod


def _print_threats(items):
    for t in items:
        dread = f" DREAD={t['dread_score']}" if t["dread_score"] is not None else ""
        print(f"#{t['id']} [{t['inherent_level'].upper()} {t['inherent_score']}"
              f" -> residual {t['residual_score']} {t['residual_level']}]"
              f" ({t['stride']}) {t['title']} — {t['project_name']},"
              f" {t['status']}{dread}")
    if not items:
        print("No threats found.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Threat Modeling Platform")
    parser.add_argument("--db", default=None, help="SQLite file (default: threat_model.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-demo", help="load invented DEMO data")
    sub.add_parser("stats", help="dashboard numbers")
    p = sub.add_parser("list-projects"); p.add_argument("--search", default="")
    p = sub.add_parser("list-threats")
    p.add_argument("--project", type=int); p.add_argument("--stride", default="")
    p.add_argument("--status", default=""); p.add_argument("--level", default="")
    p.add_argument("--search", default="")
    p = sub.add_parser("list-mitigations"); p.add_argument("--status", default="")
    p = sub.add_parser("list-flows"); p.add_argument("--project", type=int)
    p = sub.add_parser("add-project"); p.add_argument("name")
    p.add_argument("--description", default=""); p.add_argument("--owner", default="")
    p.add_argument("--methodology", default="STRIDE", choices=systems.METHODOLOGIES)
    p.add_argument("--status", default="draft", choices=systems.PROJECT_STATUSES)
    p = sub.add_parser("add-asset"); p.add_argument("project_id", type=int)
    p.add_argument("name"); p.add_argument("--type", default="process",
                                           choices=systems.ASSET_TYPES, dest="asset_type")
    p.add_argument("--criticality", default="medium", choices=systems.CRITICALITIES)
    p = sub.add_parser("add-threat"); p.add_argument("project_id", type=int)
    p.add_argument("title"); p.add_argument("--stride", default="tampering")
    p.add_argument("-l", "--likelihood", type=int, default=3)
    p.add_argument("-i", "--impact", type=int, default=3)
    p.add_argument("--residual-likelihood", type=int)
    p.add_argument("--residual-impact", type=int)
    p.add_argument("--owner", default=""); p.add_argument("--description", default="")
    p.add_argument("--review-date")
    p.add_argument("--dread", help="five 1-10 numbers, comma separated:"
                                   " damage,repro,exploit,users,discover")
    p = sub.add_parser("add-mitigation"); p.add_argument("name")
    p.add_argument("--type", default="preventive", choices=mitmod.TYPES,
                   dest="mitigation_type")
    p.add_argument("--effectiveness", default="medium", choices=mitmod.EFFECTIVENESS)
    p.add_argument("--status", default="planned", choices=mitmod.STATUSES)
    p.add_argument("--owner", default=""); p.add_argument("--due-date")
    p.add_argument("--threat", type=int, help="link to this threat id")
    p = sub.add_parser("set-status"); p.add_argument("threat_id", type=int)
    p.add_argument("status", choices=threatmod.STATUSES)
    p = sub.add_parser("tree"); p.add_argument("threat_id", type=int)
    p = sub.add_parser("search"); p.add_argument("query")
    p = sub.add_parser("report"); p.add_argument("--project", type=int)
    p.add_argument("--out"); p.add_argument("--csv", choices=("threats", "mitigations", "flows"))
    sub.add_parser("history")

    args = parser.parse_args(argv)
    today = date.today().isoformat()
    conn = dbmod.get_db(args.db)
    try:
        if args.command == "init-demo":
            counts = demo_data.load_demo(conn, today)
            print("DEMO data loaded:", ", ".join(f"{k}={v}" for k, v in counts.items()))
        elif args.command == "stats":
            s = rep.dashboard_stats(conn, today)
            print(f"Projects {s['projects']} · Assets {s['assets']} · "
                  f"Flows {s['flows']} · Boundaries {s['boundaries']}")
            print(f"Threats {s['threats']} ({s['open_threats']} open) · "
                  f"Mitigations {s['mitigations']} "
                  f"({s['implemented_mitigations']} implemented)")
            print("Open by level:", s["by_level"],
                  "· residual:", s["by_residual_level"])
            print("STRIDE coverage:", s["stride_coverage"])
            if s["uncovered_stride"]:
                print("⚠️ No threat yet for:", ", ".join(s["uncovered_stride"]))
            print(f"Unmitigated open {s['unmitigated_open']} · overdue "
                  f"mitigations {s['overdue_mitigations']} · overdue reviews "
                  f"{s['overdue_reviews']} · unencrypted sensitive flows "
                  f"{s['unencrypted_sensitive_flows']}")
        elif args.command == "list-projects":
            for p in systems.list_projects(conn, args.search):
                print(f"#{p['id']} {p['name']} ({p['methodology']}, {p['status']})"
                      f" — {p['asset_count']} assets, {p['threat_count']} threats")
        elif args.command == "list-threats":
            _print_threats(threatmod.list_threats(
                conn, project_id=args.project, search=args.search,
                stride=args.stride, status=args.status, level=args.level,
                today=today))
        elif args.command == "list-mitigations":
            for m in mitmod.list_mitigations(conn, status=args.status, today=today):
                print(f"#{m['id']} {m['name']} ({m['mitigation_type']}, "
                      f"{m['status']}, {m['effectiveness']})"
                      f" — {m['threat_count']} threats"
                      + (" OVERDUE" if m["overdue"] else ""))
        elif args.command == "list-flows":
            for f in systems.list_flows(conn, args.project):
                print(f"#{f['id']} {f['name']}: {f['source_name'] or '?'} -> "
                      f"{f['dest_name'] or '?'} ({f['protocol'] or '-'}, "
                      f"{f['data_class']}, "
                      f"{'encrypted' if f['encrypted'] else 'NOT encrypted'})")
        elif args.command == "add-project":
            pid = systems.add_project(conn, args.name, description=args.description,
                                      owner=args.owner, methodology=args.methodology,
                                      status=args.status)
            print(f"Project #{pid} added: {args.name}")
        elif args.command == "add-asset":
            aid = systems.add_asset(conn, args.project_id, args.name,
                                    asset_type=args.asset_type,
                                    criticality=args.criticality)
            print(f"Asset #{aid} added: {args.name}")
        elif args.command == "add-threat":
            dread = {}
            if args.dread:
                parts = [x.strip() for x in args.dread.split(",")]
                if len(parts) != 5:
                    raise ValueError("--dread needs five numbers")
                dread = dict(zip(scoring.DREAD_FIELDS, parts))
            tid = threatmod.add_threat(
                conn, args.project_id, args.title, stride=args.stride,
                description=args.description, likelihood=args.likelihood,
                impact=args.impact, residual_likelihood=args.residual_likelihood,
                residual_impact=args.residual_impact, owner=args.owner,
                review_date=args.review_date, **dread)
            t = threatmod.annotate(threatmod.get_threat(conn, tid), today)
            print(f"Threat #{tid} added: {args.title} "
                  f"[{t['inherent_level']} {t['inherent_score']}]")
        elif args.command == "add-mitigation":
            mid = mitmod.add_mitigation(
                conn, args.name, mitigation_type=args.mitigation_type,
                effectiveness=args.effectiveness, status=args.status,
                owner=args.owner, due_date=args.due_date)
            if args.threat:
                mitmod.link(conn, args.threat, mid)
            print(f"Mitigation #{mid} added: {args.name}")
        elif args.command == "set-status":
            threatmod.set_status(conn, args.threat_id, args.status)
            print(f"Threat #{args.threat_id} -> {args.status}")
        elif args.command == "tree":
            if threatmod.get_threat(conn, args.threat_id) is None:
                raise ValueError("threat not found")
            print(attack_tree.render_text(conn, args.threat_id))
            print(attack_tree.tree_stats(conn, args.threat_id))
        elif args.command == "search":
            _print_threats(threatmod.list_threats(conn, search=args.query, today=today))
            for m in mitmod.list_mitigations(conn, search=args.query, today=today):
                print(f"mitigation #{m['id']} {m['name']} ({m['status']})")
        elif args.command == "report":
            if args.csv:
                text = {"threats": rep.threats_csv,
                        "mitigations": rep.mitigations_csv,
                        "flows": rep.flows_csv}[args.csv](conn)
            else:
                text = rep.markdown_report(conn, today, project_id=args.project)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as fh:
                    fh.write(text)
                print(f"Wrote {args.out}")
            else:
                print(text)
        elif args.command == "history":
            for row in dbmod.recent_audit(conn, 50):
                print(f"{row['created_at']} {row['action']} {row['detail']}")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
