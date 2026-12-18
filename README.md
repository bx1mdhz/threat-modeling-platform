# 🎯 Threat Modeling Platform

A full threat-modeling platform for systems **you own** (or are
authorised to model): projects/systems, assets, data flows, trust
boundaries, STRIDE threats with likelihood × impact scoring and
optional DREAD, mitigations linked to threats, residual risk, attack
trees, a status workflow, dashboard heatmaps, history, and
Markdown/CSV reports.

> ⚠️ **Your own systems only.** This tool only records data you enter
> yourself — it never scans, connects to, or attacks any system, and
> it works fully offline. Demo data is invented and labelled DEMO.

## What it does

- **Projects** — one threat model per system (STRIDE, STRIDE+DREAD,
  attack-tree or custom methodology; draft → in review → approved).
- **Assets** — actors, processes, data stores, external services and
  devices, each with a criticality.
- **Data flows** — source → destination, protocol, data class
  (public → restricted), encrypted or not, and which trust boundary
  the flow crosses. Unencrypted confidential/restricted flows are
  flagged automatically.
- **Trust boundaries** — internet vs servers, web tier vs database,
  you vs a third party… the places threats love.
- **Threats (STRIDE)** — Spoofing, Tampering, Repudiation, Information
  disclosure, Denial of service, Elevation of privilege. Each threat
  links to a project and optionally an asset and/or data flow, and is
  scored likelihood (1–5) × impact (1–5) = 1–25
  (low / medium / high / critical), with **residual risk** after
  mitigations and an optional **DREAD** score (Damage,
  Reproducibility, Exploitability, Affected users, Discoverability —
  five 1–10 factors, averaged).
- **Status workflow** — identified → analyzing → mitigating →
  mitigated / accepted → closed (closed threats can be reopened).
  Invalid jumps are rejected.
- **Mitigations / controls** — preventive, detective or corrective,
  with effectiveness, status, owner and due date; link them to
  threats (many-to-many). Overdue mitigations and open threats with
  **no mitigation at all** are highlighted.
- **Attack trees** — goal / AND / OR / leaf nodes per threat, shown
  indented, with node/leaf/depth stats.
- **Dashboard** — counts, STRIDE coverage (with a warning for
  categories that have no threat yet), open threats by level,
  inherent + residual 5×5 heatmaps, top threats, overdue items.
- **Reports** — full or per-project Markdown report (assets,
  boundaries, flows, threat table, mitigations, attack trees) plus
  CSV exports for threats, mitigations and flows.
- **History** — every change is written to an audit log.
- **Search / filters** — by text, STRIDE, status and level.

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python3 app.py
# open http://127.0.0.1:3131  →  click "Load DEMO data"
```

Pages: Dashboard · Projects · Project detail · Assets · Data flows ·
Trust boundaries · Threats · Threat detail (mitigations + attack
tree) · Mitigations · History · Reports.

## CLI

```bash
python3 cli.py init-demo
python3 cli.py stats
python3 cli.py list-projects
python3 cli.py list-threats --stride spoofing --level critical
python3 cli.py list-flows
python3 cli.py list-mitigations
python3 cli.py add-project "My Shop" --owner "Me" --methodology STRIDE+DREAD
python3 cli.py add-asset 1 "Web server" --type process --criticality high
python3 cli.py add-threat 1 "Admin login spoofed" --stride spoofing -l 4 -i 5 --dread 9,8,7,6,8
python3 cli.py add-mitigation "MFA for admins" --threat 1
python3 cli.py set-status 1 analyzing
python3 cli.py tree 1
python3 cli.py search backup
python3 cli.py report --out report.md
python3 cli.py report --csv threats
python3 cli.py history
```

## Demo data

`init-demo` (or the web button) loads invented, clearly labelled
DEMO data: a small **Agadir e-commerce shop** (customer/admin actors,
storefront, orders API, database, payment provider, 3 trust
boundaries, 6 data flows — including one deliberately bad
unencrypted FTP backup) with 8 STRIDE threats covering all six
categories, plus a small **home-lab** system with 2 threats,
8 mitigations and a 6-node attack tree for the admin-spoofing
threat. Loading it twice does not duplicate anything.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests/ -q
```

## Project layout

| File | Purpose |
|---|---|
| `app.py` | Flask web UI on port 3131 |
| `cli.py` | Command-line interface |
| `db.py` | SQLite schema (projects, assets, boundaries, flows, threats, mitigations, links, attack nodes, audit log) |
| `systems.py` | Projects, assets, trust boundaries, data flows |
| `threats.py` | STRIDE threats, status workflow, residual risk, DREAD |
| `mitigations.py` | Controls and threat ↔ mitigation links |
| `attack_tree.py` | Attack-tree nodes and rendering |
| `scoring.py` | STRIDE, likelihood × impact, DREAD, heatmaps, coverage |
| `reports.py` | Dashboard stats, Markdown + CSV reports |
| `demo_data.py` | Invented DEMO shop + home-lab data (idempotent) |
| `templates/`, `static/` | Web pages, CSS, signature |

Data is stored in a local SQLite file (`threat_model.db`, created on
first run). Delete it to start again.

## License

MIT — see `LICENSE`.

BY: KADIM Mohamed
