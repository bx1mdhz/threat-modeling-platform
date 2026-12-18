#!/usr/bin/env python3
"""Flask web UI for the Threat Modeling Platform — port 3131.

Pages: Dashboard (+ heatmaps, STRIDE coverage) · Projects · Project
detail · Assets · Data flows · Trust boundaries · Threats · Threat
detail (mitigations + attack tree) · Mitigations · History · Reports.
For systems you OWN or are authorised to model only; records only
data you enter yourself, fully offline.
"""
from datetime import date

from flask import (Flask, Response, abort, redirect, render_template,
                   request, url_for)

import attack_tree
import db as dbmod
import demo_data
import mitigations as mitmod
import reports as rep
import scoring
import systems
import threats as threatmod

app = Flask(__name__)


def conn():
    return dbmod.get_db()


def today():
    return date.today().isoformat()


@app.route("/")
def dashboard():
    with conn() as c:
        stats = rep.dashboard_stats(c, today())
        audit = dbmod.recent_audit(c, 10)
        overdue_mitigations = mitmod.overdue_mitigations(c, today())
        overdue_reviews = threatmod.overdue_reviews(c, today())
    return render_template("dashboard.html", stats=stats, audit=audit,
                           overdue_mitigations=overdue_mitigations,
                           overdue_reviews=overdue_reviews,
                           stride_labels=scoring.STRIDE_LABELS, today=today())


@app.route("/demo", methods=["POST"])
def load_demo():
    with conn() as c:
        demo_data.load_demo(c, today())
    return redirect(url_for("dashboard"))


# ------------------------------------------------------------------ projects
@app.route("/projects", methods=["GET", "POST"])
def project_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                systems.add_project(c, f.get("name", ""),
                                    description=f.get("description", ""),
                                    owner=f.get("owner", ""),
                                    methodology=f.get("methodology", "STRIDE"),
                                    status=f.get("status", "draft"))
                return redirect(url_for("project_list"))
            except ValueError as exc:
                error = str(exc)
        items = systems.list_projects(c, request.args.get("q", ""))
    return render_template("projects.html", items=items, error=error,
                           methodologies=systems.METHODOLOGIES,
                           statuses=systems.PROJECT_STATUSES, args=request.args)


@app.route("/projects/<int:project_id>")
def project_detail(project_id):
    with conn() as c:
        project = systems.get_project(c, project_id)
        if project is None:
            abort(404)
        assets = systems.list_assets(c, project_id)
        flows = systems.list_flows(c, project_id)
        boundaries = systems.list_boundaries(c, project_id)
        threats = threatmod.list_threats(c, project_id=project_id, today=today())
        coverage = scoring.stride_coverage(threats)
        uncovered = scoring.uncovered_stride(threats)
    return render_template("project_detail.html", project=project, assets=assets,
                           flows=flows, boundaries=boundaries, threats=threats,
                           coverage=coverage, uncovered=uncovered,
                           stride_labels=scoring.STRIDE_LABELS,
                           statuses=systems.PROJECT_STATUSES)


@app.route("/projects/<int:project_id>/status", methods=["POST"])
def project_status(project_id):
    with conn() as c:
        try:
            systems.set_project_status(c, project_id, request.form.get("status", ""))
        except ValueError:
            abort(400)
    return redirect(url_for("project_detail", project_id=project_id))


@app.route("/projects/<int:project_id>/delete", methods=["POST"])
def project_delete(project_id):
    with conn() as c:
        try:
            systems.delete_project(c, project_id)
        except ValueError:
            abort(404)
    return redirect(url_for("project_list"))


# ------------------------------------------------------- assets/flows/bounds
@app.route("/assets", methods=["GET", "POST"])
def asset_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                systems.add_asset(c, f.get("project_id", ""), f.get("name", ""),
                                  asset_type=f.get("asset_type", "process"),
                                  criticality=f.get("criticality", "medium"),
                                  description=f.get("description", ""))
                return redirect(url_for("asset_list"))
            except (ValueError, TypeError) as exc:
                error = str(exc)
        items = systems.list_assets(c, search=request.args.get("q", ""))
        projects = systems.list_projects(c)
    return render_template("assets.html", items=items, projects=projects,
                           error=error, asset_types=systems.ASSET_TYPES,
                           criticalities=systems.CRITICALITIES, args=request.args)


@app.route("/assets/<int:asset_id>/delete", methods=["POST"])
def asset_delete(asset_id):
    with conn() as c:
        try:
            systems.delete_asset(c, asset_id)
        except ValueError:
            abort(404)
    return redirect(url_for("asset_list"))


@app.route("/flows", methods=["GET", "POST"])
def flow_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                systems.add_flow(
                    c, f.get("project_id", ""), f.get("name", ""),
                    source_asset_id=f.get("source_asset_id") or None,
                    dest_asset_id=f.get("dest_asset_id") or None,
                    boundary_id=f.get("boundary_id") or None,
                    protocol=f.get("protocol", ""),
                    data_class=f.get("data_class", "internal"),
                    encrypted=f.get("encrypted") == "on",
                    description=f.get("description", ""))
                return redirect(url_for("flow_list"))
            except (ValueError, TypeError) as exc:
                error = str(exc)
        items = systems.list_flows(c, search=request.args.get("q", ""))
        projects = systems.list_projects(c)
        assets = systems.list_assets(c)
        boundaries = systems.list_boundaries(c)
        unencrypted = systems.unencrypted_sensitive_flows(c)
    return render_template("flows.html", items=items, projects=projects,
                           assets=assets, boundaries=boundaries,
                           unencrypted=unencrypted, error=error,
                           data_classes=systems.DATA_CLASSES, args=request.args)


@app.route("/flows/<int:flow_id>/delete", methods=["POST"])
def flow_delete(flow_id):
    with conn() as c:
        try:
            systems.delete_flow(c, flow_id)
        except ValueError:
            abort(404)
    return redirect(url_for("flow_list"))


@app.route("/boundaries", methods=["GET", "POST"])
def boundary_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                systems.add_boundary(c, f.get("project_id", ""), f.get("name", ""),
                                     description=f.get("description", ""))
                return redirect(url_for("boundary_list"))
            except (ValueError, TypeError) as exc:
                error = str(exc)
        items = systems.list_boundaries(c)
        projects = systems.list_projects(c)
    return render_template("boundaries.html", items=items, projects=projects,
                           error=error)


@app.route("/boundaries/<int:boundary_id>/delete", methods=["POST"])
def boundary_delete(boundary_id):
    with conn() as c:
        try:
            systems.delete_boundary(c, boundary_id)
        except ValueError:
            abort(404)
    return redirect(url_for("boundary_list"))


# ------------------------------------------------------------------- threats
@app.route("/threats", methods=["GET", "POST"])
def threat_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                threatmod.add_threat(
                    c, f.get("project_id", ""), f.get("title", ""),
                    stride=f.get("stride", "tampering"),
                    description=f.get("description", ""),
                    asset_id=f.get("asset_id") or None,
                    flow_id=f.get("flow_id") or None,
                    likelihood=f.get("likelihood", 3), impact=f.get("impact", 3),
                    residual_likelihood=f.get("residual_likelihood") or None,
                    residual_impact=f.get("residual_impact") or None,
                    status=f.get("status", "identified"),
                    owner=f.get("owner", ""),
                    review_date=f.get("review_date") or None,
                    dread_damage=f.get("dread_damage") or None,
                    dread_repro=f.get("dread_repro") or None,
                    dread_exploit=f.get("dread_exploit") or None,
                    dread_users=f.get("dread_users") or None,
                    dread_discover=f.get("dread_discover") or None)
                return redirect(url_for("threat_list"))
            except (ValueError, TypeError) as exc:
                error = str(exc)
        try:
            items = threatmod.list_threats(
                c, search=request.args.get("q", ""),
                stride=request.args.get("stride", ""),
                status=request.args.get("status", ""),
                level=request.args.get("level", ""), today=today())
        except ValueError as exc:
            items, error = [], str(exc)
        projects = systems.list_projects(c)
        assets = systems.list_assets(c)
        flows = systems.list_flows(c)
    return render_template("threats.html", items=items, projects=projects,
                           assets=assets, flows=flows, error=error,
                           strides=scoring.STRIDE, statuses=threatmod.STATUSES,
                           levels=scoring.LEVELS, args=request.args)


@app.route("/threats/<int:threat_id>")
def threat_detail(threat_id):
    with conn() as c:
        threat = threatmod.get_threat(c, threat_id)
        if threat is None:
            abort(404)
        item = threatmod.annotate(threat, today())
        linked = mitmod.mitigations_for_threat(c, threat_id, today())
        all_mitigations = mitmod.list_mitigations(c, today=today())
        tree = attack_tree.tree_lines(c, threat_id)
        tree_stats = attack_tree.tree_stats(c, threat_id)
        nodes = attack_tree.list_nodes(c, threat_id)
    return render_template("threat_detail.html", threat=threat, item=item,
                           linked=linked, all_mitigations=all_mitigations,
                           tree=tree, tree_stats=tree_stats, nodes=nodes,
                           statuses=threatmod.STATUSES,
                           allowed=threatmod.TRANSITIONS[threat["status"]],
                           stride_label=scoring.STRIDE_LABELS[threat["stride"]],
                           node_types=attack_tree.NODE_TYPES)


@app.route("/threats/<int:threat_id>/status", methods=["POST"])
def threat_status(threat_id):
    with conn() as c:
        try:
            threatmod.set_status(c, threat_id, request.form.get("status", ""))
        except ValueError:
            abort(400)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/residual", methods=["POST"])
def threat_residual(threat_id):
    with conn() as c:
        try:
            threatmod.set_residual(c, threat_id,
                                   request.form.get("residual_likelihood", ""),
                                   request.form.get("residual_impact", ""))
        except ValueError:
            abort(400)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/link", methods=["POST"])
def threat_link(threat_id):
    with conn() as c:
        try:
            mitmod.link(c, threat_id, request.form.get("mitigation_id", ""))
        except (ValueError, TypeError):
            abort(400)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/unlink/<int:mitigation_id>", methods=["POST"])
def threat_unlink(threat_id, mitigation_id):
    with conn() as c:
        try:
            mitmod.unlink(c, threat_id, mitigation_id)
        except ValueError:
            abort(404)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/nodes", methods=["POST"])
def threat_add_node(threat_id):
    with conn() as c:
        try:
            attack_tree.add_node(c, threat_id, request.form.get("label", ""),
                                 node_type=request.form.get("node_type", "leaf"),
                                 parent_id=request.form.get("parent_id") or None,
                                 notes=request.form.get("notes", ""))
        except (ValueError, TypeError):
            abort(400)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/nodes/<int:node_id>/delete", methods=["POST"])
def threat_delete_node(threat_id, node_id):
    with conn() as c:
        try:
            attack_tree.delete_node(c, node_id)
        except ValueError:
            abort(404)
    return redirect(url_for("threat_detail", threat_id=threat_id))


@app.route("/threats/<int:threat_id>/delete", methods=["POST"])
def threat_delete(threat_id):
    with conn() as c:
        try:
            threatmod.delete_threat(c, threat_id)
        except ValueError:
            abort(404)
    return redirect(url_for("threat_list"))


# --------------------------------------------------------------- mitigations
@app.route("/mitigations", methods=["GET", "POST"])
def mitigation_list():
    error = None
    with conn() as c:
        if request.method == "POST":
            f = request.form
            try:
                mitmod.add_mitigation(
                    c, f.get("name", ""),
                    mitigation_type=f.get("mitigation_type", "preventive"),
                    effectiveness=f.get("effectiveness", "medium"),
                    status=f.get("status", "planned"), owner=f.get("owner", ""),
                    due_date=f.get("due_date") or None,
                    description=f.get("description", ""))
                return redirect(url_for("mitigation_list"))
            except ValueError as exc:
                error = str(exc)
        items = mitmod.list_mitigations(c, search=request.args.get("q", ""),
                                        status=request.args.get("status", ""),
                                        today=today())
    return render_template("mitigations.html", items=items, error=error,
                           types=mitmod.TYPES, effectiveness=mitmod.EFFECTIVENESS,
                           statuses=mitmod.STATUSES, args=request.args)


@app.route("/mitigations/<int:mitigation_id>/status", methods=["POST"])
def mitigation_status(mitigation_id):
    with conn() as c:
        try:
            mitmod.set_status(c, mitigation_id, request.form.get("status", ""))
        except ValueError:
            abort(400)
    return redirect(url_for("mitigation_list"))


@app.route("/mitigations/<int:mitigation_id>/delete", methods=["POST"])
def mitigation_delete(mitigation_id):
    with conn() as c:
        try:
            mitmod.delete_mitigation(c, mitigation_id)
        except ValueError:
            abort(404)
    return redirect(url_for("mitigation_list"))


# ------------------------------------------------------------ history/report
@app.route("/history")
def history_page():
    with conn() as c:
        audit = dbmod.recent_audit(c, 200)
    return render_template("history.html", audit=audit)


@app.route("/reports")
def reports_page():
    with conn() as c:
        projects = systems.list_projects(c)
        preview = rep.markdown_report(c, today())
    return render_template("reports.html", projects=projects, preview=preview)


@app.route("/reports/markdown")
def report_markdown():
    project_id = request.args.get("project_id") or None
    with conn() as c:
        try:
            text = rep.markdown_report(c, today(), project_id=project_id)
        except ValueError:
            abort(404)
    return Response(text, mimetype="text/markdown", headers={
        "Content-Disposition": "attachment; filename=threat-model-report.md"})


@app.route("/reports/<kind>.csv")
def report_csv(kind):
    builders = {"threats": rep.threats_csv, "mitigations": rep.mitigations_csv,
                "flows": rep.flows_csv}
    if kind not in builders:
        abort(404)
    with conn() as c:
        text = builders[kind](c)
    return Response(text, mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename={kind}.csv"})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=3131)
