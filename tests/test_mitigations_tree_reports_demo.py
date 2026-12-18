import pytest
import attack_tree, demo_data, mitigations as mitmod, reports as rep
import systems, threats as threatmod
from conftest import TODAY

def test_mitigation_crud_and_link(conn,project):
    tid=threatmod.add_threat(conn,project,"Spoofed",stride="spoofing")
    mid=mitmod.add_mitigation(conn,"MFA",effectiveness="high",
                              status="in_progress",due_date="2026-12-01")
    mitmod.link(conn,tid,mid)
    assert mitmod.mitigations_for_threat(conn,tid,TODAY)[0]["overdue"]
    assert mitmod.threats_for_mitigation(conn,mid)[0]["id"]==tid
    assert mitmod.list_mitigations(conn)[0]["threat_count"]==1
    assert mitmod.overdue_mitigations(conn,TODAY)[0]["id"]==mid
    with pytest.raises(ValueError): mitmod.link(conn,tid,mid)  # duplicate
    mitmod.unlink(conn,tid,mid)
    assert mitmod.mitigations_for_threat(conn,tid)==[]
    with pytest.raises(ValueError): mitmod.unlink(conn,tid,mid)
    mitmod.set_status(conn,mid,"implemented")
    assert mitmod.get_mitigation(conn,mid)["status"]=="implemented"
    mitmod.delete_mitigation(conn,mid)
    assert mitmod.get_mitigation(conn,mid) is None

@pytest.mark.parametrize("kw",[{"name":""},{"name":"X","mitigation_type":"bad"},
    {"name":"X","effectiveness":"bad"},{"name":"X","status":"bad"},
    {"name":"X","due_date":"tomorrow"}])
def test_mitigation_validation(conn,kw):
    with pytest.raises(ValueError): mitmod.add_mitigation(conn,**kw)

def test_threats_without_mitigation(conn,project):
    t1=threatmod.add_threat(conn,project,"Open bare")
    t2=threatmod.add_threat(conn,project,"Open covered")
    threatmod.add_threat(conn,project,"Closed bare",status="closed")
    mid=mitmod.add_mitigation(conn,"Control")
    mitmod.link(conn,t2,mid)
    assert [t["id"] for t in threatmod.threats_without_mitigation(conn)]==[t1]

def test_attack_tree(conn,project):
    tid=threatmod.add_threat(conn,project,"Admin takeover",stride="spoofing")
    goal=attack_tree.add_node(conn,tid,"Goal: admin",node_type="goal")
    either=attack_tree.add_node(conn,tid,"Any path",node_type="or",parent_id=goal)
    attack_tree.add_node(conn,tid,"Guess password",parent_id=either)
    both=attack_tree.add_node(conn,tid,"Steal session",node_type="and",parent_id=either)
    attack_tree.add_node(conn,tid,"Phish admin",parent_id=both)
    leaf=attack_tree.add_node(conn,tid,"Replay cookie",parent_id=both)
    stats=attack_tree.tree_stats(conn,tid)
    assert stats=={"nodes":6,"leaves":3,"and_nodes":1,"or_nodes":1,"max_depth":3}
    text=attack_tree.render_text(conn,tid)
    assert "[GOAL] Goal: admin" in text and "Replay cookie" in text
    depths=[d for d,_ in attack_tree.tree_lines(conn,tid)]
    assert depths==[0,1,2,2,3,3]
    attack_tree.delete_node(conn,leaf)
    assert attack_tree.tree_stats(conn,tid)["nodes"]==5
    attack_tree.delete_node(conn,both)  # cascades to its child
    assert attack_tree.tree_stats(conn,tid)["nodes"]==3

def test_attack_tree_validation(conn,project):
    t1=threatmod.add_threat(conn,project,"One")
    t2=threatmod.add_threat(conn,project,"Two")
    goal=attack_tree.add_node(conn,t1,"Goal",node_type="goal")
    with pytest.raises(ValueError):  # leaf without parent after goal exists
        attack_tree.add_node(conn,t1,"Orphan leaf")
    with pytest.raises(ValueError):  # parent from another tree
        attack_tree.add_node(conn,t2,"Wrong tree",parent_id=goal)
    with pytest.raises(ValueError):
        attack_tree.add_node(conn,t1,"Bad type",node_type="xor",parent_id=goal)
    assert attack_tree.render_text(conn,t2)=="(no attack tree yet)"

def test_demo_counts_and_idempotent(conn):
    counts=demo_data.load_demo(conn,TODAY)
    assert counts=={"projects":2,"assets":9,"flows":6,"boundaries":4,
                    "threats":10,"mitigations":8,"attack_nodes":6}
    again=demo_data.load_demo(conn,TODAY)
    assert again==counts  # no duplicates on reload

def test_demo_content(demo_conn):
    names=[p["name"] for p in systems.list_projects(demo_conn)]
    assert all(n.startswith("DEMO") for n in names)
    stats=rep.dashboard_stats(demo_conn,TODAY)
    assert stats["threats"]==10 and stats["uncovered_stride"]==[]
    assert stats["unencrypted_sensitive_flows"]==1
    assert stats["overdue_mitigations"]==1 and stats["overdue_reviews"]==2
    assert stats["avg_dread"] is not None
    assert stats["top_threats"][0]["inherent_score"]==20

def test_dashboard_stats_empty(conn):
    s=rep.dashboard_stats(conn,TODAY)
    assert s["projects"]==0 and s["threats"]==0 and s["avg_dread"] is None
    assert len(s["uncovered_stride"])==6 and s["top_threats"]==[]

def test_markdown_report(demo_conn):
    md=rep.markdown_report(demo_conn,TODAY)
    for needle in ["# Threat Modeling Report","DEMO Agadir Shop","STRIDE coverage",
                   "Attack tree:","[GOAL]","DEMO MFA for admin accounts",
                   "NOT encrypted","BY: KADIM Mohamed"]:
        assert needle in md, needle
    pid=systems.list_projects(demo_conn)[0]["id"]
    one=rep.markdown_report(demo_conn,TODAY,project_id=pid)
    assert "DEMO Home Lab" not in one or "Projects: 2" in one
    with pytest.raises(ValueError):
        rep.markdown_report(demo_conn,TODAY,project_id=9999)

def test_csv_reports(demo_conn):
    threats=rep.threats_csv(demo_conn).strip().splitlines()
    assert threats[0].startswith("id,project,title,stride")
    assert len(threats)==11  # header + 10 threats
    assert len(rep.mitigations_csv(demo_conn).strip().splitlines())==9
    flows=rep.flows_csv(demo_conn)
    assert len(flows.strip().splitlines())==7 and "DEMO Nightly backup" in flows

def test_audit_history(demo_conn):
    import db as dbmod
    actions=[r["action"] for r in dbmod.recent_audit(demo_conn,200)]
    assert "demo_loaded" in actions and "threat_added" in actions
