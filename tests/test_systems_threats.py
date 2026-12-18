import pytest
import systems, threats as threatmod
from conftest import TODAY

def test_project_crud(conn):
    pid=systems.add_project(conn,"Shop",methodology="STRIDE+DREAD",owner="Me")
    assert systems.get_project(conn,pid)["name"]=="Shop"
    assert systems.get_project_by_name(conn,"Shop")["id"]==pid
    assert systems.list_projects(conn,"sho")[0]["threat_count"]==0
    systems.set_project_status(conn,pid,"approved")
    assert systems.get_project(conn,pid)["status"]=="approved"
    systems.delete_project(conn,pid)
    assert systems.get_project(conn,pid) is None

@pytest.mark.parametrize("kw",[{"name":""},{"name":"X","methodology":"bad"},
                               {"name":"X","status":"bad"}])
def test_project_validation(conn,kw):
    with pytest.raises(ValueError): systems.add_project(conn,**kw)

def test_project_duplicate(conn,project):
    with pytest.raises(ValueError): systems.add_project(conn,"Test Shop")

def test_asset_boundary_flow(conn,project):
    a=systems.add_asset(conn,project,"Web",asset_type="process",criticality="high")
    b=systems.add_asset(conn,project,"DB",asset_type="data_store")
    bd=systems.add_boundary(conn,project,"Internet")
    fid=systems.add_flow(conn,project,"Login",source_asset_id=a,dest_asset_id=b,
                         boundary_id=bd,protocol="HTTPS",
                         data_class="confidential",encrypted=True)
    flow=systems.list_flows(conn,project)[0]
    assert flow["id"]==fid and flow["source_name"]=="Web"
    assert flow["boundary_name"]=="Internet" and flow["encrypted"]==1
    assert len(systems.list_assets(conn,project))==2
    assert len(systems.list_boundaries(conn,project))==1

def test_flow_validation(conn,project):
    a=systems.add_asset(conn,project,"Web")
    other=systems.add_project(conn,"Other")
    foreign=systems.add_asset(conn,other,"Foreign")
    with pytest.raises(ValueError):  # same source/dest
        systems.add_flow(conn,project,"Loop",source_asset_id=a,dest_asset_id=a)
    with pytest.raises(ValueError):  # foreign asset
        systems.add_flow(conn,project,"Cross",source_asset_id=foreign)
    with pytest.raises(ValueError):
        systems.add_flow(conn,project,"Bad class",data_class="secret")
    with pytest.raises(ValueError):
        systems.add_asset(conn,9999,"Nope")
    with pytest.raises(ValueError):
        systems.add_asset(conn,project,"Web")  # duplicate

def test_unencrypted_sensitive_flows(conn,project):
    systems.add_flow(conn,project,"Backup FTP",protocol="FTP",
                     data_class="restricted",encrypted=False)
    systems.add_flow(conn,project,"Public page",data_class="public",encrypted=False)
    systems.add_flow(conn,project,"API",data_class="confidential",encrypted=True)
    bad=systems.unencrypted_sensitive_flows(conn,project)
    assert [f["name"] for f in bad]==["Backup FTP"]

def test_delete_cascades(conn,project):
    a=systems.add_asset(conn,project,"Web")
    threatmod.add_threat(conn,project,"Spoofed",asset_id=a)
    systems.delete_project(conn,project)
    assert systems.list_assets(conn)==[] and threatmod.list_threats(conn)==[]

def test_threat_add_and_annotate(conn,project):
    tid=threatmod.add_threat(conn,project,"Admin spoofed",stride="spoofing",
        likelihood=4,impact=5,residual_likelihood=2,owner="Me",
        review_date="2026-12-01",dread_damage=9,dread_repro=8,dread_exploit=7,
        dread_users=6,dread_discover=8)
    t=threatmod.annotate(threatmod.get_threat(conn,tid),TODAY)
    assert t["inherent_score"]==20 and t["residual_score"]==10
    assert t["dread_score"]==7.6 and t["dread_level"]=="high"
    assert t["is_open"] and t["overdue_review"]
    assert threatmod.overdue_reviews(conn,TODAY)[0]["id"]==tid

def test_threat_residual_defaults_to_inherent(conn,project):
    tid=threatmod.add_threat(conn,project,"T",likelihood=3,impact=3)
    t=threatmod.get_threat(conn,tid)
    assert (t["residual_likelihood"],t["residual_impact"])==(3,3)
    assert t["dread_damage"] is None

@pytest.mark.parametrize("kw",[
    {"stride":"xss"},{"likelihood":9},{"impact":0},{"status":"bad"},
    {"dread_damage":5},  # partial DREAD
    {"dread_damage":99,"dread_repro":1,"dread_exploit":1,"dread_users":1,
     "dread_discover":1},{"review_date":"17-12-2026"}])
def test_threat_validation(conn,project,kw):
    with pytest.raises(ValueError):
        threatmod.add_threat(conn,project,"Bad",**kw)

def test_threat_filters(conn,project):
    threatmod.add_threat(conn,project,"Alpha spoof",stride="spoofing",
                         likelihood=5,impact=5,owner="Sara")
    threatmod.add_threat(conn,project,"Beta tamper",stride="tampering",
                         likelihood=1,impact=2,status="accepted")
    assert len(threatmod.list_threats(conn,project_id=project))==2
    assert threatmod.list_threats(conn,stride="spoofing")[0]["title"]=="Alpha spoof"
    assert threatmod.list_threats(conn,level="critical")[0]["title"]=="Alpha spoof"
    assert threatmod.list_threats(conn,level="low")[0]["title"]=="Beta tamper"
    assert threatmod.list_threats(conn,search="sara")[0]["title"]=="Alpha spoof"
    assert threatmod.list_threats(conn,status="accepted")[0]["title"]=="Beta tamper"
    with pytest.raises(ValueError): threatmod.list_threats(conn,level="huge")

def test_status_workflow(conn,project):
    tid=threatmod.add_threat(conn,project,"T")
    threatmod.set_status(conn,tid,"analyzing")
    threatmod.set_status(conn,tid,"mitigating")
    threatmod.set_status(conn,tid,"mitigated")
    threatmod.set_status(conn,tid,"closed")
    assert threatmod.get_threat(conn,tid)["status"]=="closed"
    with pytest.raises(ValueError): threatmod.set_status(conn,tid,"mitigating")
    threatmod.set_status(conn,tid,"identified")  # reopen
    with pytest.raises(ValueError): threatmod.set_status(conn,tid,"mitigated")
    with pytest.raises(ValueError): threatmod.set_status(conn,9999,"closed")

def test_set_residual_and_dread(conn,project):
    tid=threatmod.add_threat(conn,project,"T",likelihood=5,impact=5)
    threatmod.set_residual(conn,tid,1,2)
    t=threatmod.annotate(threatmod.get_threat(conn,tid))
    assert t["residual_score"]==2 and t["reduction_pct"]==92
    threatmod.set_dread(conn,tid,dread_damage=10,dread_repro=10,dread_exploit=10,
                        dread_users=10,dread_discover=10)
    assert threatmod.annotate(threatmod.get_threat(conn,tid))["dread_score"]==10.0
    with pytest.raises(ValueError): threatmod.set_residual(conn,tid,0,2)
