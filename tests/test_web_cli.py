import os
import pytest
import app as webapp, cli, db as dbmod, demo_data, systems, threats as threatmod
from conftest import TODAY

@pytest.fixture()
def client(tmp_path, monkeypatch):
    path=str(tmp_path/"web.db")
    monkeypatch.setattr(dbmod,"DEFAULT_DB",path)
    c=dbmod.get_db(path); demo_data.load_demo(c,TODAY); c.close()
    webapp.app.config["TESTING"]=True
    return webapp.app.test_client()

@pytest.mark.parametrize("url,needle",[
    ("/","STRIDE coverage"),("/projects","DEMO Agadir Shop"),
    ("/assets","DEMO Orders database"),("/flows","DEMO Nightly backup"),
    ("/boundaries","DEMO Internet boundary"),("/threats","Admin"),
    ("/mitigations","DEMO MFA"),("/history","demo_loaded"),
    ("/reports","Threats CSV")])
def test_pages_load(client,url,needle):
    r=client.get(url)
    assert r.status_code==200 and needle.encode() in r.data
    assert b"KADIM Mohamed" in r.data

def test_project_and_threat_detail(client):
    r=client.get("/projects/1"); assert r.status_code==200
    assert b"Trust boundaries" in r.data
    r=client.get("/threats/1"); assert r.status_code==200
    assert b"Attack tree" in r.data and b"DEMO MFA" in r.data
    assert client.get("/projects/9999").status_code==404
    assert client.get("/threats/9999").status_code==404

def test_threat_filter(client):
    r=client.get("/threats?stride=spoofing")
    assert b"logs in as admin" in r.data and b"changes order price" not in r.data
    r=client.get("/threats?q=backup")
    assert b"Backup stolen" in r.data

def test_web_create_flow(client):
    r=client.post("/projects",data={"name":"My New Shop","owner":"Me"})
    assert r.status_code==302
    r=client.post("/threats",data={"project_id":"3","title":"New threat",
        "stride":"tampering","likelihood":"4","impact":"4"})
    assert r.status_code==302
    r=client.get("/threats?q=New+threat")
    assert b"16 high" in r.data
    r=client.post("/mitigations",data={"name":"New control"})
    assert r.status_code==302

def test_web_status_and_residual(client):
    r=client.post("/threats/1/status",data={"status":"mitigated"})
    assert r.status_code==302  # mitigating -> mitigated allowed
    r=client.post("/threats/1/status",data={"status":"identified"})
    assert r.status_code==400  # mitigated -> identified not allowed
    r=client.post("/threats/1/residual",
                  data={"residual_likelihood":"1","residual_impact":"1"})
    assert r.status_code==302

def test_web_reports_download(client):
    r=client.get("/reports/markdown")
    assert r.status_code==200 and b"# Threat Modeling Report" in r.data
    for kind in ("threats","mitigations","flows"):
        r=client.get(f"/reports/{kind}.csv")
        assert r.status_code==200 and b"," in r.data
    assert client.get("/reports/nope.csv").status_code==404

def test_web_demo_reload(client):
    assert client.post("/demo").status_code==302
    assert b"DEMO Agadir Shop" in client.get("/projects").data

def run_cli(tmp_path,*args):
    return cli.main(["--db",str(tmp_path/"cli.db"),*args])

def test_cli_flow(tmp_path,capsys):
    assert run_cli(tmp_path,"init-demo")==0
    assert "threats=10" in capsys.readouterr().out
    assert run_cli(tmp_path,"stats")==0
    out=capsys.readouterr().out
    assert "STRIDE coverage" in out and "Threats 10" in out
    assert run_cli(tmp_path,"list-projects")==0
    assert "DEMO Agadir Shop" in capsys.readouterr().out
    assert run_cli(tmp_path,"list-threats","--stride","spoofing")==0
    assert "spoofing" in capsys.readouterr().out
    assert run_cli(tmp_path,"tree","1")==0
    assert "[GOAL]" in capsys.readouterr().out
    assert run_cli(tmp_path,"search","backup")==0
    assert "Backup" in capsys.readouterr().out
    assert run_cli(tmp_path,"history")==0
    assert "demo_loaded" in capsys.readouterr().out

def test_cli_add_and_report(tmp_path,capsys):
    assert run_cli(tmp_path,"add-project","CLI Shop","--owner","Me")==0
    assert run_cli(tmp_path,"add-asset","1","Web server")==0
    assert run_cli(tmp_path,"add-threat","1","CLI threat","--stride","spoofing",
                   "-l","4","-i","5","--dread","9,8,7,6,8")==0
    assert "critical 20" in capsys.readouterr().out
    assert run_cli(tmp_path,"add-mitigation","CLI MFA","--threat","1")==0
    assert run_cli(tmp_path,"set-status","1","analyzing")==0
    out_file=str(tmp_path/"report.md")
    assert run_cli(tmp_path,"report","--out",out_file)==0
    assert "CLI threat" in open(out_file).read()
    assert run_cli(tmp_path,"report","--csv","threats")==0
    assert "CLI threat" in capsys.readouterr().out
    assert run_cli(tmp_path,"list-flows")==0
    assert run_cli(tmp_path,"list-mitigations")==0

def test_cli_errors(tmp_path,capsys):
    assert run_cli(tmp_path,"add-threat","99","No project")==1
    assert "Error" in capsys.readouterr().err
    assert run_cli(tmp_path,"tree","99")==1
