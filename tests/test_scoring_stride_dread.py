import pytest
import scoring

@pytest.mark.parametrize("l,i,score,level", [
    (1,1,1,"low"),(2,2,4,"low"),(1,5,5,"medium"),(3,3,9,"medium"),
    (2,5,10,"high"),(4,4,16,"high"),(4,5,20,"critical"),(5,5,25,"critical"),
    (5,1,5,"medium"),(3,5,15,"high")])
def test_score_and_level(l,i,score,level):
    assert scoring.threat_score(l,i)==score
    assert scoring.level_for(l,i)==level
    assert scoring.risk_level(score)==level

@pytest.mark.parametrize("bad",[0,6,-1,"x",None,True,2.5,"3.5"])
def test_validate_scale_rejects(bad):
    with pytest.raises(ValueError): scoring.validate_scale(bad)

@pytest.mark.parametrize("good,expected",[(1,1),(5,5),("3",3),(4.0,4)])
def test_validate_scale_accepts(good,expected):
    assert scoring.validate_scale(good)==expected

@pytest.mark.parametrize("bad",[0,26,-3])
def test_risk_level_rejects(bad):
    with pytest.raises(ValueError): scoring.risk_level(bad)

@pytest.mark.parametrize("raw,expected",[
    ("spoofing","spoofing"),("Tampering","tampering"),
    ("information disclosure","information_disclosure"),
    ("denial-of-service","denial_of_service"),("dos","denial_of_service"),
    ("eop","elevation_of_privilege")])
def test_stride_normalised(raw,expected):
    assert scoring.validate_stride(raw)==expected

@pytest.mark.parametrize("bad",["xss","","sqli",None])
def test_stride_rejects(bad):
    with pytest.raises(ValueError): scoring.validate_stride(bad)

def dread_dict(**kw):
    d={f:5 for f in scoring.DREAD_FIELDS}; d.update(kw); return d

def test_dread_average_and_level():
    assert scoring.dread_score(dread_dict())==5.0
    assert scoring.dread_level(5.0)=="medium"
    assert scoring.dread_score(dread_dict(dread_damage=10))==6.0
    assert scoring.dread_level(6.0)=="high"

@pytest.mark.parametrize("score,level",[(1,"low"),(3.9,"low"),(4,"medium"),
    (5.9,"medium"),(6,"high"),(7.9,"high"),(8,"critical"),(10,"critical")])
def test_dread_bands(score,level):
    assert scoring.dread_level(score)==level

def test_dread_missing_is_none():
    assert scoring.dread_score(dread_dict(dread_users=None)) is None
    assert scoring.dread_level(None) is None

@pytest.mark.parametrize("bad",[0,11,"x",True])
def test_dread_validate_rejects(bad):
    with pytest.raises(ValueError): scoring.validate_dread(bad)

def test_annotate_residual_and_reduction():
    t={"likelihood":4,"impact":5,"residual_likelihood":2,"residual_impact":5,
       **dread_dict()}
    a=scoring.annotate(t)
    assert a["inherent_score"]==20 and a["inherent_level"]=="critical"
    assert a["residual_score"]==10 and a["residual_level"]=="high"
    assert a["reduction_pct"]==50 and a["dread_score"]==5.0

def test_stride_coverage_and_gaps():
    threats=[{"stride":"spoofing"},{"stride":"spoofing"},{"stride":"tampering"}]
    cov=scoring.stride_coverage(threats)
    assert cov["spoofing"]==2 and cov["tampering"]==1 and cov["repudiation"]==0
    assert "repudiation" in scoring.uncovered_stride(threats)
    assert len(cov)==6

def test_heatmap_counts_and_matrix():
    threats=[{"likelihood":5,"impact":5,"residual_likelihood":1,"residual_impact":1},
             {"likelihood":5,"impact":5,"residual_likelihood":1,"residual_impact":2}]
    counts=scoring.heatmap_counts(threats)
    assert counts[(5,5)]==2 and counts[(1,1)]==0 and len(counts)==25
    assert scoring.heatmap_counts(threats,residual=True)[(1,1)]==1
    rows=scoring.heatmap_matrix(threats)
    assert rows[0]["likelihood"]==5 and rows[-1]["likelihood"]==1
    assert rows[0]["cells"][-1]=={"impact":5,"count":2,"score":25,"level":"critical"}
