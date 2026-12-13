from vulniq.risk import calculate_risk

def test_score_bounded_and_explainable():
    f={"cvss":8.1,"internet_exposed":True,"asset_criticality":"critical","data_classification":"restricted"}
    r=calculate_risk(f,{"status":"confirmed"},{"kev_listed":True})
    assert r["score"] == 100 and r["priority"] == "critical" and r["reasons"]

def test_unknown_inputs_do_not_crash():
    assert calculate_risk({}, {}, {})["priority"] in {"low","medium","high","critical"}
