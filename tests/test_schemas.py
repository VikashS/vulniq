import pytest
from pydantic import ValidationError
from vulniq.schemas import Finding

def test_valid_finding_defaults():
    f=Finding(finding_id="1",source="test",finding_type="sca",title="test",resource_id="r",application="a")
    assert f.scanner_severity == "unknown"

def test_cvss_range():
    with pytest.raises(ValidationError):
        Finding(finding_id="1",source="test",finding_type="sca",title="test",resource_id="r",application="a",cvss=11)
