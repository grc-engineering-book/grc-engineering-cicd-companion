import pathlib
import sys

CH13 = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CH13))
import audit_workflows as aw  # noqa: E402

REPO = CH13.parents[1]


def rules(path):
    return sorted({f["rule"] for f in aw.audit(path)})


def test_vulnerable_workflow_flags_everything():
    assert rules(CH13 / "fixtures" / "vulnerable.yml") == [
        "WF-01", "WF-02", "WF-03", "WF-04", "WF-05"]


def test_fixed_workflow_is_clean():
    assert aw.audit(CH13 / "fixtures" / "fixed.yml") == []


def test_book_workflows_are_clean():
    paths = [REPO / ".github" / "workflows" / "ci.yml",
             *sorted((REPO / "chapters").glob("ch*/workflows/*.yml"))]
    problems = [f for p in paths for f in aw.audit(p)
                if f["rule"] in {"WF-01", "WF-03", "WF-04"}]
    assert problems == []
