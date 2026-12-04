import pathlib
import subprocess

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "practice_conflict.sh"


def test_creates_conflict(tmp_path):
    target = tmp_path / "lab"
    subprocess.run(["bash", str(SCRIPT), str(target)], check=True, capture_output=True)
    status = subprocess.run(["git", "status", "--short"], cwd=target,
                            capture_output=True, text=True, check=True).stdout
    assert "UU access-review.md" in status
    text = (target / "access-review.md").read_text()
    assert "<<<<<<< HEAD" in text and ">>>>>>> feature/monthly-review" in text


def test_refuses_existing_path(tmp_path):
    result = subprocess.run(["bash", str(SCRIPT), str(tmp_path)], capture_output=True)
    assert result.returncode == 1
