import pathlib
import subprocess

CH07 = pathlib.Path(__file__).resolve().parents[1]
CONFIG = str(CH07 / ".yamllint.yml")


def lint(path):
    return subprocess.run(["yamllint", "-c", CONFIG, "-s", str(path)],
                          capture_output=True, text=True).returncode


def test_every_broken_file_fails():
    for path in sorted((CH07 / "broken").glob("*.yaml")):
        assert lint(path) != 0, path.name


def test_every_fixed_file_passes():
    for path in sorted((CH07 / "fixed").glob("*.yaml")):
        assert lint(path) == 0, path.name
