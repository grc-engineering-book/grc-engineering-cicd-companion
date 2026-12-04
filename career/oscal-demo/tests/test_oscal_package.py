import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import make_package  # noqa: E402


def test_package_valid(tmp_path, capsys):
    assert make_package.main([str(tmp_path / "pkg")]) == 0
    out = capsys.readouterr().out
    assert out.count("0 error(s)") == 3
