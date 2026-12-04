import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import dockerfile_check as dc  # noqa: E402
import kube_check as kc  # noqa: E402


def rules(findings):
    return sorted({f[1] for f in findings})


def test_good_manifests_clean():
    docs = kc.load(sorted((HERE / "k8s").glob("*.yaml")))
    assert kc.check(docs) == []


def test_bad_manifest():
    docs = kc.load([HERE / "fixtures" / "bad-workload.yaml"])
    assert rules(kc.check(docs)) == [
        "K8S-01", "K8S-02", "K8S-03", "K8S-04", "K8S-05", "K8S-06",
        "K8S-07", "K8S-08", "K8S-09", "K8S-10"]


def test_dockerfiles():
    good = (HERE / "fixtures" / "Dockerfile.good").read_text()
    assert dc.check(good) == []
    bad = (HERE / "fixtures" / "Dockerfile.bad").read_text()
    assert rules(dc.check(bad)) == ["DF-01", "DF-02", "DF-03", "DF-04"]
    app = (HERE / "app" / "Dockerfile").read_text()
    # The shipped Dockerfile is unpinned until pin-base.sh runs.
    assert rules(dc.check(app)) == ["DF-01"]


def test_server_health():
    import threading
    import urllib.request
    import http.server
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "ch24_server", HERE / "app" / "claims" / "server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                          server.Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz") as r:
        assert r.status == 200
    srv.shutdown()
