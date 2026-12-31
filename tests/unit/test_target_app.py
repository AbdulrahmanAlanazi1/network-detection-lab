"""The target must work normally, and have exactly the flaw we intended."""

import http.client
import importlib.util
import threading
from pathlib import Path
from urllib.parse import quote, urlencode

import pytest

APP = Path(__file__).parents[2] / "lab" / "target" / "app.py"
spec = importlib.util.spec_from_file_location("target_app", APP)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)

INJECTION = "zzz' UNION SELECT username, password FROM users -- "


@pytest.fixture
def request_page(tmp_path):
    database = tmp_path / "shop.db"
    app.create_database(database)
    server = app.make_server("127.0.0.1", 0, database)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def send(method, path, form=None):
        connection = http.client.HTTPConnection(*server.server_address, timeout=5)
        body = urlencode(form) if form else None
        connection.request(method, path, body)
        response = connection.getresponse()
        result = response.status, response.read().decode()
        connection.close()
        return result

    yield send
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("path", ["/", "/health", "/login", "/files/welcome.txt"])
def test_normal_pages_load(request_page, path):
    assert request_page("GET", path)[0] == 200


@pytest.mark.parametrize(
    "path",
    ["/admin", "/files/missing.txt", "/files/../app.py", "/files/%2e%2e%2fapp.py"],
)
def test_unknown_pages_are_not_found(request_page, path):
    assert request_page("GET", path)[0] == 404


def test_login_accepts_only_the_right_password(request_page):
    good = {"username": "alice", "password": "lab-alice-pass"}
    assert request_page("POST", "/login", good)[0] == 200
    assert request_page("POST", "/login", {**good, "password": "wrong"})[0] == 401


def test_login_is_not_injectable(request_page):
    form = {"username": "alice' -- ", "password": "x"}
    assert request_page("POST", "/login", form)[0] == 401


def test_innocent_search_with_sql_words(request_page):
    status, body = request_page("GET", "/search?q=" + quote("union jack"))
    assert status == 200
    assert "union jack mug" in body
    assert "lab-alice-pass" not in body


def test_search_is_injectable(request_page):
    status, body = request_page("GET", "/search?q=" + quote(INJECTION))
    assert status == 200
    assert "lab-alice-pass" in body


def test_injection_cannot_change_data(tmp_path):
    database = tmp_path / "shop.db"
    app.create_database(database)
    with pytest.raises(app.sqlite3.OperationalError, match="readonly"):
        app.query(database, "DELETE FROM users")


def test_target_supports_optional_tls(tmp_path):
    import http.client
    import shutil
    import ssl
    import subprocess
    import threading

    if not shutil.which("openssl"):
        pytest.skip("openssl not installed")
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=shop.lab",
        ],
        check=True, capture_output=True,
    )  # fmt: skip
    database = tmp_path / "shop.db"
    app.create_database(database)
    server = app.make_server("127.0.0.1", 0, database, tls_cert=cert, tls_key=key)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        context = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection("127.0.0.1", server.server_port, context=context)
        conn.request("GET", "/health")
        response = conn.getresponse()
        assert response.status == 200
        assert response.read() == b"ok\n"
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
