"""HTTPS for the demo: the certificate command and the HSTS header."""
import os

from cryptography import x509

from tests.test_contributions import app  # noqa: F401  (fixture)


def test_hsts_only_over_https(app):
    client = app.test_client()
    assert "Strict-Transport-Security" not in client.get("/auth/login").headers
    secure = client.get("/auth/login", base_url="https://localhost")
    assert secure.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_make_cert_writes_a_certificate_for_localhost(app, tmp_path):
    app.instance_path = str(tmp_path)  # never touch the real instance folder
    result = app.test_cli_runner().invoke(args=["make-cert"])
    assert result.exit_code == 0, result.output
    cert_path = os.path.join(app.instance_path, "cert.pem")
    key_path = os.path.join(app.instance_path, "key.pem")
    with open(cert_path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "localhost" in names.get_values_for_type(x509.DNSName)
    assert os.stat(key_path).st_mode & 0o077 == 0  # owner only
