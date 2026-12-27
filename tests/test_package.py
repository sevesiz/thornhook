"""The package builds, installs into the real host, and starts."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile

import pytest

import build

PLUGIN_ID = "sevesiz.thornhook"


def test_archive_is_deterministic_and_lists_every_file() -> None:
    manifest = build.manifest_with_integrity()
    first = build.archive(manifest)
    assert first == build.archive(manifest)
    with zipfile.ZipFile(io.BytesIO(first)) as zipped:
        names = set(zipped.namelist())
        shipped = json.loads(zipped.read("plugin.json"))
    assert names == {"plugin.json", *manifest["integrity"]["files"]}
    assert "backend/__init__.py" in names and "ui/index.html" in names
    assert not any(name.endswith(".pyc") or "__pycache__" in name for name in names)
    for name, digest in shipped["integrity"]["files"].items():
        assert hashlib.sha256((build.PLUGIN / name).read_bytes()).hexdigest() == digest


def test_installs_and_starts_in_the_real_host(host) -> None:
    plugin = host.enable(PLUGIN_ID)
    assert plugin.enabled and plugin.loaded
    assert plugin.meta["package"]["trust"] == "unsigned"
    assert plugin.meta["ui"]["views"][0]["placement"] == "tab"
    actions = {item["id"] for item in host.registry.list()["actions"]}
    assert f"{PLUGIN_ID}.status" in actions


@pytest.mark.asyncio
async def test_status_reports_version_and_modules(host) -> None:
    host.enable(PLUGIN_ID)
    status = await host.registry.invoke_action(f"{PLUGIN_ID}.status", {"location": "plugin"})
    manifest = json.loads((build.PLUGIN / "plugin.json").read_text(encoding="utf-8"))
    assert status["version"] == manifest["version"]
    assert status["sdk"].startswith("1.")
    assert isinstance(status["modules"], list)


def test_a_signed_package_is_trusted_with_its_key(tmp_path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.plugin_packages import PluginPackageManager

    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "key.pem"
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    trusted = tmp_path / "plugin-trusted-keys.json"
    trusted.write_text(json.dumps({"thornhook-test": base64.b64encode(public).decode()}))

    manifest = build.sign(build.manifest_with_integrity(), pem, "thornhook-test")
    packages = PluginPackageManager(tmp_path / "plugins", trusted_keys_path=trusted)
    installed = packages.install(build.archive(manifest), allow_unsigned=False)
    assert installed["trust"] != "unsigned"


def test_backend_never_uses_from_dot_import() -> None:
    """See backend/registry.py: that form fails under the Lanius loader."""
    import re

    offenders = [
        f"{path.name}:{number}"
        for path in (build.PLUGIN / "backend").glob("*.py")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if re.match(r"\s*from\s+\.+\s+import\b", line)
    ]
    assert offenders == []


def test_errors_for_the_user_reach_the_user() -> None:
    """The host shows the text of a PluginApiError only; the tab shows any
    other exception as "Failed to fetch"."""
    import re

    other = [
        f"{path.name}: {match.group(1)}"
        for path in (build.PLUGIN / "backend").glob("*.py")
        for match in re.finditer(r"(?m)^class (\w+Error)\((?!PluginApiError\))", path.read_text(encoding="utf-8"))
    ]
    assert other == []


@pytest.mark.parametrize(("action", "payload", "message"), [
    ("rules-save", {"text": "id: x"}, "rule 1 (x): type must be"),
    ("rate", {"requests_per_second": 0}, "between 0.1 and 50"),
    ("authz-save", {"running": True}, "list the hosts"),
    ("authz-save", {"profiles": [{"id": "Bad Id", "name": "x"}]}, "profile id"),
    ("session-save", {"rules": [{"id": "a", "hosts": []}]}, "at least one host"),
    ("checks-start", {"flow_id": ""}, "select a captured request"),
    ("sequencer-analyze", {"tokens": ["one"]}, "at least two"),
    ("sequencer-collect", {"flow_id": "nope", "token_location": {"kind": "?"}}, "a location needs"),
    ("scripts-host", {"host": "nowhere"}, "no scripts captured"),
])
def test_error_texts_over_http(served, action: str, payload: dict, message: str) -> None:
    response = served.post(f"/api/plugin-actions/{PLUGIN_ID}.{action}/invoke", json={"context": {"location": "plugin", **payload}})
    assert response.status_code in (400, 404) and message in response.json()["detail"]


@pytest.fixture(scope="module")
def served(tmp_path_factory):
    """Lanius's own HTTP API with the plugin installed."""
    import socket

    from app.api.server import create_app
    from app.config import Settings
    from app.plugin_packages import PluginPackageManager
    from fastapi.testclient import TestClient

    def port() -> int:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    data = tmp_path_factory.mktemp("served")
    PluginPackageManager(data / "plugins").install(build.archive(build.manifest_with_integrity()))
    settings = Settings(proxy_port=port(), api_port=port(), data_dir=data, db_path=data / "p.sqlite",
                        confdir=data / "mitm", plugins_dir=data / "plugins")
    with TestClient(create_app(settings), base_url="http://127.0.0.1", raise_server_exceptions=False) as client:
        assert client.post(f"/api/plugins/{PLUGIN_ID}/enable").status_code == 200
        yield client

@pytest.mark.parametrize("stray", ["backend/notes.md", "ui/.app.js.swp", "backend/key.pem", ".env", "backend/.cache/a.py"])
def test_a_file_that_does_not_belong_is_not_shipped(tmp_path, stray: str) -> None:
    (tmp_path / "plugin.json").write_text("{}")
    path = tmp_path / stray
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    with pytest.raises(SystemExit, match="does not look like"):
        build.package_files(tmp_path)
