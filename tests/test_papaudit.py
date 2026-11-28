"""The audit of the host with the pap the console gives (papaudit.py)."""
import asyncio
import hashlib
import json
from pathlib import Path

import pytest
import websockets
from kaji_agent import hostscan, papaudit
from kaji_agent.client import Agent

ELF = b"\x7fELF" + b"\x00" * 64
DIGEST = hashlib.sha256(ELF).hexdigest()
OFFER = {"version": "0.9.3", "sha256": DIGEST, "path": "/agent/pap/x86_64", "nvd": "/agent/nvd/rest/json/cves/2.0"}
NVD = {
    "source": "nvd",
    "packages_checked": 40,
    "packages_unmapped": 7,
    "findings": [
        {"package": "dev-libs/openssl-3.0.9", "cve": "CVE-2023-0001", "cvss": 7.5, "severity": "HIGH", "tier": "confirmed", "glsa": "202301-01", "summary": "s", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-0001"}
    ],
}
OSV = {
    "source": "osv",
    "packages_checked": 300,
    "stale_data": True,
    "findings": [{"package": "openssl", "version": "3.0.11-1", "cve": "CVE-2024-1", "advisory": "DEBIAN-CVE-2024-1", "tier": "fixed", "fixed_in": "3.0.13", "urgency": "medium", "summary": "s", "url": "https://osv.dev/x"}],
}


def serving(data=ELF, log=None):
    def fetch(url, token, limit=None):
        if log is not None:
            log.append((url, token))
        return data

    return fetch


def test_the_offer_must_be_well_formed_and_name_the_consoles_own_paths():
    assert papaudit.check_offer(OFFER) == OFFER
    assert papaudit.check_offer({**OFFER, "nvd": "https://elsewhere/x"})["nvd"] == ""
    for bad in (None, "x", {}, {**OFFER, "sha256": "zz"}, {**OFFER, "path": "https://evil/pap"}, {**OFFER, "path": "/agent/pap/../x"}, {**OFFER, "version": 3}):
        assert papaudit.check_offer(bad) is None


def test_the_base_is_the_consoles_host_over_plain_https():
    assert papaudit.base_of("wss://console.kaji.systems/agent/ws") == "https://console.kaji.systems"
    assert papaudit.base_of("ws://127.0.0.1:8000/agent/ws") == "http://127.0.0.1:8000"


def test_the_pap_is_fetched_with_the_token_checked_kept_and_not_fetched_again(tmp_path):
    log = []
    path = papaudit.ensure("https://c", "kb_t", OFFER, tmp_path, fetch=serving(log=log))
    assert path.read_bytes() == ELF and path.stat().st_mode & 0o111
    assert log == [("https://c/agent/pap/x86_64", "kb_t")]
    assert papaudit.ensure("https://c", "kb_t", OFFER, tmp_path, fetch=serving(log=log)) == path
    assert len(log) == 1
    assert [p.name for p in tmp_path.iterdir()] == [path.name]  # no temporary file is left


def test_a_kept_copy_that_was_changed_is_fetched_again_and_older_copies_go(tmp_path):
    old = tmp_path / "pap-0123456789abcdef"
    old.write_bytes(ELF + b"old")
    path = papaudit.ensure("https://c", "t", OFFER, tmp_path, fetch=serving())
    path.write_bytes(b"\x7fELFchanged")
    log = []
    assert papaudit.ensure("https://c", "t", OFFER, tmp_path, fetch=serving(log=log)).read_bytes() == ELF
    assert log and not old.exists()


@pytest.mark.parametrize("data, why", [(ELF + b"x", "sha256"), (b"#!/bin/sh\n", "sha256")])
def test_a_pap_that_does_not_match_the_offered_sha256_is_not_kept(tmp_path, data, why):
    with pytest.raises(papaudit.AuditError, match=why):
        papaudit.ensure("https://c", "t", OFFER, tmp_path, fetch=serving(data))
    assert list(tmp_path.iterdir()) == []


def test_what_matches_the_sha256_but_is_not_an_executable_is_not_kept(tmp_path):
    script = b"#!/bin/sh\necho hi\n"
    with pytest.raises(papaudit.AuditError, match="not an executable"):
        papaudit.ensure("https://c", "t", {**OFFER, "sha256": hashlib.sha256(script).hexdigest()}, tmp_path, fetch=serving(script))
    assert list(tmp_path.iterdir()) == []


def test_a_download_that_fails_is_said(tmp_path):
    def fetch(url, token, limit=None):
        raise OSError("HTTP Error 403: Forbidden")

    with pytest.raises(papaudit.AuditError, match="403"):
        papaudit.ensure("https://c", "t", OFFER, tmp_path, fetch=fetch)


def test_both_shapes_of_what_audit_prints_become_one():
    source, checked, unchecked, stale, found, _ = papaudit.normalise(NVD)
    assert (source, checked, unchecked, stale) == ("nvd", 40, 7, False)
    assert found[0] | {} == {"cve": "CVE-2023-0001", "package": "dev-libs/openssl-3.0.9", "severity": "high", "tier": "confirmed", "cvss": 7.5, "fixed": "", "advisory": "202301-01", "summary": "s", "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-0001"}
    source, checked, unchecked, stale, found, _ = papaudit.normalise(OSV)
    assert (source, checked, unchecked, stale) == ("osv", 300, 0, True)
    assert found[0]["package"] == "openssl-3.0.11-1" and found[0]["severity"] == "normal" and found[0]["fixed"] == "3.0.13"
    with pytest.raises(papaudit.AuditError):
        papaudit.normalise({"source": "x", "findings": []})


def test_the_audit_runs_pap_on_the_hosts_root_with_the_mirror_and_the_token(tmp_path):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"], seen["env"] = cmd, kw["env"]
        seen["conf"] = Path(cmd[cmd.index("--config") + 1]).read_text()
        return type("R", (), {"stdout": json.dumps(NVD), "stderr": "", "returncode": 1})()

    root = tmp_path / "root"
    (root / "var/db/repos/gentoo").mkdir(parents=True)
    result = papaudit.audit("https://c", "kb_t", OFFER, directory=tmp_path / "state", environ={"KAJI_HOST_ROOT": str(root)}, run=run, fetch=serving())
    assert seen["cmd"][1:] == ["--config", str(tmp_path / "state/pap.conf"), "--json", "audit+"]
    assert seen["env"]["NVD_URL"] == "https://c/agent/nvd/rest/json/cves/2.0" and seen["env"]["NVD_API_KEY"] == "kb_t"
    assert f"DB={root}/var/db/pkg" in seen["conf"] and f"PORTDIR={root}/var/db/repos/gentoo" in seen["conf"]
    assert result["error"] == "" and result["pap"] == "0.9.3" and result["source"] == "nvd" and result["total"] == 1


def test_a_pap_that_prints_nothing_says_why_and_its_findings_are_not_none(tmp_path):
    def run(cmd, **kw):
        return type("R", (), {"stdout": "", "stderr": "pap: audit+: NVD is unreachable\n", "returncode": 2})()

    result = papaudit.audit("https://c", "t", OFFER, directory=tmp_path, environ={"KAJI_HOST_ROOT": str(tmp_path)}, run=run, fetch=serving())
    assert "unreachable" in result["error"] and result["findings"] == []


def test_an_agent_in_a_container_is_not_audited_as_if_the_containers_files_were_the_hosts(tmp_path, monkeypatch):
    monkeypatch.setattr(hostscan, "in_container", lambda root=None: True)
    result = papaudit.audit("https://c", "t", OFFER, directory=tmp_path, environ={}, run=lambda *a, **k: pytest.fail("no run"), fetch=serving())
    assert "KAJI_HOST_ROOT" in result["error"]


def test_it_is_due_when_never_done_after_a_day_or_after_an_hour_if_it_failed():
    assert papaudit.due(None, 0) and not papaudit.due((0, True), 3600) and papaudit.due((0, True), 86400)
    assert not papaudit.due((0, False), 100) and papaudit.due((0, False), 3600)


async def test_a_host_agent_runs_the_pap_the_welcome_offered_and_sends_the_audit(monkeypatch):
    from kaji_agent import hostinfo

    monkeypatch.setattr(hostinfo, "report", lambda: {"hostname": "h"})
    monkeypatch.setattr(hostscan, "scan", lambda *a, **k: {"scanned_at": "", "os": "", "total": 0, "findings": [], "error": ""})
    calls = []
    monkeypatch.setattr(papaudit, "audit", lambda base, token, offer, **k: calls.append((base, token, offer)) or {"scanned_at": "2026-11-27T10:00:00Z", "pap": "0.9.3", "source": "nvd", "checked": 1, "unchecked": 0, "stale": False, "total": 0, "findings": [], "error": ""})
    seen = []

    async def gateway(ws):
        await ws.recv()
        await ws.send(json.dumps({"type": "welcome", "pap": OFFER}))
        while len(seen) < 3:
            seen.append(json.loads(await ws.recv()))
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    agent = Agent(f"ws://127.0.0.1:{port}", "kb_x", role="host", interval=3600)
    async with websockets.connect(agent.url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
        await asyncio.wait_for(agent.session(ws), 10)
    server.close()
    assert sorted(m["kind"] for m in seen) == ["audit", "host", "hostscan"]
    assert calls == [(f"http://127.0.0.1:{port}", "kb_x", OFFER)] and agent.audited[1] is True


async def test_without_an_offer_or_when_switched_off_nothing_is_run(monkeypatch):
    from kaji_agent import hostinfo

    monkeypatch.setattr(hostinfo, "report", lambda: {"hostname": "h"})
    monkeypatch.setenv("KAJI_HOST_SCAN", "0")
    monkeypatch.setattr(papaudit, "audit", lambda *a, **k: pytest.fail("no audit"))
    for welcome, env in (({"type": "welcome"}, "1"), ({"type": "welcome", "pap": OFFER}, "0")):
        monkeypatch.setenv("KAJI_PAP_AUDIT", env)

        async def gateway(ws, welcome=welcome):
            await ws.recv()
            await ws.send(json.dumps(welcome))
            await ws.recv()
            await asyncio.sleep(0.3)
            await ws.close()

        server = await websockets.serve(gateway, "127.0.0.1", 0)
        url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with websockets.connect(url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
            await asyncio.wait_for(Agent(url, "kb_x", role="host", interval=3600).session(ws), 10)
        server.close()


def test_a_finding_with_no_severity_is_unknown_and_all_of_them_are_counted():
    data = {
        "source": "osv",
        "findings": [
            {"cve": "CVE-2026-0001", "package": "a", "version": "1", "urgency": "low"},
            {"cve": "CVE-2026-0002", "package": "b", "version": "1"},
            {"cve": "CVE-2026-0003", "package": "c", "version": "1", "urgency": "high"},
        ],
    }
    *_, found, counts = papaudit.normalise(data)
    assert counts == {"high": 1, "normal": 0, "low": 1, "unknown": 1}
    assert [f["severity"] for f in found] == ["high", "low", "unknown"]  # worst first


def test_the_total_is_every_finding_not_the_ones_that_are_sent(monkeypatch):
    monkeypatch.setattr(papaudit, "MAX_FINDINGS", 2)
    data = {"source": "nvd", "findings": [{"cve": f"CVE-2026-{n:04}", "package": "p", "severity": "HIGH"} for n in range(5)]}
    *_, found, counts = papaudit.normalise(data)
    assert len(found) == 2 and sum(counts.values()) == 5
