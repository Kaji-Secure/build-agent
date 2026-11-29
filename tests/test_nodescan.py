"""The scan of the nodes of the cluster, by a Trivy Job each on the node with its root mounted read-only (nodescan.py), and what the agent sends of it."""
import asyncio
import json

import websockets
from kaji_agent import imagescan, nodescan
from kaji_agent.client import Agent
from test_imagescan import TRIVY, Cluster, Kube, log_of

NODE = {"name": "w1", "os_image": "Ubuntu 24.04.5 LTS", "kernel": "6.8.0-147-generic"}


def test_the_job_is_pinned_to_the_node_and_reads_its_root_read_only_as_a_plain_user():
    job = nodescan.scan_job(Kube(), "w1", "registry.example/trivy:1", [{"name": "pull"}], db_repository="registry.example/db:2")
    pod = job["spec"]["template"]["spec"]
    container = pod["containers"][0]
    assert pod["nodeName"] == "w1" and pod["tolerations"] == [{"operator": "Exists"}] and pod["imagePullSecrets"] == [{"name": "pull"}]
    assert {"name": "host", "hostPath": {"path": "/", "type": "Directory"}} in pod["volumes"]
    assert {"name": "host", "mountPath": "/host", "readOnly": True} in container["volumeMounts"]
    assert container["securityContext"]["runAsNonRoot"] and not container["securityContext"]["allowPrivilegeEscalation"]
    assert "privileged" not in container["securityContext"] and container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    command = container["command"][-1]
    assert "trivy rootfs" in command and "--pkg-types os" in command and "/host/var/lib/containerd" in command and command.endswith("/tmp/report.json")
    assert {"name": "TRIVY_DB_REPOSITORY", "value": "registry.example/db:2"} in container["env"]
    assert job["metadata"]["labels"] == {imagescan.LABEL: "node-scan"}  # not the label of a task: a restart would follow it
    assert job["metadata"]["name"] == nodescan.job_name("w1") != nodescan.job_name("w2")


def test_a_scan_gives_the_os_the_counts_and_the_findings_and_removes_its_job():
    kube = Kube(log_of(TRIVY))
    got = nodescan.scan(kube, "w1", sleep=lambda s: None)
    assert got["node"] == "w1" and got["os"] == "debian 12.5" and got["error"] == "" and got["total"] == 3
    assert got["counts"]["high"] == 1 and got["counts"]["normal"] == 1 and got["counts"]["low"] == 1
    assert kube.calls[0][0] == "POST" and kube.calls[-1][0] == "DELETE" and not kube.jobs


def test_a_job_the_cluster_refuses_is_not_scanned_and_never_clean():
    got = nodescan.scan(Kube(fail_create=True), "w1", sleep=lambda s: None)
    assert got["total"] == 0 and got["findings"] == [] and "could not start the scan" in got["error"]
    clock = iter(range(0, 100000, 100))  # a clock that jumps: the deadline passes at once
    assert "did not end" in nodescan.scan(Kube(never=True), "w1", deadline=0, now=lambda: next(clock), sleep=lambda s: None)["error"]


def test_only_nodes_not_scanned_lately_or_changed_since_are_wanted():
    sig = nodescan.signature(NODE)
    now = lambda: 100000.0  # noqa: E731
    assert nodescan.pending([NODE, {"name": ""}], {}, now) == ["w1"]
    assert nodescan.pending([NODE], {"w1": (now() - 60, True, sig)}, now) == []
    assert nodescan.pending([NODE], {"w1": (now() - 60, True, "old|kernel")}, now) == ["w1"]  # patched since
    assert nodescan.pending([NODE], {"w1": (now() - imagescan.SCAN_EVERY - 1, True, sig)}, now) == ["w1"]
    assert nodescan.pending([NODE], {"w1": (now() - 60, False, sig)}, now) == []
    assert nodescan.pending([NODE], {"w1": (now() - imagescan.RETRY_EVERY - 1, False, sig)}, now) == ["w1"]


async def session(monkeypatch, enabled, messages=(), want=3):
    if enabled:
        monkeypatch.setenv("KAJI_NODE_SCAN", "1")
    monkeypatch.setattr(imagescan, "POLL", 0)
    seen = []

    async def gateway(ws):
        await ws.recv()  # hello
        await ws.send(json.dumps({"type": "welcome"}))
        for m in messages:
            await asyncio.sleep(0.5)
            await ws.send(json.dumps(m))
        try:
            while len(seen) < want:
                seen.append(json.loads(await asyncio.wait_for(ws.recv(), 1.5)))
        except asyncio.TimeoutError:
            pass
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    kube = Cluster(log_of(TRIVY))
    agent = Agent(url, "kb_x", kube=kube, interval=3600)
    async with websockets.connect(url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
        await asyncio.wait_for(agent.session(ws), 20)
    server.close()
    return seen, kube, agent


async def test_the_agent_sends_the_scan_of_each_node_when_it_was_asked_to(monkeypatch):
    seen, kube, agent = await session(monkeypatch, True, want=3)
    nodes = [m for m in seen if m["kind"] == "nodes"]
    assert len(nodes) == 1 and nodes[0]["report"]["nodes"][0]["node"] == "n1" and nodes[0]["report"]["nodes"][0]["total"] == 3
    assert agent.node_scanned["n1"][1] is True
    assert any(m == "DELETE" and nodescan.job_name("n1") in path for m, path in kube.calls)  # its Job was made and taken away


async def test_no_node_is_scanned_unless_it_was_asked_for(monkeypatch):
    seen, kube, agent = await session(monkeypatch, False, want=2)
    assert not [m for m in seen if m["kind"] == "nodes"] and not agent.node_scanned
    assert not any("kaji-node-" in path for _, path in kube.calls)


async def test_the_console_asking_for_a_scan_scans_the_nodes_again_too(monkeypatch):
    seen, _, agent = await session(monkeypatch, True, messages=[{"type": "scan"}], want=8)
    assert len([m for m in seen if m["kind"] == "nodes"]) == 2


def vuln(cve, package, severity="HIGH", fixed="", installed="1"):
    return {"VulnerabilityID": cve, "PkgName": package, "InstalledVersion": installed, "FixedVersion": fixed, "Severity": severity, "Title": cve}


def report_of(*vulns):
    return {"Metadata": {"OS": {"Family": "ubuntu", "Name": "24.04"}}, "Results": [{"Class": "os-pkgs", "Vulnerabilities": list(vulns)}]}


def test_a_cve_in_several_packages_is_one_finding_with_the_worst_severity_and_a_fix_if_any():
    log = log_of(
        report_of(
            vuln("CVE-2024-1", "linux-modules-6.8.0-147-generic", "MEDIUM"),
            vuln("CVE-2024-1", "linux-headers-6.8.0-147", "HIGH", fixed="6.8.0-151"),
            vuln("CVE-2024-1", "linux-tools-6.8.0-147", "LOW"),
            vuln("CVE-2024-2", "libc6", "LOW"),
        )
    )
    os_name, total, findings, counts, fixable = imagescan.parse(log)
    assert (os_name, total, fixable) == ("ubuntu 24.04", 2, 1) and counts == {"high": 1, "normal": 0, "low": 1, "unknown": 0}
    first = findings[0]
    assert first["cve"] == "CVE-2024-1" and first["severity"] == "high" and first["fixed"] == "6.8.0-151"
    assert first["package"].endswith(" and 2 more") and findings[1]["package"] == "libc6"


def test_the_kernels_are_told_by_the_version_in_the_package_name():
    assert nodescan.running_kernel("6.8.0-147-generic") == "6.8.0-147" and nodescan.running_kernel("") == "" and nodescan.running_kernel("rolling") == ""
    for package, want in (
        ("linux-headers-6.8.0-147", "6.8.0-147"),
        ("linux-modules-6.8.0-147-generic", "6.8.0-147"),
        ("linux-image-unsigned-6.8.0-151-generic", "6.8.0-151"),
        ("linux-libc-dev", ""),
        ("linux-tools-common", ""),
        ("libc6", ""),
    ):
        assert nodescan.kernel_of(package) == want


def test_the_cves_of_another_installed_kernel_are_apart_from_those_of_the_node():
    log = log_of(
        report_of(
            vuln("CVE-2024-1", "linux-modules-6.8.0-147-generic"),
            vuln("CVE-2024-1", "linux-headers-6.8.0-147"),
            vuln("CVE-2024-2", "linux-modules-6.8.0-147-generic", "MEDIUM", fixed="6.8.0-151"),
            vuln("CVE-2024-2", "linux-modules-6.8.0-151-generic", "MEDIUM"),
            vuln("CVE-2024-3", "linux-headers-6.8.0-151", "LOW"),
            vuln("CVE-2024-4", "linux-libc-dev", "HIGH"),
            vuln("CVE-2024-5", "libc6", "LOW"),
        )
    )
    got = nodescan.scan(Kube(log), "w1", sleep=lambda s: None, kernel="6.8.0-147-generic")
    assert got["total"] == 4 and got["counts"]["high"] == 2 and got["counts"]["normal"] == 1 and got["counts"]["low"] == 1  # CVE-2024-1, 2, 4, 5
    assert got["fixable"] == 1
    assert got["other_kernels"] == {"6.8.0-151": {"total": 2, "counts": {"high": 0, "normal": 1, "low": 1, "unknown": 0}}}
    assert not any("6.8.0-151" in f["package"] for f in got["findings"])
    whole = nodescan.scan(Kube(log), "w1", sleep=lambda s: None)  # a kernel that is not said: nothing is set apart
    assert whole["other_kernels"] == {} and whole["total"] == 5
