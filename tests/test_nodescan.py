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
