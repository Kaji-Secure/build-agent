"""The scan of the images that run in the cluster, by a Trivy Job each (imagescan.py), and what the agent sends of it."""
import asyncio
import json

import pytest
import websockets
from kaji_agent import imagescan
from kaji_agent.client import Agent
from kaji_agent.kube import KubeError

NS = "kaji-agent"
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
TRIVY = {
    "Metadata": {"OS": {"Family": "debian", "Name": "12.5"}},
    "Results": [
        {
            "Class": "os-pkgs",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-2024-1", "PkgName": "libc6", "InstalledVersion": "2.36", "FixedVersion": "2.37", "Severity": "LOW", "Title": "t1", "PrimaryURL": "https://x/1"},
                {"VulnerabilityID": "CVE-2024-2", "PkgName": "openssl", "InstalledVersion": "3.0", "Severity": "CRITICAL", "Title": "t2"},
                {"VulnerabilityID": "CVE-2024-2", "PkgName": "openssl", "InstalledVersion": "3.0", "Severity": "CRITICAL", "Title": "again"},
                {"VulnerabilityID": "CVE-2024-3", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "MEDIUM"},
            ],
        },
        {"Class": "lang-pkgs", "Vulnerabilities": None},
    ],
}


def log_of(report, noise="2024-01-01 WARN something\n"):
    """What the Job prints for a Trivy report: a JSON line for each target and each finding (imagescan.TEMPLATE)."""
    os_info = (report.get("Metadata") or {}).get("OS") or {}
    lines = []
    for result in report.get("Results") or []:
        target = f"x ({os_info['Family']} {os_info['Name']})" if result.get("Class") == "os-pkgs" else "app"
        lines.append(json.dumps({"t": target, "c": result.get("Class")}))
        for v in result.get("Vulnerabilities") or []:
            lines.append(
                json.dumps(
                    {
                        "cve": v["VulnerabilityID"],
                        "pkg": v["PkgName"],
                        "inst": v.get("InstalledVersion", ""),
                        "fix": v.get("FixedVersion", ""),
                        "sev": v.get("Severity", ""),
                        "title": v.get("Title", ""),
                        "url": v.get("PrimaryURL", ""),
                    }
                )
            )
    return f"{noise}{imagescan.MARKER}\n" + "".join(line + "\n" for line in lines)


class Kube:
    """A cluster that runs a Job when it is created and answers with a log."""

    namespace = NS

    def __init__(self, log=None, fail_create=False, never=False, pod_status=None):
        self.log, self.fail_create, self.never, self.pod_status = log, fail_create, never, pod_status or {}
        self.jobs, self.calls, self.posted = {}, [], []

    def request(self, method, path, body=None, raw=False):
        self.calls.append((method, path))
        if method == "POST":
            if self.fail_create:
                raise OSError("forbidden")
            self.jobs[body["metadata"]["name"]] = body
            self.posted.append(body)
            return body
        if method == "DELETE":
            self.jobs.pop(path.split("/jobs/")[1].split("?")[0], None)
            return {}
        if "/log" in path:
            return self.log
        if "/pods?" in path:
            return {"items": [{"metadata": {"name": "pod-1"}, "status": self.pod_status}]}
        return {"status": {} if self.never else {"succeeded": 1}}


def run(kube, **kw):
    return imagescan.scan(kube, "docker.io/library/nginx:1.27", DIGEST, sleep=lambda s: None, **kw)


def test_a_report_gives_the_os_and_the_findings_worst_first_each_once():
    found = run(Kube(log_of(TRIVY)))
    assert found["error"] == "" and found["os"] == "debian 12.5" and found["total"] == 3
    assert [(f["cve"], f["severity"]) for f in found["findings"]] == [
        ("CVE-2024-2", "high"),
        ("CVE-2024-3", "normal"),
        ("CVE-2024-1", "low"),
    ]
    assert found["findings"][2] == {"cve": "CVE-2024-1", "package": "libc6", "installed": "2.36", "fixed": "2.37", "severity": "low", "title": "t1", "url": "https://x/1"}
    assert found["image"] == "docker.io/library/nginx:1.27" and found["digest"] == DIGEST and found["scanned_at"].endswith("Z")


def test_a_clean_image_has_no_findings_and_no_error():
    found = run(Kube(log_of({"Metadata": {"OS": {"Family": "alpine", "Name": "3.20"}}, "Results": [{"Class": "os-pkgs", "Vulnerabilities": None}]})))
    assert found["error"] == "" and found["findings"] == [] and found["os"] == "alpine 3.20"


def test_the_findings_of_one_image_are_bounded(monkeypatch):
    monkeypatch.setattr(imagescan, "MAX_FINDINGS", 2)
    found = run(Kube(log_of(TRIVY)))
    assert found["total"] == 3 and len(found["findings"]) == 2


def test_a_scan_that_could_not_run_says_why_and_is_not_clean():
    found = run(Kube("FATAL unable to find the specified image\nFATAL Fatal error: scan error: pull access denied\n"))
    assert found["error"] == "FATAL Fatal error: scan error: pull access denied" and found["findings"] == []
    assert "not JSON" in run(Kube(f"{imagescan.MARKER}\n<html>"))["error"]
    assert run(Kube(""))["error"] == "Trivy printed nothing"
    cut = log_of(TRIVY) + '{"cve":"CVE-2024-9","pkg":"cut-off-by-the-limi'  # a log cut at LOG_LIMIT: the last line is lost, the rest is kept
    assert run(Kube(cut))["total"] == 3 and run(Kube(f"{imagescan.MARKER}\n"))["error"] == ""  # nothing printed after the marker: nothing found


class Leftover(Kube):
    """A cluster that still has the Job of an agent that died: the first POST is refused as a duplicate, and the Job is gone once it is deleted."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.left = True

    def request(self, method, path, body=None, raw=False):
        if method == "POST" and self.left:
            self.calls.append((method, path))
            raise KubeError(409, "already exists")
        if method == "DELETE":
            self.left = False
        if method == "GET" and "/jobs/" in path and self.left is False and not self.jobs:
            raise KubeError(404, "gone")
        return super().request(method, path, body, raw)


def test_a_job_left_by_an_agent_that_died_is_taken_away_and_the_scan_goes_on():
    found = run(Leftover(log_of(TRIVY)))
    assert found["error"] == "" and found["total"] == 3


def test_the_log_is_read_with_a_limit_and_a_job_that_cannot_be_made_or_does_not_end_is_an_error():
    kube = Kube(log_of(TRIVY))
    run(kube)
    assert any("/log?limitBytes=" in path for _, path in kube.calls)
    test_a_job_that_cannot_be_made_or_does_not_end_is_an_error()


def test_a_job_that_cannot_be_made_or_does_not_end_is_an_error():
    assert "could not start the scan" in run(Kube(fail_create=True))["error"]
    ticks = iter(range(0, 10_000, 400))
    kube = Kube(never=True)
    got = imagescan.scan(kube, "a:1", DIGEST, deadline=10, sleep=lambda s: None, now=lambda: next(ticks))
    assert got["error"] == "the scan did not end in time"
    assert not kube.jobs  # whatever happened, the Job is removed


def test_a_trivy_image_the_cluster_cannot_pull_is_said_at_once_not_after_the_deadline():
    waiting = {"containerStatuses": [{"state": {"waiting": {"reason": "ImagePullBackOff", "message": "Back-off pulling image \"ghcr.io/x/trivy\""}}}]}
    kube = Kube(never=True, pod_status=waiting)
    ticks = iter(range(0, 10_000))
    got = imagescan.scan(kube, "a:1", DIGEST, trivy_image="ghcr.io/x/trivy:1", sleep=lambda s: None, now=lambda: next(ticks))
    assert got["error"].startswith("the cluster could not pull the Trivy image ghcr.io/x/trivy:1: Back-off pulling image")
    assert not kube.jobs  # the Job is removed
    first_try = {"containerStatuses": [{"state": {"waiting": {"reason": "ErrImagePull"}}}]}
    assert imagescan.pull_failure({"status": first_try}) == ""  # the first failure is not yet the answer


def test_the_job_runs_trivy_on_the_digest_as_a_plain_user_and_is_removed():
    kube = Kube(log_of(TRIVY))
    run(kube, trivy_image="registry.example/trivy:1", pull_secrets=[{"name": "pull"}])
    assert [m for m, _ in kube.calls][0] == "POST" and kube.calls[-1][0] == "DELETE" and not kube.jobs
    job = imagescan.scan_job(kube, "docker.io/library/nginx:1.27", DIGEST, "registry.example/trivy:1", [{"name": "pull"}])
    pod = job["spec"]["template"]["spec"]
    container = pod["containers"][0]
    assert container["image"] == "registry.example/trivy:1" and container["command"][-1] == f"docker.io/library/nginx@{DIGEST}"
    assert container["securityContext"]["runAsNonRoot"] and not container["securityContext"]["allowPrivilegeEscalation"]
    assert pod["imagePullSecrets"] == [{"name": "pull"}] and "nodeName" not in pod
    assert job["metadata"]["labels"] == {imagescan.LABEL: "scan"}  # not the label of a task: a restart would follow it


@pytest.mark.parametrize(
    "image,want",
    [
        ("nginx:1.27", f"nginx@{DIGEST}"),
        ("localhost:5000/team/app:v1", f"localhost:5000/team/app@{DIGEST}"),
        ("localhost:5000/app", f"localhost:5000/app@{DIGEST}"),
        (f"ghcr.io/o/i@{DIGEST}", f"ghcr.io/o/i@{DIGEST}"),
        (f"ghcr.io/o/i:v2@{DIGEST}", f"ghcr.io/o/i@{DIGEST}"),
    ],
)
def test_the_reference_is_the_name_and_the_digest(image, want):
    assert imagescan.reference(image, DIGEST) == want


def test_only_images_with_a_digest_not_scanned_lately_are_wanted():
    images = [{"image": "a:1", "digest": DIGEST}, {"image": "b:1", "digest": ""}, {"image": "a:2", "digest": DIGEST}, {"image": "c:1", "digest": OTHER}]
    assert imagescan.pending(images, {}, now=lambda: 0) == [("a:1", DIGEST), ("c:1", OTHER)]  # one scan for a digest, none without one
    done = {DIGEST: (0, True), OTHER: (0, False)}
    assert imagescan.pending(images, done, now=lambda: imagescan.RETRY_EVERY + 1) == [("c:1", OTHER)]  # a failure is tried again sooner
    assert imagescan.pending(images, done, now=lambda: imagescan.SCAN_EVERY + 1) == [("a:1", DIGEST), ("c:1", OTHER)]


class Cluster(Kube):
    """The pods list of the cluster report as well as the Jobs."""

    def request(self, method, path, body=None, raw=False):
        if path == "/api/v1/nodes":
            return {"items": [{"metadata": {"name": "n1"}, "status": {"nodeInfo": {"osImage": "Ubuntu"}}}]}
        if path.startswith("/api/v1/pods"):
            return {
                "items": [
                    {
                        "metadata": {"name": "web-1", "namespace": "default"},
                        "status": {"phase": "Running", "containerStatuses": [{"image": "nginx:1.27", "imageID": f"docker.io/library/nginx@{DIGEST}"}]},
                    }
                ]
            }
        if path == "/version":
            return {"gitVersion": "v1.31.1"}
        if "/pods/" in path and "/log" not in path:
            return None  # the agent's own pod is not readable: no pull secrets
        return super().request(method, path, body, raw)


async def test_the_agent_sends_the_cluster_and_then_the_scan_of_each_image(monkeypatch):
    seen = []
    monkeypatch.setattr(imagescan, "POLL", 0)

    async def gateway(ws):
        await ws.recv()  # hello
        await ws.send(json.dumps({"type": "welcome"}))
        while len(seen) < 2:
            seen.append(json.loads(await ws.recv()))
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    agent = Agent(url, "kb_x", kube=Cluster(log_of(TRIVY)), interval=3600)
    async with websockets.connect(url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
        await asyncio.wait_for(agent.session(ws), 10)
    server.close()
    assert [(m["type"], m["kind"]) for m in seen] == [("report", "cluster"), ("report", "images")]
    scan = seen[1]["report"]["images"][0]
    assert scan["digest"] == DIGEST and scan["total"] == 3 and scan["error"] == ""
    assert agent.scanned[DIGEST][1] is True


async def test_the_console_can_ask_for_every_image_again(monkeypatch):
    seen = []
    monkeypatch.setattr(imagescan, "POLL", 0)

    async def gateway(ws):
        await ws.recv()  # hello
        await ws.send(json.dumps({"type": "welcome"}))
        while [m["kind"] for m in seen].count("images") < 1:
            seen.append(json.loads(await ws.recv()))
        await asyncio.sleep(0.2)  # the first scan is over: it is not scanned again on its own
        await ws.send(json.dumps({"type": "scan"}))
        while [m["kind"] for m in seen].count("images") < 2:
            seen.append(json.loads(await ws.recv()))
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    agent = Agent(url, "kb_x", kube=Cluster(log_of(TRIVY)), interval=3600)
    async with websockets.connect(url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
        await asyncio.wait_for(agent.session(ws), 10)
    server.close()
    assert [m["kind"] for m in seen].count("images") == 2


async def test_the_console_can_ask_for_one_image_again(monkeypatch):
    seen = []
    monkeypatch.setattr(imagescan, "POLL", 0)

    async def gateway(ws):
        await ws.recv()  # hello
        await ws.send(json.dumps({"type": "welcome"}))
        while [m["kind"] for m in seen].count("images") < 1:
            seen.append(json.loads(await ws.recv()))
        await asyncio.sleep(0.2)
        await ws.send(
            json.dumps({"type": "scan", "digest": OTHER})
        )  # not an image that runs: nothing to scan
        await ws.send(json.dumps({"type": "scan", "digest": "not-a-digest"}))
        await asyncio.sleep(0.3)
        await ws.send(json.dumps({"type": "scan", "digest": DIGEST}))
        while [m["kind"] for m in seen].count("images") < 2:
            seen.append(json.loads(await ws.recv()))
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    agent = Agent(url, "kb_x", kube=Cluster(log_of(TRIVY)), interval=3600)
    async with websockets.connect(
        url, additional_headers={"Authorization": "Bearer kb_x"}
    ) as ws:
        await asyncio.wait_for(agent.session(ws), 10)
    server.close()
    scans = [m["report"]["images"][0]["digest"] for m in seen if m["kind"] == "images"]
    assert scans == [DIGEST, DIGEST]


async def test_no_job_is_started_when_the_user_switched_the_scan_off(monkeypatch):
    monkeypatch.setenv("KAJI_IMAGE_SCAN", "0")
    kube = Cluster(log_of(TRIVY))
    seen = []

    async def gateway(ws):
        await ws.recv()
        await ws.send(json.dumps({"type": "welcome"}))
        seen.append(json.loads(await ws.recv()))
        await asyncio.sleep(0.3)
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    async with websockets.connect(url, additional_headers={"Authorization": "Bearer kb_x"}) as ws:
        await asyncio.wait_for(Agent(url, "kb_x", kube=kube, interval=3600).session(ws), 10)
    server.close()
    assert seen[0]["kind"] == "cluster" and not kube.jobs and not any(m == "POST" for m, _ in kube.calls)


def test_without_a_setting_the_public_trivy_is_used_and_a_blank_one_is_no_setting():
    assert imagescan.trivy_image({}) == imagescan.TRIVY_IMAGE == "ghcr.io/aquasecurity/trivy:0.76.2"
    assert imagescan.trivy_image({"KAJI_TRIVY_IMAGE": "  "}) == imagescan.TRIVY_IMAGE
    assert imagescan.trivy_image({"KAJI_TRIVY_IMAGE": " registry.corp/sec/trivy:1 "}) == "registry.corp/sec/trivy:1"
    assert imagescan.setting("KAJI_TRIVY_DB_REPOSITORY", {}) == ""


def test_the_job_uses_the_internal_image_and_database_when_they_are_set_and_the_public_ones_when_not():
    kube = Kube()
    plain = imagescan.scan_job(kube, "a:1", DIGEST, imagescan.trivy_image({}), [])
    env = plain["spec"]["template"]["spec"]["containers"][0]["env"]
    assert plain["spec"]["template"]["spec"]["containers"][0]["image"].startswith("ghcr.io/aquasecurity/trivy:")
    assert [e["name"] for e in env] == ["TRIVY_CACHE_DIR"]  # no database setting: Trivy's own default, the public one
    own = imagescan.scan_job(kube, "a:1", DIGEST, "registry.corp/sec/trivy:1", [{"name": "corp"}], "registry.corp/sec/trivy-db:2")
    container = own["spec"]["template"]["spec"]["containers"][0]
    assert container["image"] == "registry.corp/sec/trivy:1" and {"name": "TRIVY_DB_REPOSITORY", "value": "registry.corp/sec/trivy-db:2"} in container["env"]
    assert own["spec"]["template"]["spec"]["imagePullSecrets"] == [{"name": "corp"}]


def test_the_pull_secrets_are_the_agents_own(monkeypatch):
    monkeypatch.setattr(imagescan.nodeprobe, "own_pod", lambda kube: ("img", [{"name": "agent-pull"}]))
    assert imagescan.pull_secrets_of_agent(Kube()) == [{"name": "agent-pull"}]
    monkeypatch.setattr(imagescan.nodeprobe, "own_pod", lambda kube: None)
    assert imagescan.pull_secrets_of_agent(Kube()) == []


def test_the_database_repository_reaches_the_scan(monkeypatch):
    kube = Kube(log_of(TRIVY))
    imagescan.scan(kube, "a:1", DIGEST, "t:1", [], "registry.corp/db:2", sleep=lambda s: None)
    # the Job was made with it, and removed
    assert kube.calls[0][0] == "POST" and not kube.jobs


def test_a_registry_that_wants_a_login_is_said_so_not_shown_as_the_end_of_its_html_page():
    log = (
        "FATAL\tFatal error\trun error: remote error: GET https://r.example/v2/x/manifests/1: "
        "unexpected status code 401 Unauthorized: <html><body><h1>401 Unauthorized</h1>\n"
        "You need a valid user and password.\n</body></html>\n"
    )
    with pytest.raises(ValueError, match=r"needs a login \(401\)"):
        imagescan.rows_of(log)


def test_ghcr_says_it_in_words_and_that_is_a_login_too():
    log = (
        "FATAL\tFatal error\trun error: * remote error: GET https://ghcr.io/token?scope=repository%3Ax%2Fy%3Apull&service=ghcr.io: "
        "UNAUTHORIZED: authentication required\n"
    )
    with pytest.raises(ValueError, match=r"needs a login \(401\)"):
        imagescan.rows_of(log)
    with pytest.raises(ValueError, match=r"refused the pull \(403\)"):
        imagescan.rows_of("FATAL\tDENIED: requested access to the resource is denied\n")


def test_a_failed_login_says_what_to_do_about_it():
    error = f"the registry needs a login (401): {imagescan.NEEDS_LOGIN}"
    assert "imageScan.pullSecrets" in imagescan.login_hint(
        error, enabled=False, found=False
    )
    assert "None of the pull secrets" in imagescan.login_hint(
        error, enabled=True, found=False
    )
    assert "was refused" in imagescan.login_hint(error, enabled=True, found=True)
    assert "may not read secrets" in imagescan.login_hint(
        error, enabled=True, found=False, forbidden=True
    )
    assert (
        imagescan.login_hint("the image is gone", False, False) == ""
        and imagescan.login_hint("", True, True) == ""
    )


def test_the_images_of_a_cluster_are_scanned_every_week_and_the_hosts_every_day():
    from kaji_agent import hostscan, papaudit

    assert (
        imagescan.SCAN_EVERY == 7 * 24 * 3600
        and hostscan.SCAN_EVERY == papaudit.SCAN_EVERY == 24 * 3600
    )


def b64(config):
    import base64

    return base64.b64encode(json.dumps(config).encode()).decode()


class Secrets(Kube):
    """A cluster with pull secrets: ``{(namespace, name): data}``."""

    def __init__(self, secrets, **kw):
        super().__init__(**kw)
        self.secrets = secrets

    def request(self, method, path, body=None, raw=False):
        if method == "GET" and "/secrets/" in path:
            ns, name = path.split("/namespaces/")[1].split("/secrets/")
            if (ns, name) not in self.secrets:
                raise KubeError(403, "forbidden")
            return {"data": self.secrets[(ns, name)]}
        return super().request(method, path, body, raw)


def test_an_image_gets_only_the_login_of_its_own_registry_from_the_pull_secrets_of_its_pods():
    kube = Secrets(
        {
            ("shop", "regcred"): {
                ".dockerconfigjson": b64(
                    {"auths": {"registry.example.com": {"auth": "YTpi"}, "https://index.docker.io/v1/": {"auth": "eDp5"}}}
                )
            },
            ("shop", "old"): {".dockercfg": b64({"registry.example.com": {"auth": "b2xk"}})},
        }
    )
    refs = [{"namespace": "shop", "name": "regcred"}, {"namespace": "shop", "name": "nope"}, {"namespace": "shop", "name": "old"}]
    login = imagescan.login_for(kube, "registry.example.com/team/app:1", refs)
    assert json.loads(login["stringData"]["config.json"]) == {"auths": {"registry.example.com": {"auth": "YTpi"}}}
    hub = imagescan.login_for(kube, "library/nginx:1", refs)
    assert json.loads(hub["stringData"]["config.json"]) == {"auths": {"https://index.docker.io/v1/": {"auth": "eDp5"}}}
    assert imagescan.login_for(kube, "ghcr.io/x/y:1", refs) is None
    assert imagescan.login_for(kube, "registry.example.com/a:1", None) is None
    forbidden = []  # "nope" is not readable (the Secrets double answers 403): the agent says so, it is not a missing login
    assert imagescan.login_for(
        kube, "ghcr.io/x/y:1", refs, forbidden
    ) is None and forbidden == ["nope"]


def test_a_scan_with_a_login_mounts_it_and_the_secret_is_owned_by_the_job():
    kube = Kube(log_of(TRIVY))
    login = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "stringData": {"config.json": "{}"}}
    found = imagescan.scan(kube, "registry.example.com/a:1", DIGEST, login=login, poll=0, sleep=lambda s: None)
    assert found["error"] == ""
    name = imagescan.job_name(DIGEST)
    job = next(b for b in kube.posted if b["kind"] == "Job")
    spec = job["spec"]["template"]["spec"]
    assert {"name": "login", "secret": {"secretName": name}} in spec["volumes"]
    assert {"name": "DOCKER_CONFIG", "value": "/login"} in spec["containers"][0]["env"]
    secret = next(b for b in kube.posted if b["kind"] == "Secret")
    assert secret["metadata"]["ownerReferences"][0]["name"] == name
    assert imagescan.scan_job(kube, "a:1", DIGEST, "t", [])["spec"]["template"]["spec"]["volumes"] == [{"name": "tmp", "emptyDir": {}}]


SETTINGS = {
    "resources": {
        "requests": {"ephemeral-storage": "2Gi"},
        "limits": {"memory": "4Gi", "ephemeral-storage": "6Gi"},
    },
    "nodeSelector": {"disk": "scratch"},
    "tolerations": [
        {
            "key": "dedicated",
            "operator": "Equal",
            "value": "scans",
            "effect": "NoSchedule",
        }
    ],
    "affinity": {
        "nodeAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": []}
        }
    },
    "priorityClassName": "low",
    "tmp": {"medium": "Memory", "sizeLimit": "3Gi"},
}


def test_the_scan_job_gets_what_the_user_asked_of_its_pod():
    pod = imagescan.scan_job(Kube(), "a:1", DIGEST, "t:1", [], settings=SETTINGS)[
        "spec"
    ]["template"]["spec"]
    container = pod["containers"][0]
    # theirs over ours, one by one: what they did not name stays
    assert container["resources"] == {
        "requests": {"cpu": "100m", "memory": "256Mi", "ephemeral-storage": "2Gi"},
        "limits": {"memory": "4Gi", "ephemeral-storage": "6Gi"},
    }
    assert (
        pod["nodeSelector"] == {"disk": "scratch"}
        and pod["tolerations"][0]["key"] == "dedicated"
        and "nodeAffinity" in pod["affinity"]
    )
    assert pod["priorityClassName"] == "low"
    assert next(v for v in pod["volumes"] if v["name"] == "tmp")["emptyDir"] == {
        "medium": "Memory",
        "sizeLimit": "3Gi",
    }


def test_without_settings_the_scan_job_is_as_it_was():
    pod = imagescan.scan_job(Kube(), "a:1", DIGEST, "t:1", [])["spec"]["template"][
        "spec"
    ]
    assert pod["containers"][0]["resources"] == {
        "requests": {"cpu": "100m", "memory": "256Mi"},
        "limits": {"memory": "2Gi"},
    }
    assert not {"nodeSelector", "tolerations", "affinity", "priorityClassName"} & set(
        pod
    )
    assert next(v for v in pod["volumes"] if v["name"] == "tmp")["emptyDir"] == {}


def test_a_node_scan_runs_on_its_node_whatever_the_user_says_of_where_jobs_run():
    from kaji_agent import nodescan

    pod = nodescan.scan_job(Kube(), "w1", "t:1", [], settings=SETTINGS)["spec"][
        "template"
    ]["spec"]
    assert (
        pod["nodeName"] == "w1"
        and pod["tolerations"] == [{"operator": "Exists"}]
        and "nodeSelector" not in pod
        and "affinity" not in pod
    )
    assert (
        pod["priorityClassName"] == "low"
        and pod["containers"][0]["resources"]["limits"]["ephemeral-storage"] == "6Gi"
    )


def test_the_settings_of_the_jobs_come_from_json_and_a_mistake_never_stops_a_scan(
    caplog,
):
    good = json.dumps(
        {**SETTINGS, "parallel": 1, "nodeSelector": {}, "priorityClassName": ""}
    )
    found = imagescan.job_settings({"KAJI_SCAN_JOB": good})
    assert (
        "nodeSelector" not in found
        and "priorityClassName" not in found
        and found["parallel"] == 1
        and found["tmp"]["medium"] == "Memory"
    )
    assert (
        imagescan.job_settings({})
        == imagescan.job_settings({"KAJI_SCAN_JOB": " "})
        == {}
    )
    assert (
        imagescan.job_settings({"KAJI_SCAN_JOB": "{nope"}) == {}
        and imagescan.job_settings({"KAJI_SCAN_JOB": "[1]"}) == {}
    )
    wrong = {
        "KAJI_SCAN_JOB": json.dumps(
            {
                "tolerations": {"a": 1},
                "parallel": True,
                "hostNetwork": True,
                "resources": {"limits": {"memory": "1Gi"}},
            }
        )
    }
    assert imagescan.job_settings(wrong) == {
        "resources": {"limits": {"memory": "1Gi"}}
    }  # the rest is left out, and the log says so
    assert "hostNetwork" in caplog.text
    assert imagescan.job_settings({"KAJI_SCAN_JOB": json.dumps({"parallel": 0})}) == {}


def test_the_user_may_ask_for_fewer_jobs_at_a_time():
    assert (
        imagescan.parallel({"parallel": 1}, 2) == 1
        and imagescan.parallel({}, 2) == 2
        and imagescan.parallel(None, 1) == 1
    )


def test_with_a_trivy_server_the_jobs_ask_it_and_fetch_no_database():
    from kaji_agent import nodescan

    server = "http://kaji-agent-trivy.kaji-agent.svc:4954"
    assert (
        imagescan.trivy_server({"KAJI_TRIVY_SERVER": f" {server} "}) == server
        and imagescan.trivy_server({}) == ""
    )
    for job in (
        imagescan.scan_job(
            Kube(), "a:1", DIGEST, "t:1", [], "registry.corp/db:2", server=server
        ),
        nodescan.scan_job(Kube(), "w1", "t:1", [], "registry.corp/db:2", server=server),
    ):
        env = {
            e["name"]: e["value"]
            for e in job["spec"]["template"]["spec"]["containers"][0]["env"]
        }
        assert (
            env["TRIVY_SERVER"] == server and "TRIVY_DB_REPOSITORY" not in env
        )  # the server has the database, so a repository for it is of no use here


def test_without_a_trivy_server_the_jobs_fetch_the_database_as_before():
    env = {
        e["name"]: e["value"]
        for e in imagescan.scan_job(
            Kube(), "a:1", DIGEST, "t:1", [], "registry.corp/db:2"
        )["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert (
        "TRIVY_SERVER" not in env and env["TRIVY_DB_REPOSITORY"] == "registry.corp/db:2"
    )


def test_a_trivy_server_that_does_not_answer_is_not_ready_and_one_that_does_is():
    class Answer:
        def __init__(self, status):
            self.status = status

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    assert imagescan.server_ready(
        "http://s:4954/",
        lambda url, timeout: Answer(200)
        if url == "http://s:4954/healthz"
        else Answer(404),
    )

    def refused(url, timeout):
        raise ConnectionRefusedError()

    assert not imagescan.server_ready("http://s:4954", refused)
    assert not imagescan.server_ready("http://s:4954", lambda url, timeout: Answer(503))


def test_a_client_that_could_not_reach_its_trivy_server_says_so_and_not_the_end_of_a_long_line():
    log = (
        "FATAL\tFatal error\trun error: image scan error: scan failed: failed analysis: unable to get missing layers: "
        'twirp error internal: failed to do request: Post "http://kaji-agent-trivy.kaji-agent.svc:4954/twirp/trivy.cache.v1.Cache/MissingBlobs": dial tcp: connection refused\n'
    )
    with pytest.raises(
        ValueError, match="Trivy server of the chart .* could not be reached"
    ):
        imagescan.rows_of(log)


async def test_no_scan_is_started_while_the_trivy_server_does_not_answer(monkeypatch):
    monkeypatch.setattr(imagescan, "SERVER_WAIT", 0)
    monkeypatch.setattr(imagescan, "SERVER_POLL", 0)
    monkeypatch.setattr(imagescan, "server_ready", lambda server: False)
    kube = Cluster(log_of(TRIVY))
    seen = []

    async def gateway(ws):
        await ws.recv()
        await ws.send(json.dumps({"type": "welcome"}))
        seen.append(json.loads(await ws.recv()))
        await asyncio.sleep(0.4)
        await ws.close()

    server = await websockets.serve(gateway, "127.0.0.1", 0)
    url = f"ws://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    agent = Agent(url, "kb_x", kube=kube, interval=3600)
    agent.trivy_server = "http://kaji-agent-trivy.kaji-agent.svc:4954"
    async with websockets.connect(
        url, additional_headers={"Authorization": "Bearer kb_x"}
    ) as ws:
        await asyncio.wait_for(agent.session(ws), 10)
    server.close()
    assert (
        seen[0]["kind"] == "cluster" and not kube.jobs and not agent.scanned
    )  # not marked: the next report tries again


def test_how_often_an_image_is_scanned_is_set_in_hours_and_never_under_a_quarter_of_an_hour():
    hours = imagescan.hours
    assert hours("X", 99, {}) == 99 and hours("X", 99, {"X": " "}) == 99 and hours("X", 99, {"X": "soon"}) == 99
    assert hours("X", 99, {"X": "24"}) == 86400 and hours("X", 99, {"X": "0.5"}) == 1800
    assert hours("X", 99, {"X": "0"}) == 900 and hours("X", 99, {"X": "-3"}) == 900
    assert hours("X", 99, {"X": "nan"}) == 99 and hours("X", 99, {"X": "inf"}) == 99
    images = [{"image": "a:1", "digest": DIGEST}]
    done = {DIGEST: (0, True)}
    assert imagescan.pending(images, done, now=lambda: 7200, every=3600) == [("a:1", DIGEST)]
    assert imagescan.pending(images, done, now=lambda: 7200, every=86400) == []
    assert imagescan.pending(images, {DIGEST: (0, False)}, now=lambda: 7200, every=86400, retry=3600) == [("a:1", DIGEST)]
