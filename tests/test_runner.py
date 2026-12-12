import json

from kaji_agent.kube import KubeError
from kaji_agent.runner import LABEL, Runner, env_for, extras_for, finished, job_for, job_name

UID = "0b7a3c9e-1111-2222-3333-444455556666"
PAYLOAD = {
    "image": "w:1",
    "command": ["waldmeister", "build"],
    "env": {"WM_TASK": "{}"},
    "cpus": 3,
    "memory": "4Gi",
    "arch": "arm64",
}


class FakeKube:
    namespace = "kaji"

    def __init__(self, ends="done", message=None):
        self.made = []
        self.jobs, self.calls, self.polls, self.ends, self.message = {}, [], 0, ends, message
        self.vanish_after = None  # a Job taken away while it is followed: its Nth look finds nothing
        self.secret_delete_fails = False  # a Role from before the agent removed Secrets: 403

    def request(self, method, path, body=None, raw=False):
        self.calls.append((method, path))
        if method == "DELETE" and "/secrets/" in path:
            if self.secret_delete_fails:
                raise KubeError(403, "forbidden")
            return {}
        if "/log" in path:
            return "last line\n"
        if "/pods" in path:
            term = {
                "message": json.dumps(self.message or {"reused": False, "copied": 2}),
                "reason": "Completed",
                "startedAt": "2026-12-09T10:00:00Z",
                "finishedAt": "2026-12-09T10:02:30Z",
            }
            return {
                "items": [
                    {"metadata": {"name": "p"}, "status": {"containerStatuses": [{"state": {"terminated": term}}]}}
                ]
            }
        if method == "POST" and "/jobs" not in path:
            self.made.append((path, body))
            return body
        if method == "POST":
            body["metadata"]["uid"] = "job-uid"
            self.jobs[body["metadata"]["name"]] = body
            return body
        name = path.split("/jobs")[1].lstrip("/").split("?")[0]
        if not name:
            return {"items": list(self.jobs.values())}
        if method == "DELETE":
            return self.jobs.pop(name, None)
        job = self.jobs.get(name)
        if job is None:
            return None
        self.polls += 1
        if self.vanish_after is not None and self.polls >= self.vanish_after:
            self.jobs.pop(name)
            return None
        return {**job, "status": {self.ends == "done" and "succeeded" or "failed": 1} if self.polls > 1 else {}}


async def sent(kube):
    out = []

    async def send(message):
        out.append(message)

    await Runner(kube, send, poll=0).run(UID, PAYLOAD)
    return out


def test_the_job_has_the_workers_image_command_environment_and_resources():
    job = job_for(UID, PAYLOAD, "kaji")
    pod = job["spec"]["template"]["spec"]
    c = pod["containers"][0]
    assert job["metadata"]["name"] == job_name(UID) and job["metadata"]["labels"] == {LABEL: UID}
    assert (
        c["image"] == "w:1"
        and c["command"] == ["waldmeister", "build"]
        and c["env"] == [{"name": "WM_TASK", "value": "{}"}]
    )
    assert c["resources"] == {"requests": {"cpu": "3", "memory": "4Gi"}, "limits": {"cpu": "3", "memory": "4Gi"}}
    assert pod["nodeSelector"] == {"kubernetes.io/arch": "arm64"} and job["spec"]["backoffLimit"] == 0


def test_a_dry_run_reserves_little():
    c = job_for(UID, {**PAYLOAD, "dry_run": True}, "kaji")["spec"]["template"]["spec"]["containers"][0]
    assert c["resources"] == {"requests": {"cpu": "100m"}, "limits": {"cpu": "3"}}


def test_finished():
    assert (
        finished({"status": {"succeeded": 1}}) == "done"
        and finished({"status": {"failed": 1}}) == "failed"
        and finished({}) is None
    )


async def test_a_task_runs_and_its_result_is_what_the_worker_said_with_the_log():
    kube = FakeKube()
    out = await sent(kube)
    assert out[0] == {"type": "status", "task": UID, "state": "running"}
    assert out[-1]["state"] == "done" and out[-1]["result"] == {
        "reused": False,
        "copied": 2,
        "log": "last line\n",
        "startTime": "2026-12-09T10:00:00Z",
        "finishTime": "2026-12-09T10:02:30Z",
    }
    assert [m for m, _ in kube.calls].count("POST") == 1


async def test_a_failed_job_reports_failed():
    out = await sent(FakeKube(ends="failed", message={"message": "emerge failed"}))
    assert out[-1]["state"] == "failed" and out[-1]["result"]["message"] == "emerge failed"


async def test_a_job_that_cannot_be_made_is_reported_failed():
    class Refusing(FakeKube):
        def request(self, method, path, body=None, raw=False):
            if method == "POST":
                raise OSError("forbidden")
            return super().request(method, path, body, raw)

    out = await sent(Refusing())
    assert out[-1]["state"] == "failed" and "forbidden" in out[-1]["result"]["message"]


async def test_a_job_that_exists_is_followed_not_made_again():
    kube = FakeKube()
    kube.jobs[job_name(UID)] = job_for(UID, PAYLOAD, "kaji")
    await sent(kube)
    assert "POST" not in [m for m, _ in kube.calls]


async def test_the_same_task_is_not_followed_twice():
    runner = Runner(FakeKube(), None)
    runner.active.add(UID)
    await runner.run(UID, PAYLOAD)  # no send: it would fail if it did anything


FOREIGN = {
    **PAYLOAD,
    "tree_image": "reg.example/trees/gentoo:abc",
    "tree_mount": "/var/db/repos/gentoo",
    "config": {"files.json": "{}"},
    "pull_secret": '{"auths": {}}',
    "register_binfmt": True,
    "binfmt_image": "binfmt:1",
}


def test_the_job_gets_the_tree_the_configuration_and_the_pull_login():
    pod = job_for(UID, FOREIGN, "kaji")["spec"]["template"]["spec"]
    mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert mounts["tree"] == {"name": "tree", "mountPath": "/var/db/repos/gentoo", "readOnly": True}
    assert volumes["tree"]["image"]["reference"] == "reg.example/trees/gentoo:abc"
    assert (
        volumes["config"]["configMap"]["name"] == f"{job_name(UID)}-config"
        and mounts["config"]["mountPath"] == "/wm/config"
    )
    assert pod["imagePullSecrets"] == [{"name": f"{job_name(UID)}-pull"}]
    assert pod["initContainers"][0]["securityContext"] == {"privileged": True} and pod["initContainers"][0]["args"] == [
        "--install",
        "arm64",
    ]


def test_every_tree_of_a_task_is_mounted_at_its_repository():
    payload = {
        **FOREIGN,
        "trees": [
            {"image": "reg.example/trees/gentoo:abc", "mount": "/var/db/repos/gentoo"},
            {"image": "reg.example/trees/oz:def", "mount": "/var/db/repos/oz123-overlay"},
            {"image": "reg.example/trees/guru:123", "mount": "/var/db/repos/guru"},
        ],
    }
    pod = job_for(UID, payload, "kaji")["spec"]["template"]["spec"]
    mounts = {m["name"]: m["mountPath"] for m in pod["containers"][0]["volumeMounts"] if m["name"].startswith("tree")}
    volumes = {v["name"]: v["image"]["reference"] for v in pod["volumes"] if v["name"].startswith("tree")}
    assert mounts == {"tree": "/var/db/repos/gentoo", "tree-1": "/var/db/repos/oz123-overlay", "tree-2": "/var/db/repos/guru"}
    assert volumes == {"tree": "reg.example/trees/gentoo:abc", "tree-1": "reg.example/trees/oz:def", "tree-2": "reg.example/trees/guru:123"}


def test_an_operator_that_knows_one_tree_still_gets_its_tree():
    pod = job_for(UID, FOREIGN, "kaji")["spec"]["template"]["spec"]  # tree_image and tree_mount, no trees
    assert [v["name"] for v in pod["volumes"] if v["name"].startswith("tree")] == ["tree"]


def test_a_job_without_those_asks_for_none_of_them():
    pod = job_for(UID, PAYLOAD, "kaji")["spec"]["template"]["spec"]
    assert (
        [v["name"] for v in pod["volumes"]] == ["distfiles"]
        and "imagePullSecrets" not in pod
        and "initContainers" not in pod
    )


def test_the_configmap_and_the_secret_are_owned_by_the_job():
    job = {**job_for(UID, FOREIGN, "kaji"), "metadata": {**job_for(UID, FOREIGN, "kaji")["metadata"], "uid": "u1"}}
    (cm_path, cm), (sec_path, sec) = extras_for(UID, FOREIGN, "kaji", job)
    assert (
        cm_path.endswith("/configmaps")
        and cm["data"] == {"files.json": "{}"}
        and sec["type"] == "kubernetes.io/dockerconfigjson"
    )
    assert sec["stringData"] == {".dockerconfigjson": '{"auths": {}}'}
    assert cm["metadata"]["ownerReferences"][0]["uid"] == "u1" == sec["metadata"]["ownerReferences"][0]["uid"]


async def test_the_runner_makes_the_job_and_then_what_it_needs():
    kube = FakeKube()
    out = []

    async def send(message):
        out.append(message)

    await Runner(kube, send, poll=0).run(UID, FOREIGN)
    assert [p.rsplit("/", 1)[1] for p, _ in kube.made] == ["configmaps", "secrets"] and out[-1]["state"] == "done"


ARTIFACT = {
    "kind": "artifact-build",
    "image": "byon.example/worker/waldmeister-builder:1",
    "command": ["waldmeister", "rootfs-build"],
    "env": {"WM_ROOTFS": "{}"},
    "resources": {"requests": {"cpu": "2", "memory": "4Gi"}, "limits": {"memory": "4Gi"}},
    "rootless": True,
    "arch": "",
    "pull_secret": "",
    "volumes": [
        {"name": "store", "kind": "empty", "path": "/home/podman/.local/share/containers", "size": "10Gi"},
        {
            "name": "tree",
            "kind": "image",
            "path": "/var/db/repos/gentoo",
            "read_only": True,
            "image": "byon.example/trees/acme/acme-t:abc",
        },
        {"name": "config", "kind": "config", "path": "/wm/config", "read_only": True, "data": {"files.json": "{}"}},
        {"name": "auth", "kind": "secret", "path": "/auth", "read_only": True, "data": {"config.json": "{}"}},
    ],
}


def test_a_task_that_describes_its_pod_gets_it_as_described():
    job = job_for(UID, ARTIFACT, "kaji")
    pod = job["spec"]["template"]["spec"]
    c = pod["containers"][0]
    name = job_name(UID)
    assert c["resources"] == ARTIFACT["resources"] and c["command"] == ["waldmeister", "rootfs-build"]
    assert (
        c["securityContext"]["seccompProfile"] == {"type": "Unconfined"} and c["securityContext"]["runAsUser"] == 1000
    )
    vols = {v["name"]: v for v in pod["volumes"]}
    assert vols["store"] == {"name": "store", "emptyDir": {"sizeLimit": "10Gi"}}
    assert vols["tree"]["image"]["reference"] == "byon.example/trees/acme/acme-t:abc"
    assert (
        vols["config"]["configMap"]["name"] == f"{name}-config"
        and vols["auth"]["secret"]["secretName"] == f"{name}-auth"
    )
    mounts = {m["name"]: m for m in c["volumeMounts"]}
    assert (
        mounts["tree"] == {"name": "tree", "mountPath": "/var/db/repos/gentoo", "readOnly": True}
        and "readOnly" not in mounts["store"]
    )


def test_a_task_without_rootless_has_no_security_context():
    task = {**ARTIFACT, "rootless": False}
    assert "securityContext" not in job_for(UID, task, "kaji")["spec"]["template"]["spec"]["containers"][0]


def test_the_configmap_and_the_secret_of_a_described_pod_are_made_and_owned_by_the_job():
    job = {**job_for(UID, ARTIFACT, "kaji"), "metadata": {**job_for(UID, ARTIFACT, "kaji")["metadata"], "uid": "u1"}}
    made = {obj["kind"]: obj for _, obj in extras_for(UID, ARTIFACT, "kaji", job)}
    assert made["ConfigMap"]["data"] == {"files.json": "{}"} and made["Secret"]["stringData"] == {"config.json": "{}"}
    assert (
        made["Secret"]["metadata"]["name"] == f"{job_name(UID)}-auth"
        and made["Secret"]["metadata"]["ownerReferences"][0]["uid"] == "u1"
    )
    assert len(made) == 2


def test_an_unknown_kind_of_volume_is_refused():
    import pytest

    with pytest.raises(ValueError):
        job_for(UID, {**ARTIFACT, "volumes": [{"name": "x", "kind": "hostPath", "path": "/"}]}, "kaji")


def test_a_tasks_token_is_taken_out_of_its_log():
    from kaji_agent.runner import redact

    token = "kt1.1795457781." + "ab12" * 16
    log = f"pap: fetching index from https://kaji-task:{token}@repo.example/Packages\nand again {token}\nnothing else is touched: kt1.x"
    out = redact(log)
    assert token not in out and "https://kaji-task:kt1.***@repo.example/Packages" in out and out.endswith("kt1.x")


async def test_the_log_a_runner_reports_has_no_token():
    token = "kt1.1795457781." + "cd34" * 16

    class Leaky(FakeKube):
        def request(self, method, path, body=None, raw=False):
            return (
                f"fetching https://kaji-task:{token}@h/Packages\n"
                if "/log" in path
                else super().request(method, path, body, raw)
            )

    out = await sent(Leaky())
    assert token not in json.dumps(out) and "kt1.***" in out[-1]["result"]["log"]


# ---------------------------------------------------------------- a node the user switched off

NO_BUILDER = {"key": "kaji", "operator": "NotIn", "values": ["NoBuilder"]}


def affinity_terms(pod):
    return pod["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]


def test_a_task_pod_keeps_off_the_nodes_labelled_kaji_nobuilder():
    pod = job_for(UID, PAYLOAD, "kaji")["spec"]["template"]["spec"]
    assert affinity_terms(pod) == [{"matchExpressions": [NO_BUILDER]}]


def test_a_generic_task_pod_keeps_off_them_too():
    payload = {**PAYLOAD, "volumes": [], "resources": {"requests": {"cpu": "1"}, "limits": {"cpu": "1"}}}
    pod = job_for(UID, payload, "kaji")["spec"]["template"]["spec"]
    assert affinity_terms(pod) == [{"matchExpressions": [NO_BUILDER]}]


# ---------------------------------------------------------------- a task kaji dropped

async def nothing(message):
    pass


async def test_cancel_removes_the_job_and_leaves_the_rest_to_its_owner_references():
    kube = FakeKube()
    kube.jobs[job_name(UID)] = {"metadata": {"name": job_name(UID)}}
    await Runner(kube, nothing).cancel(UID)
    assert ("DELETE", f"/apis/batch/v1/namespaces/kaji/jobs/{job_name(UID)}?propagationPolicy=Background") in kube.calls
    assert job_name(UID) not in kube.jobs


async def test_cancelling_a_job_that_is_already_gone_is_not_an_error():
    await Runner(FakeKube(), nothing).cancel(UID)


async def test_a_task_whose_job_is_taken_away_stops_and_reports_nothing():
    kube = FakeKube(ends="never")
    kube.vanish_after = 2
    out = []

    async def send(message):
        out.append(message)

    await Runner(kube, send, poll=0).run(UID, PAYLOAD)  # returns instead of waiting for ever
    assert [m["state"] for m in out if m["type"] == "status"] == ["running"]  # no end is reported (a log tail may have gone up before it vanished)


# ---------------------------------------------------------------- the log of a running task goes up the line


class Slow(FakeKube):
    """A Job that runs for a few looks before it ends, and a pod whose log is whatever ``self.log`` says."""

    def __init__(self, looks=4, **kw):
        super().__init__(**kw)
        self.looks, self.n, self.log, self.pods = looks, 0, lambda: "line 1\n", True

    def request(self, method, path, body=None, raw=False):
        if "/log" in path:
            self.calls.append((method, path))
            return self.log()
        if "/pods" in path and not self.pods:
            return {"items": []}
        got = super().request(method, path, body, raw)
        if method == "GET" and "/jobs/" in path and got is not None:
            self.n += 1
            got = {**got, "status": {"succeeded": 1} if self.n > self.looks else {}}
        return got


async def logs_sent(kube, **kw):
    out = []

    async def send(message):
        out.append(message)

    await Runner(kube, send, poll=0, log_every=0, **kw).run(UID, PAYLOAD)
    return [m for m in out if m["type"] == "log"]


async def test_the_tail_of_a_running_tasks_log_is_sent_when_it_changes():
    kube, count = Slow(), iter(range(100))
    kube.log = lambda: f"line {next(count)}\n"
    got = await logs_sent(kube)
    assert len(got) >= 3 and all(m["task"] == UID for m in got)
    assert got[0]["log"] != got[1]["log"]  # each is what the pod said then


async def test_a_log_that_has_not_changed_is_not_sent_again():
    assert len(await logs_sent(Slow(looks=6))) == 1  # six looks, one log


async def test_nothing_is_sent_while_the_pod_has_no_log_or_no_pod():
    class NotStarted(Slow):
        def request(self, method, path, body=None, raw=False):
            if "/log" in path:
                raise KubeError(400, "container is waiting to start")
            return super().request(method, path, body, raw)

    from kaji_agent.kube import KubeError

    assert await logs_sent(NotStarted()) == []
    nopod = Slow()
    nopod.pods = False
    assert await logs_sent(nopod) == []


async def test_a_tasks_token_is_taken_out_of_the_log_that_goes_up_while_it_runs():
    token = "kt1.1795457781." + "cd34" * 16
    kube = Slow()
    kube.log = lambda: f"fetching https://kaji-task:{token}@h/Packages\n"
    got = await logs_sent(kube)
    assert got and token not in json.dumps(got) and "kt1.***" in got[0]["log"]


async def test_a_log_that_cannot_be_sent_does_not_fail_the_task():
    kube, out = Slow(), []

    async def send(message):
        if message["type"] == "log":
            raise ConnectionError("the line is down")
        out.append(message)

    await Runner(kube, send, poll=0, log_every=0).run(UID, PAYLOAD)
    assert out[-1]["state"] == "done"  # it ran to its end; the log was only a convenience


async def test_the_tail_sent_is_at_most_the_end_of_the_log():
    kube = Slow()
    kube.log = lambda: "x" * 100000 + "END\n"
    got = await logs_sent(kube)
    assert len(got[0]["log"]) == 32000 and got[0]["log"].endswith("END\n")


# ---------------------------------------------------------------- credentials go to the Job from a Secret, never as values in the Job

HASH = "$6$salt$" + "a" * 86
CREDENTIALS = {
    **PAYLOAD,
    "env": {"WM_TASK": "{}", "WM_ROOT_PASSWORD_HASH": HASH, "WM_UPLOAD_TOKEN": "kt1.1.deadbeef", "EMPTY": ""},
    "secret_env": ["WM_ROOT_PASSWORD_HASH", "WM_UPLOAD_TOKEN", "EMPTY", "NOT_THERE"],
}
DESCRIBED = {
    "image": "w:1",
    "command": ["waldmeister", "kajios-build"],
    "resources": {"limits": {"cpu": "2"}},
    "env": {"WM_KAJIOS": "{}", "WM_ROOT_PASSWORD_HASH": HASH},
    "secret_env": ["WM_ROOT_PASSWORD_HASH"],
    "volumes": [],
}


def test_the_variables_a_task_lists_as_secret_are_read_from_a_secret_and_the_others_stay_values():
    env, held = env_for("kaji-x", CREDENTIALS)
    by = {e["name"]: e for e in env}
    assert by["WM_TASK"] == {"name": "WM_TASK", "value": "{}"} and by["EMPTY"] == {"name": "EMPTY", "value": ""}  # not secret, or nothing to hide
    assert by["WM_ROOT_PASSWORD_HASH"] == {"name": "WM_ROOT_PASSWORD_HASH", "valueFrom": {"secretKeyRef": {"name": "kaji-x-env", "key": "WM_ROOT_PASSWORD_HASH"}}}
    assert held == {"WM_ROOT_PASSWORD_HASH": HASH, "WM_UPLOAD_TOKEN": "kt1.1.deadbeef"}


def test_a_task_from_an_operator_that_does_not_say_which_are_secret_gets_plain_values_as_before():
    env, held = env_for("kaji-x", {**CREDENTIALS, "secret_env": None})
    assert all("value" in e for e in env) and held == {}
    assert env_for("kaji-x", {"env": {"A": "1"}}) == ([{"name": "A", "value": "1"}], {})


def test_a_job_of_either_kind_has_none_of_the_credentials_in_it_and_a_secret_made_for_it_holds_them():
    for payload, key in ((CREDENTIALS, "WM_UPLOAD_TOKEN"), (DESCRIBED, "WM_ROOT_PASSWORD_HASH")):
        job = {**job_for(UID, payload, "kaji")}
        job["metadata"] = {**job["metadata"], "uid": "u1"}
        text = json.dumps(job)
        assert HASH not in text and "kt1.1.deadbeef" not in text  # nothing in the Job, so nothing in kubectl get job -o yaml
        extras = {path.rsplit("/", 1)[-1]: obj for path, obj in extras_for(UID, payload, "kaji", job)}
        env_secret = next(obj for obj in extras.values() if obj["metadata"]["name"] == f"{job_name(UID)}-env")
        assert env_secret["stringData"][key] in (HASH, "kt1.1.deadbeef") and env_secret["metadata"]["ownerReferences"][0]["uid"] == "u1"  # owned: it goes with the Job at the latest


def test_a_task_with_no_credentials_makes_no_secret_for_them():
    job = job_for(UID, PAYLOAD, "kaji")
    assert not any(obj["metadata"]["name"].endswith("-env") for _, obj in extras_for(UID, PAYLOAD, "kaji", {**job, "metadata": {**job["metadata"], "uid": "u"}}))


async def test_the_secret_of_the_credentials_is_removed_as_soon_as_the_task_ends():
    kube = FakeKube()
    await Runner(kube, nothing, poll=0).run(UID, CREDENTIALS)
    assert ("DELETE", f"/api/v1/namespaces/kaji/secrets/{job_name(UID)}-env") in kube.calls
    assert any(path.endswith("/secrets") and body["metadata"]["name"] == f"{job_name(UID)}-env" for path, body in kube.made)  # it was made with the Job


async def test_a_secret_that_cannot_be_removed_does_not_fail_the_task_and_the_end_is_still_reported():
    kube = FakeKube()
    kube.secret_delete_fails = True  # a Role from before the agent could remove Secrets: it goes with the Job
    out = []

    async def send(message):
        out.append(message)

    await Runner(kube, send, poll=0).run(UID, CREDENTIALS)
    assert out[-1]["type"] == "status" and out[-1]["state"] == "done"
