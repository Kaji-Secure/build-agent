"""Scan the images that run in the cluster for known vulnerabilities, with Trivy.

For each image digest the agent starts a short Job in its own namespace that runs Trivy on the image (``trivy image``) and prints the JSON report after a marker line;
the agent reads it from the pod's log, keeps what the console shows (the CVE, the package, the installed and the fixed version, the severity) and removes the Job.
Only findings leave the cluster, never layers. The Job needs what the agent has: ``create`` and ``delete`` on jobs, ``list`` on pods and ``get`` on their logs.

Trivy fetches the image itself, so an image that needs credentials is reported as not scanned (the Job has none) and not as clean: a scan that could not run says
so. The Job also downloads Trivy's vulnerability database (``KAJI_TRIVY_IMAGE``'s default source, ghcr.io).
"""

import base64
import hashlib
import json
import logging
import os
import re
import time
import urllib.request
from datetime import datetime, timezone

from . import nodeprobe

log = logging.getLogger("kaji_agent")

TRIVY_IMAGE = "ghcr.io/aquasecurity/trivy:0.76.2"
LABEL = "kaji.dev/probe"  # not the task label: a restarted agent follows the Jobs that carry that one (runner.LABEL)
MARKER = "KAJI_SCAN_REPORT"
DEADLINE = 900  # seconds for one image: the first Job on a node downloads the database
POLL = 5
SCAN_EVERY = (
    7 * 24 * 3600
)  # seconds before an image (or a node) is scanned again: the database changes, the digest does not
NEEDS_LOGIN = "the image needs pull credentials the scan does not have"
RETRY_EVERY = 3600  # seconds before an image that could not be scanned is tried again
PARALLEL = 2  # Jobs at a time
MAX_FINDINGS = 500  # per image, worst first
SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "normal", "LOW": "low", "UNKNOWN": "low"}
RANK = {"high": 0, "normal": 1, "low": 2, "unknown": 3}  # unknown: only where the caller keeps it (a host)
LOG_LIMIT = 16 * 1024 * 1024  # bytes of a Job's log the agent reads: the report is a line a finding, so a cut one only loses the last findings
# Trivy's own JSON is some 3 KB a finding (descriptions, references, CVSS): a node's was 69 MB, more than the agent's memory. The Job prints one short JSON line for each target
# (``t``: its name, ending in ``(<os> <version>)`` for the operating system's packages, ``c``: its class) and one for each finding, with only what the console keeps.
TEMPLATE = (
    '{{- range . -}}\n'
    '{"t":{{ toJson .Target }},"c":{{ toJson .Class }}}\n'
    '{{ range .Vulnerabilities -}}\n'
    '{"cve":{{ toJson .VulnerabilityID }},"pkg":{{ toJson .PkgName }},"inst":{{ toJson .InstalledVersion }},"fix":{{ toJson .FixedVersion }},'
    '"sev":{{ toJson .Severity }},"title":{{ toJson .Title }},"url":{{ toJson .PrimaryURL }}}\n'
    '{{ end -}}\n'
    '{{ end -}}'
)
COMMAND = [
    "sh",
    "-c",
    f"trivy image --no-progress --scanners vuln --format template --template '{TEMPLATE}' --output /tmp/report.json \"$1\" >&2"
    f" && echo {MARKER} && cat /tmp/report.json",
    "trivy",
]
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def job_name(digest):
    return "kaji-scan-" + hashlib.sha1(digest.encode()).hexdigest()[:10]


def reference(image, digest):
    """The image by its digest (``registry/name@sha256:...``): the tag may have moved since the pod started, the digest is what runs."""
    name = image.split("@")[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:  # a tag, not a registry's port (that is before the last slash)
        name = name[: len(name) - len(last)] + last.split(":")[0]
    return f"{name}@{digest}"


JOB_SETTINGS = {
    "resources": dict,
    "nodeSelector": dict,
    "tolerations": list,
    "affinity": dict,
    "priorityClassName": str,
    "tmp": dict,
    "parallel": int,
}  # what the user may ask of the pods of the scan Jobs (the chart's imageScan.job), and the type each is


def job_settings(environ=os.environ):
    """What the user asked of the pods of the scan Jobs: ``KAJI_SCAN_JOB``, a JSON object (the chart's ``imageScan.job``) of ``JOB_SETTINGS``. A setting that is empty, of another type or not
    known is left out, and the log says so: a mistake in it never stops a scan."""
    raw = setting("KAJI_SCAN_JOB", environ)
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        log.warning("KAJI_SCAN_JOB is not a JSON object: the Jobs get no settings")
        return {}
    found = {}
    for key, value in data.items():
        kind = JOB_SETTINGS.get(key)
        if kind is None or isinstance(value, bool) or not isinstance(value, kind):
            log.warning(
                "KAJI_SCAN_JOB: %s is not a setting of the scan Jobs, or has the wrong type: left out",
                key,
            )
        elif value or key == "parallel":
            found[key] = value
    if found.get("parallel", 1) < 1:
        found.pop("parallel")
    return found


def parallel(settings, default):
    """How many Jobs may run at a time: the user's number, else ``default``."""
    return (settings or {}).get("parallel") or default


def with_settings(job, settings, pinned=False):
    """``job`` (a scan Job) with what the user asked for: ``resources`` over the defaults, one by one (a request or limit of theirs replaces ours, the rest stays), where the Job may run
    (``nodeSelector``, ``tolerations``, ``affinity``; not for a ``pinned`` Job, which names its node and must tolerate whatever is on it), ``priorityClassName`` and what ``/tmp``
    is made of (``tmp``: ``medium`` ``Memory`` keeps Trivy's cache out of the node's disk, ``sizeLimit`` caps it)."""
    settings = settings or {}
    pod = job["spec"]["template"]["spec"]
    container = pod["containers"][0]
    for part in ("requests", "limits"):
        if isinstance(settings.get("resources", {}).get(part), dict):
            container["resources"][part] = {
                **container["resources"].get(part, {}),
                **settings["resources"][part],
            }
    if settings.get("priorityClassName"):
        pod["priorityClassName"] = settings["priorityClassName"]
    if not pinned:
        for key in ("nodeSelector", "tolerations", "affinity"):
            if settings.get(key):
                pod[key] = settings[key]
    tmp = settings.get("tmp") or {}
    volume = next(v for v in pod["volumes"] if v["name"] == "tmp")
    volume["emptyDir"] = {k: tmp[k] for k in ("medium", "sizeLimit") if tmp.get(k)}
    return job


SERVER_WAIT = 900  # seconds a round of scans waits for the Trivy server to answer (it downloads the database before it listens)
SERVER_POLL = 10
SERVER_UNREACHABLE = "the Trivy server of the chart (imageScan.server) could not be reached: it may be starting, it downloads the database first"


def server_ready(server, opener=urllib.request.urlopen):
    """Whether the Trivy server at ``server`` answers its health check."""
    try:
        with opener(server.rstrip("/") + "/healthz", timeout=5) as answer:
            return answer.status == 200
    except (OSError, ValueError):
        return False


def trivy_server(environ=os.environ):
    """The address of the Trivy server the scans ask (``KAJI_TRIVY_SERVER``, set by the chart's ``imageScan.server``), or ``""``: each Job then fetches the database itself."""
    return setting("KAJI_TRIVY_SERVER", environ)


def trivy_env(db_repository="", server=""):
    """The environment of a scan Job's container. With a server the Job needs no database: Trivy reads ``TRIVY_SERVER`` and asks it (``TRIVY_DB_REPOSITORY`` is then of no use)."""
    env = [{"name": "TRIVY_CACHE_DIR", "value": "/tmp/trivy"}]
    if server:
        return env + [{"name": "TRIVY_SERVER", "value": server}]
    return env + (
        [{"name": "TRIVY_DB_REPOSITORY", "value": db_repository}]
        if db_repository
        else []
    )


def scan_job(
    kube,
    image,
    digest,
    trivy_image,
    pull_secrets,
    db_repository="",
    login=False,
    settings=None,
    server="",
):
    labels = {LABEL: "scan"}
    return with_settings(
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name(digest),
                "namespace": kube.namespace,
                "labels": labels,
            },
            "spec": {
                "backoffLimit": 0,
                "activeDeadlineSeconds": DEADLINE,
                "ttlSecondsAfterFinished": 300,
                "template": {
                    "metadata": {"labels": labels},
                    "spec": {
                        "restartPolicy": "Never",
                        "imagePullSecrets": pull_secrets,
                        "volumes": [{"name": "tmp", "emptyDir": {}}]
                        + (
                            [
                                {
                                    "name": "login",
                                    "secret": {"secretName": job_name(digest)},
                                }
                            ]
                            if login
                            else []
                        ),
                        "containers": [
                            {
                                "name": "trivy",
                                "image": trivy_image,
                                "command": COMMAND + [reference(image, digest)],
                                "env": trivy_env(db_repository, server)
                                + (
                                    [{"name": "DOCKER_CONFIG", "value": "/login"}]
                                    if login
                                    else []
                                ),
                                "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]
                                + (
                                    [
                                        {
                                            "name": "login",
                                            "mountPath": "/login",
                                            "readOnly": True,
                                        }
                                    ]
                                    if login
                                    else []
                                ),
                                "resources": {
                                    "requests": {"cpu": "100m", "memory": "256Mi"},
                                    "limits": {"memory": "2Gi"},
                                },
                                "securityContext": {
                                    "runAsUser": 65534,
                                    "runAsNonRoot": True,
                                    "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                            }
                        ],
                    },
                },
            },
        },
        settings,
    )


def _text(value, size):
    return " ".join(value.split())[:size] if isinstance(value, str) else ""


def why_not(log_text):
    """Why Trivy printed no report: the registry's refusal when there is one, else the last line of its output without markup (a registry's error page is HTML, and its last line is ``</body></html>``)."""
    text = re.sub(r"<[^>]*>", " ", log_text)
    for status, what, words in (
        (
            "401",
            "needs a login",
            ("unexpected status code 401", "UNAUTHORIZED", "authentication required"),
        ),
        ("403", "refused the pull", ("unexpected status code 403", "DENIED")),
    ):  # a registry says it as a status code (Docker Hub) or in words (ghcr.io)
        if any(w in text for w in words):
            return f"the registry {what} ({status}): {NEEDS_LOGIN}"
    if (
        "twirp error" in text and "failed to do request" in text
    ):  # the client could not reach the server it was told to use
        return SERVER_UNREACHABLE
    lines = [ln for ln in text.strip().splitlines() if ln.strip()]
    return _text(lines[-1], 300) if lines else "Trivy printed nothing"


def login_hint(error, enabled, found, forbidden=False):
    """What to do about a scan that failed for want of a login: ``error`` is the scan's, ``enabled`` whether the agent may read the workloads' pull secrets (the chart's
    ``imageScan.pullSecrets``) and ``found`` whether one of them had a login for the image's registry, and ``forbidden`` whether the cluster refused to let the agent read them. ``""`` for any other error."""
    if NEEDS_LOGIN not in (error or ""):
        return ""
    if not enabled:
        return " Switch on imageScan.pullSecrets in the agent's chart: the scan then uses the pull secret of the workloads that run the image."
    if forbidden:
        return " The agent may not read secrets: install the chart with imageScan.pullSecrets=true, which gives it the right (setting KAJI_PULL_SECRETS alone does not)."
    if not found:
        return " None of the pull secrets of the workloads that run it has a login for this registry."
    return " The login in the pull secret of the workloads was refused: it may have expired, or lack the right to read the image."


def rows_of(log_text):
    """``(os, findings)`` from the Job's log: every finding, one for each CVE in each package (``findings_of``), or raise ``ValueError`` with why there is no report. The report is
    what ``TEMPLATE`` prints, a JSON line each; a line that is not one (the end of a log that was cut at ``LOG_LIMIT``) is left out. A report with no lines is a scan that found nothing."""
    if MARKER not in log_text:
        raise ValueError(why_not(log_text))
    os_name, found, understood, other = "", [], False, False
    for line in log_text.split(MARKER, 1)[1].splitlines():
        try:
            item = json.loads(line) if line.startswith("{") else None
        except ValueError:
            item = None
        if not isinstance(item, dict):
            other = other or bool(line.strip())
            continue
        understood = True
        if "cve" in item:
            found.append(
                {
                    "VulnerabilityID": item.get("cve"),
                    "PkgName": item.get("pkg"),
                    "InstalledVersion": item.get("inst"),
                    "FixedVersion": item.get("fix"),
                    "Severity": item.get("sev"),
                    "Title": item.get("title"),
                    "PrimaryURL": item.get("url"),
                }
            )
        elif item.get("c") == "os-pkgs" and not os_name:
            named = re.search(r"\(([^()]*)\)\s*$", str(item.get("t") or ""))  # "<target> (ubuntu 22.04)"
            os_name = named.group(1) if named else ""
    if other and not understood:
        raise ValueError("Trivy's report is not JSON lines")
    return findings_of({"Metadata": {"OS": {"Family": os_name}}, "Results": [{"Vulnerabilities": found}]})


def group(findings):
    """One finding for each CVE, worst first: the same CVE is in every package built from one source (five kernel packages are five findings of each kernel CVE), so counting them
    all says five times what is wrong. The worst severity of the packages is kept, the first package is named with how many more there are, and the fix is the first one given."""
    by = {}
    for f in findings:
        g = by.get(f["cve"])
        if g is None:
            by[f["cve"]] = {**f, "packages": {f["package"]}}
            continue
        g["packages"].add(f["package"])
        if RANK[f["severity"]] < RANK[g["severity"]]:
            g["severity"] = f["severity"]
        if not g["fixed"] and f["fixed"]:
            g["fixed"] = f["fixed"]
    out = []
    for g in by.values():
        more = len(g.pop("packages")) - 1
        if more:
            g["package"] = _text(f"{g['package']} and {more} more", 200)
        out.append(g)
    return sorted(out, key=lambda f: (RANK[f["severity"]], f["package"], f["cve"]))


def summarise(findings):
    """``(total, findings, counts, fixable)`` of the CVEs in ``findings`` (``group``): how many there are, the first ``MAX_FINDINGS`` worst first, how many of each severity, and
    how many of them have a version that fixes them."""
    grouped = group(findings)
    return len(grouped), grouped[:MAX_FINDINGS], counts_of(grouped), sum(1 for f in grouped if f["fixed"])


def parse(log_text):
    """``(os, total, findings, counts, fixable)`` of the CVEs in the Job's log (``rows_of``, ``summarise``), or raise ``ValueError`` with why there is no report."""
    os_name, found = rows_of(log_text)
    return (os_name, *summarise(found))


def findings_of(data, keep_unknown=False):
    """``(os, findings)``: the OS Trivy recognised (``debian 12.5``, empty if none) and every finding of its report (a dict), worst first. A severity Trivy
    does not give is ``low``, or with ``keep_unknown`` ``unknown``: a host's page says "unknown" and does not call it low."""
    os_info = ((data.get("Metadata") or {}).get("OS") or {}) if isinstance(data, dict) else {}
    other = "unknown" if keep_unknown else "low"
    found = {}
    for result in (data.get("Results") or []) if isinstance(data, dict) else []:
        for v in result.get("Vulnerabilities") or []:
            if not (isinstance(v, dict) and v.get("VulnerabilityID") and v.get("PkgName")):
                continue
            key = (v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion") or "")
            found[key] = {
                "cve": _text(v["VulnerabilityID"], 40),
                "package": _text(v["PkgName"], 200),
                "installed": _text(v.get("InstalledVersion"), 100),
                "fixed": _text(v.get("FixedVersion"), 100),
                "severity": SEVERITY.get(str(v.get("Severity")).upper(), other)
                if str(v.get("Severity")).upper() != "UNKNOWN"
                else other,
                "title": _text(v.get("Title"), 300),
                "url": _text(v.get("PrimaryURL"), 300),
            }
    findings = sorted(found.values(), key=lambda f: (RANK[f["severity"]], f["package"], f["cve"]))
    os_name = " ".join(x for x in (os_info.get("Family"), os_info.get("Name")) if x)
    return _text(os_name, 60), findings


def counts_of(findings):
    """``{"high": n, "normal": n, "low": n, "unknown": n}`` of ``findings``: how many of each severity, all of them, not only the ones that are sent."""
    counts = dict.fromkeys(RANK, 0)
    for f in findings:
        counts[f["severity"]] += 1
    return counts


PULL_FAILURES = ("ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull")  # the pod cannot start: ErrImagePull alone is the first try, it may still work


def pull_failure(pod):
    """Why the Trivy pod cannot start, from the waiting state of its container (``ImagePullBackOff``), or ``""`` while it can."""
    for c in ((pod.get("status") or {}).get("containerStatuses") or []):
        waiting = (c.get("state") or {}).get("waiting") or {}
        if waiting.get("reason") in PULL_FAILURES:
            return _text(waiting.get("message") or waiting["reason"], 200)
    return ""


def _result(image, digest, **fields):
    return {
        "image": image,
        "digest": digest,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": "",
        "total": 0,
        "counts": {},
        "fixable": 0,
        "findings": [],
        "error": "",
        **fields,
    }


def put_login(kube, base, name, login):
    """Make the Secret of the registry's login owned by the Job ``name`` (the pod waits for it): the cluster removes it with the Job, and it is removed at once when the scan ends."""
    job = kube.request("GET", f"{base}/{name}") or {}
    secret = {
        **login,
        "metadata": {
            "name": name,
            "namespace": kube.namespace,
            "labels": {LABEL: "scan"},
            "ownerReferences": [{"apiVersion": "batch/v1", "kind": "Job", "name": name, "uid": (job.get("metadata") or {}).get("uid", "")}],
        },
    }
    path = f"/api/v1/namespaces/{kube.namespace}/secrets"
    try:
        kube.request("POST", path, secret)
    except OSError as err:
        if getattr(err, "status", None) != 409:
            raise
        kube.request("DELETE", f"{path}/{name}")
        kube.request("POST", path, secret)


def run_job(kube, job, trivy_image, deadline=DEADLINE, poll=POLL, now=time.monotonic, sleep=time.sleep, login=None):
    """Run a Trivy Job and read what it printed: ``(log text, "")``, or ``("", why it did not run)``. The Job is removed either way. Blocking: the agent calls it in a thread."""
    base = f"/apis/batch/v1/namespaces/{kube.namespace}/jobs"
    name = job["metadata"]["name"]
    try:
        try:
            kube.request("POST", base, job)
        except OSError as err:
            if getattr(err, "status", None) != 409:
                raise
            # a Job of this name is left from an agent that died in the middle of it (the cluster removes it five minutes after it ends): take it away, once, and make ours
            kube.request("DELETE", f"{base}/{name}?propagationPolicy=Foreground")
            for _ in range(30):
                try:
                    kube.request("GET", f"{base}/{name}")
                except OSError:
                    break
                sleep(poll)
            kube.request("POST", base, job)
        if login:
            put_login(kube, base, name, login)
    except OSError as err:
        return "", _text(f"could not start the scan: {err}", 300)
    try:
        end = now() + deadline + 60
        status = {}
        while now() < end:
            status = (kube.request("GET", f"{base}/{name}") or {}).get("status") or {}
            if status.get("succeeded") or status.get("failed"):
                break
            for pod in (kube.request("GET", f"/api/v1/namespaces/{kube.namespace}/pods?labelSelector=job-name%3D{name}") or {}).get("items", []):
                if why := pull_failure(pod):  # no Trivy, so no scan: say so now, not after the deadline
                    return "", _text(f"the cluster could not pull the Trivy image {trivy_image}: {why}", 300)
            sleep(poll)
        else:
            return "", "the scan did not end in time"
        pods = (kube.request("GET", f"/api/v1/namespaces/{kube.namespace}/pods?labelSelector=job-name%3D{name}") or {}).get("items", [])
        text = ""
        if pods:
            text = kube.request("GET", f"/api/v1/namespaces/{kube.namespace}/pods/{pods[0]['metadata']['name']}/log?limitBytes={LOG_LIMIT}", raw=True) or ""
        return text, ""
    except OSError as err:
        return "", _text(f"could not read the scan: {err}", 300)
    finally:
        try:
            kube.request("DELETE", f"{base}/{name}?propagationPolicy=Background")
        except OSError:
            pass


def scan(
    kube,
    image,
    digest,
    trivy_image=TRIVY_IMAGE,
    pull_secrets=(),
    db_repository="",
    deadline=DEADLINE,
    poll=POLL,
    now=time.monotonic,
    sleep=time.sleep,
    login=None,
    settings=None,
    server="",
):
    """The scan of one image as a dict (``image``, ``digest``, ``scanned_at``, ``os``, ``total``, ``findings``, ``error``). ``error`` says why the image was not scanned; the findings
    are then empty, which is not "clean". Blocking: the agent calls it in a thread."""
    text, error = run_job(
        kube,
        scan_job(
            kube,
            image,
            digest,
            trivy_image,
            list(pull_secrets),
            db_repository,
            bool(login),
            settings,
            server,
        ),
        trivy_image,
        deadline,
        poll,
        now,
        sleep,
        login,
    )
    if error:
        return _result(image, digest, error=error)
    try:
        os_name, total, findings, counts, fixable = parse(text)
    except ValueError as err:
        return _result(image, digest, error=_text(str(err), 300))
    return _result(image, digest, os=os_name, total=total, counts=counts, fixable=fixable, findings=findings)


def pending(images, done, now=time.monotonic, every=SCAN_EVERY, retry=RETRY_EVERY):
    """The ``(image, digest)`` that need a scan: the digest is known and valid, and it was not scanned lately (``done``: ``{digest: (when, ok)}``): ``every`` seconds for one that worked,
    ``retry`` for one that did not."""
    wanted, seen = [], set()
    for entry in images:
        digest = entry.get("digest") or ""
        if not DIGEST.match(digest) or digest in seen:
            continue
        seen.add(digest)
        last = done.get(digest)
        if last is None or now() - last[0] >= (every if last[1] else retry):
            wanted.append((entry["image"], digest))
    return wanted


def setting(name, environ=os.environ):
    """A setting of the agent, stripped; empty when it is unset or blank, which means the public default."""
    return (environ.get(name) or "").strip()


def hours(name, default, environ=os.environ):
    """Seconds from a setting in hours (``KAJI_SCAN_EVERY``, ``KAJI_RETRY_EVERY``; a fraction is fine): ``default`` when it is unset or not a number, and never under 15 minutes, so that a typo
    cannot make the agent start Jobs all the time."""
    try:
        value = float(setting(name, environ))
    except ValueError:
        return default
    return max(900, int(value * 3600)) if value == value and value != float("inf") else default  # not NaN, not infinite


def trivy_image(environ=os.environ):
    """The Trivy image the Jobs run: ``KAJI_TRIVY_IMAGE`` (an internal registry's), else the public one."""
    return setting("KAJI_TRIVY_IMAGE", environ) or TRIVY_IMAGE


def pull_secrets_of_agent(kube):
    """The pull secrets of the agent's own pod (the chart's ``imagePullSecrets``), for a Trivy image kept in a private registry; empty when they cannot be read. The Job's pod also gets
    those of its namespace's service account, as any pod does."""
    found = nodeprobe.own_pod(kube)
    return found[1] if found else []


def registry_of(name):
    """The registry host of an image or of a key of a Docker config: ``registry.example.com`` of ``registry.example.com/team/app:1`` and of ``https://registry.example.com/v1/``; Docker Hub's names all become ``docker.io``."""
    name = re.sub(r"^https?://", "", name).split("/")[0] if "/" in name or re.match(r"https?://", name) or "." in name or ":" in name else ""
    return "docker.io" if name in ("", "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com") else name


def image_registry(image):
    """The registry an image is pulled from: its first path part when that looks like a host (a dot, a port or ``localhost``), else Docker Hub."""
    first = image.split("/")[0]
    return registry_of(first) if "/" in image and ("." in first or ":" in first or first == "localhost") else "docker.io"


def login_for(kube, image, refs, forbidden=None):
    """The Secret (a ``config.json``) with the credentials for the registry of ``image``, from the pull secrets ``refs`` (``{namespace, name}``) of the pods that run it: only the entries for that registry, never the rest. ``None``
    when none has one or may be read (``forbidden``, a list, gets a note for each one the agent's RBAC refused: the chart without ``imageScan.pullSecrets`` has no right to read secrets). This is what Trivy Operator does; the agent's RBAC allows it only when the chart says so (``imageScan.pullSecrets``)."""
    want, found = image_registry(image), {}
    for ref in refs or []:
        try:
            secret = kube.request("GET", f"/api/v1/namespaces/{ref['namespace']}/secrets/{ref['name']}") or {}
            data = secret.get("data") or {}
            raw = data.get(".dockerconfigjson") or data.get(".dockercfg") or ""
            config = json.loads(base64.b64decode(raw)) if raw else {}
        except (OSError, ValueError) as err:
            if forbidden is not None and getattr(err, "status", None) == 403:
                forbidden.append(ref.get("name", ""))
            continue
        auths = config.get("auths") if isinstance(config.get("auths"), dict) else config
        for key, entry in (auths or {}).items():
            if isinstance(entry, dict) and registry_of(key) == want:
                found.setdefault(key, entry)
    if not found:
        return None
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "stringData": {"config.json": json.dumps({"auths": found})},
    }
