"""Scan the nodes of the cluster for known vulnerabilities in their installed operating system packages, with Trivy.

For each node the agent starts a short Job in its own namespace, pinned to the node, that mounts the node's root **read-only** at ``/host`` and runs ``trivy rootfs`` on it; the
JSON report is printed after a marker line, the agent reads it from the pod's log, keeps what the console shows (as for an image: imagescan.py) and removes the Job. Only findings
leave the cluster. It is **off unless asked for** (``KAJI_NODE_SCAN=1``, the chart's ``nodeScan.enabled``): a ``hostPath`` volume is refused by the default pod security level, so the
agent's namespace needs ``pod-security.kubernetes.io/enforce=privileged``. A Job that is refused says so, as ``not scanned``, never as clean.

The Job runs as an ordinary user with no capabilities: the databases Trivy reads (``/var/lib/dpkg/status``, ``/etc/os-release``, the apk database) are world readable. It tolerates every
taint, so the control plane is scanned too. It needs what the agent has: ``create`` and ``delete`` on jobs, ``list`` on pods and ``get`` on their logs.
"""

import hashlib
import re
import time
from datetime import datetime, timezone

from . import imagescan

DEADLINE = 900  # seconds for one node: the Job downloads Trivy's database and reads the node's package database
PARALLEL = 1  # Jobs at a time: a node's root is a lot to read
SKIP = (  # what is not the node's own packages: other filesystems, and the storage of the containers that run on it
    "proc",
    "sys",
    "dev",
    "run",
    "var/lib/containerd",
    "var/lib/kubelet",
    "var/lib/docker",
    "var/lib/rancher",
    "var/lib/etcd",
    "var/lib/longhorn",
    "var/log",
)
COMMAND = [
    "sh",
    "-c",
    "trivy rootfs --no-progress --scanners vuln --pkg-types os --skip-dirs "
    + ",".join(f"/host/{d}" for d in SKIP)
    + f" --format template --template '{imagescan.TEMPLATE}' --output /tmp/report.json /host >&2 && echo {imagescan.MARKER} && cat /tmp/report.json",
]


def job_name(node):
    return "kaji-node-" + hashlib.sha1(node.encode()).hexdigest()[:10]


def scan_job(kube, node, trivy_image, pull_secrets, db_repository="", settings=None):
    labels = {imagescan.LABEL: "node-scan"}
    return imagescan.with_settings(
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": job_name(node),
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
                        "nodeName": node,
                        "tolerations": [{"operator": "Exists"}],
                        "imagePullSecrets": pull_secrets,
                        "volumes": [
                            {"name": "tmp", "emptyDir": {}},
                            {
                                "name": "host",
                                "hostPath": {"path": "/", "type": "Directory"},
                            },
                        ],
                        "containers": [
                            {
                                "name": "trivy",
                                "image": trivy_image,
                                "command": COMMAND,
                                "env": [
                                    {"name": "TRIVY_CACHE_DIR", "value": "/tmp/trivy"}
                                ]
                                + (
                                    [
                                        {
                                            "name": "TRIVY_DB_REPOSITORY",
                                            "value": db_repository,
                                        }
                                    ]
                                    if db_repository
                                    else []
                                ),
                                "volumeMounts": [
                                    {"name": "tmp", "mountPath": "/tmp"},
                                    {
                                        "name": "host",
                                        "mountPath": "/host",
                                        "readOnly": True,
                                    },
                                ],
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
        pinned=True,
    )


RUNNING = re.compile(r"^(\d+\.\d+\.\d+-\d+)")  # the node's kernel as Kubernetes says it: 6.8.0-147-generic
PACKAGE_KERNEL = re.compile(r"^linux-[a-z0-9-]*?-(\d+\.\d+\.\d+-\d+)(?:-[a-z0-9]+)*$")  # linux-modules-6.8.0-147-generic: a package of one kernel's version


def running_kernel(kernel):
    """``6.8.0-147`` from ``6.8.0-147-generic``, or ``""`` when the node's kernel is not said in that form."""
    found = RUNNING.match(kernel or "")
    return found.group(1) if found else ""


def kernel_of(package):
    """The kernel version a package is for (``linux-headers-6.8.0-147-generic`` is for ``6.8.0-147``), or ``""`` for any other package (``linux-libc-dev``, ``libc6``)."""
    found = PACKAGE_KERNEL.match(package or "")
    return found.group(1) if found else ""


def signature(node):
    """What a node was when it was scanned: its operating system image and kernel. A node that was patched (a new image or kernel) is scanned again at once."""
    return f"{node.get('os_image') or ''}|{node.get('kernel') or ''}"


def _result(node, **fields):
    return {
        "node": node,
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": "",
        "total": 0,
        "counts": {},
        "fixable": 0,
        "other_kernels": {},
        "findings": [],
        "error": "",
        **fields,
    }


def scan(
    kube,
    node,
    trivy_image=imagescan.TRIVY_IMAGE,
    pull_secrets=(),
    db_repository="",
    deadline=DEADLINE,
    poll=imagescan.POLL,
    now=time.monotonic,
    sleep=time.sleep,
    kernel="",
    settings=None,
):
    """The scan of one node as a dict (``node``, ``scanned_at``, ``os``, ``total``, ``counts``, ``fixable``, ``other_kernels``, ``findings``, ``error``). ``error`` says why it was not
    scanned (a Job the cluster refused, for one: a ``hostPath`` needs a privileged namespace); the findings are then empty, which is not "clean". Blocking: the agent calls it in a thread.

    The findings are the **CVEs** of what the node runs (``imagescan.group``: a kernel CVE is in five kernel packages and is one finding). ``kernel`` is the node's running kernel
    (``6.8.0-147-generic``): the packages of **another installed kernel** (``linux-modules-6.8.0-151-generic``) are not run, so their CVEs are not counted with the node's; they are
    summed up apart, by version, in ``other_kernels``: ``{"6.8.0-151": {"total": 757, "counts": {...}}}``."""
    text, error = imagescan.run_job(
        kube,
        scan_job(kube, node, trivy_image, list(pull_secrets), db_repository, settings),
        trivy_image,
        deadline,
        poll,
        now,
        sleep,
    )
    if error:
        return _result(node, error=error)
    try:
        os_name, rows = imagescan.rows_of(text)
    except ValueError as err:
        return _result(node, error=imagescan._text(str(err), 300))
    running = running_kernel(kernel)
    mine, others = [], {}
    for row in rows:
        version = kernel_of(row["package"])
        if running and version and version != running:
            others.setdefault(version, []).append(row)
        else:
            mine.append(row)
    total, findings, counts, fixable = imagescan.summarise(mine)
    other_kernels = {}
    for version in sorted(others, reverse=True)[:5]:
        n, _, c, _ = imagescan.summarise(others[version])
        other_kernels[version] = {"total": n, "counts": c}
    return _result(node, os=os_name, total=total, counts=counts, fixable=fixable, other_kernels=other_kernels, findings=findings)


def pending(nodes, done, now=time.monotonic):
    """The names of the nodes that need a scan: not scanned yet, scanned as another OS image or kernel, or not scanned lately (``done``: ``{name: (when, ok, signature)}``)."""
    wanted = []
    for node in nodes:
        name = node.get("name")
        if not name:
            continue
        last = done.get(name)
        if last is None or last[2] != signature(node) or now() - last[0] >= (imagescan.SCAN_EVERY if last[1] else imagescan.RETRY_EVERY):
            wanted.append(name)
    return wanted
