"""Audit the host's packages with the pap that has the proprietary extension (``pap audit+``), which the console gives to the agents of the plans that include it.

The console says in ``welcome`` that there is a pap for this architecture (``pap``: ``version``, ``sha256``, ``path``, ``nvd``). The agent keeps the copy that has that sha256, or fetches
``path`` from the console's own host with its bearer token, checks the sha256 and that it is an ELF file, and only then keeps it (under a temporary name, moved into place, so a cut
download leaves nothing that could be run). It then runs ``pap --config <its own> --json audit+`` on the host's root and sends what it found.

* audit+ picks its data from the OS: Gentoo hosts use NVD and GLSA (NVD from the console's mirror: ``NVD_URL`` is the offered ``nvd`` path and the token is the ``NVD_API_KEY``, which
  the console accepts, so a host does not hit NVD's rate limit), Debian, Ubuntu and Alpine hosts use OSV.
* An agent in a container sees the container's files: it is audited only when the host's root is mounted (``KAJI_HOST_ROOT``), as for ``hostscan``.
* Whatever goes wrong is an ``error``: the findings are then empty, which is not "clean".
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from . import hostscan, imagescan

log = logging.getLogger("kaji_agent")

MAX_DOWNLOAD = 100 * 1024 * 1024  # bytes: the pap is a few MB, static
TIMEOUT = 3600  # seconds for one audit: the first one of a Gentoo host asks the mirror for every package's CPE
SCAN_EVERY = (
    24 * 3600
)  # a host is scanned and audited every day (the cluster scans, imagescan.SCAN_EVERY, every week)
RETRY_EVERY = imagescan.RETRY_EVERY
MAX_FINDINGS = 2000  # of what pap printed: the console keeps its own number
SHA256 = re.compile(r"^[0-9a-f]{64}$")
PAP_PATH = re.compile(r"^/agent/pap/[A-Za-z0-9_]{1,20}$")
NVD_PATH = "/agent/nvd/rest/json/cves/2.0"
SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "normal", "LOW": "low"}  # NVD's words; OSV's urgency below


class AuditError(Exception):
    """Why the host could not be audited: the text is what the console shows."""


def base_of(url):
    """The console's address for plain HTTPS, from the WebSocket URL the agent connects to (``wss://console/agent/ws``)."""
    parts = urlsplit(url)
    scheme = {"wss": "https", "ws": "http"}.get(parts.scheme, parts.scheme)
    return urlunsplit((scheme, parts.netloc, "", "", ""))


def check_offer(offer):
    """The offer from ``welcome`` if it is well formed, else ``None``: the paths must be the console's own, so that a confused console cannot make the agent fetch from elsewhere."""
    if not isinstance(offer, dict):
        return None
    version, digest, path, nvd = (offer.get(k) for k in ("version", "sha256", "path", "nvd"))
    if not (isinstance(version, str) and isinstance(digest, str) and SHA256.match(digest) and isinstance(path, str) and PAP_PATH.match(path)):
        return None
    return {"version": version[:40], "sha256": digest, "path": path, "nvd": nvd if nvd == NVD_PATH else ""}


def _fetch(url, token, limit=MAX_DOWNLOAD):
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=120) as resp:  # the console the agent is connected to
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise AuditError(f"{url} is bigger than {limit} bytes")
    return data


def kept_path(directory, digest):
    return Path(directory) / f"pap-{digest[:16]}"


def ensure(base, token, offer, directory, fetch=_fetch):
    """The path of the offered pap: the copy kept (if it still has the sha256: it is read again, a file that was changed is not run), else a new download. Other kept copies go."""
    directory = Path(directory)
    kept = kept_path(directory, offer["sha256"])
    if kept.is_file() and os.access(kept, os.X_OK) and hashlib.sha256(kept.read_bytes()).hexdigest() == offer["sha256"]:
        return kept
    try:
        data = fetch(f"{base}{offer['path']}", token)
    except (OSError, ValueError) as err:
        raise AuditError(f"could not download pap from the console: {err}") from err
    if hashlib.sha256(data).hexdigest() != offer["sha256"]:
        raise AuditError("the pap the console sent does not match the sha256 it offered: it was not used")
    if not data.startswith(b"\x7fELF"):
        raise AuditError("the pap the console sent is not an executable")
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".pap-", delete=False) as out:
            out.write(data)
        os.chmod(out.name, 0o700)
        os.replace(out.name, kept)
        for old in directory.glob("pap-*"):
            if old != kept:
                old.unlink(missing_ok=True)
    except OSError as err:
        raise AuditError(f"could not keep pap: {err}") from err
    return kept


def write_config(directory, root):
    """pap's settings for this audit: the host's package database and tree under ``root``, and a cache of the agent's own."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    lines = [f"ROOT={root}", f"DB={Path(root) / 'var/db/pkg'}", f"CACHE_DIR={directory / 'cache'}"]
    tree = Path(root) / "var/db/repos/gentoo"
    if tree.is_dir():
        lines.append(f"PORTDIR={tree}")
    conf = directory / "pap.conf"
    conf.write_text("\n".join(lines) + "\n")
    return conf


RANK = {"high": 0, "normal": 1, "low": 2, "unknown": 3}


def _severity(finding, source):
    """``high``, ``normal`` or ``low`` when the source says so, else ``unknown``: no severity is not a low one."""
    if source == "osv":
        return {"high": "high", "critical": "high", "medium": "normal", "low": "low", "negligible": "low"}.get(
            str(finding.get("urgency") or "").lower(), "unknown"
        )
    return SEVERITY.get(str(finding.get("severity") or "").upper(), "unknown")


def normalise(data):
    """``(source, checked, unchecked, stale, findings, counts)`` of what audit+ printed (``--json``, either source's shape); raise ``AuditError`` if it is neither.
    ``counts`` is by severity over all the findings; ``findings`` are the worst ``MAX_FINDINGS``."""
    if not (isinstance(data, dict) and data.get("source") in ("nvd", "osv") and isinstance(data.get("findings"), list)):
        raise AuditError("pap printed a report in a shape that is not known")
    source = data["source"]
    findings = []
    for f in data["findings"]:
        if not isinstance(f, dict):
            continue
        findings.append(
            {
                "cve": f.get("cve"),
                "package": f.get("package") if source == "nvd" else f"{f.get('package')}-{f.get('version')}",
                "severity": _severity(f, source),
                "tier": f.get("tier"),
                "cvss": f.get("cvss"),
                "fixed": f.get("fixed_in") or "",
                "advisory": f.get("glsa") or f.get("advisory") or "",
                "summary": f.get("summary") or "",
                "url": f.get("url") or "",
            }
        )
    counts = dict.fromkeys(RANK, 0)
    for f in findings:
        counts[f["severity"]] += 1
    findings.sort(key=lambda f: RANK[f["severity"]])  # stable: the worst first, pap's order within a severity
    checked = data.get("packages_checked")
    unchecked = data.get("packages_unmapped") if source == "nvd" else 0
    return (
        source,
        checked if isinstance(checked, int) else 0,
        unchecked if isinstance(unchecked, int) else 0,
        data.get("stale_data") is True,
        findings[:MAX_FINDINGS],
        counts,
    )


def _result(**fields):
    return {
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pap": "",
        "source": "",
        "checked": 0,
        "unchecked": 0,
        "stale": False,
        "total": 0,
        "counts": {},
        "findings": [],
        "error": "",
        **fields,
    }


def audit(base, token, offer, directory=None, environ=os.environ, run=subprocess.run, fetch=_fetch):
    """The audit of this host as a dict (``scanned_at``, ``pap``, ``source``, ``checked``, ``unchecked``, ``stale``, ``total``, ``counts`` by severity, ``findings``, ``error``). Blocking: the agent calls it in a thread."""
    directory = Path(directory) if directory else hostscan.cache_dir(environ) / "pap"
    root = hostscan.host_root(environ)
    try:
        if not environ.get("KAJI_HOST_ROOT") and hostscan.in_container():
            raise AuditError("the agent runs in a container and does not see the host's files: mount the host's root read-only and set KAJI_HOST_ROOT")
        pap = ensure(base, token, offer, directory, fetch=fetch)
        conf = write_config(directory, root)
        env = {**os.environ, "NVD_API_KEY": token}
        if offer["nvd"]:
            env["NVD_URL"] = f"{base}{offer['nvd']}"
        try:
            done = run([str(pap), "--config", str(conf), "--json", "audit+"], capture_output=True, text=True, timeout=TIMEOUT, env=env)
        except (OSError, subprocess.TimeoutExpired) as err:
            raise AuditError(f"pap did not run: {err}") from err
        try:
            data = json.loads(done.stdout)
        except ValueError:
            lines = [ln for ln in (done.stderr or "").strip().splitlines() if ln.strip()]
            raise AuditError(imagescan._text(lines[-1], 300) if lines else f"pap audit+ failed ({done.returncode})") from None
        source, checked, unchecked, stale, findings, counts = normalise(data)
        return _result(pap=offer["version"], source=source, checked=checked, unchecked=unchecked, stale=stale, total=sum(counts.values()), counts=counts, findings=findings)
    except AuditError as err:
        return _result(pap=offer["version"], error=imagescan._text(str(err), 300))


def due(last, now):
    """Whether to audit: never audited, or the last audit (``(when, worked)``) is older than a day, or than an hour if it failed."""
    return last is None or now - last[0] >= (SCAN_EVERY if last[1] else RETRY_EVERY)
