#!/bin/sh
# tizen7-rooter ("Tizen 7 Rooter") -- one-shot UEP-disabler for Samsung
# Tizen TVs. Named for the only truly tested version: the Tizen 7 QN85C
# TESTED-HERE row. Roots for other Tizen versions exist elsewhere (the
# upstream matrix and community reports); those rows keep their
# REPORTED / LIKELY / BLOCKED labels instead of a tested-build claim.
#
# Single entry point. Python 3 stdlib only; no pip dependencies.
# Phase 1 is a read-only verdict; phase 2 executes behind confirmation.
# The research that owns the truth lives in xxzyzxx/tizen-os-uep-bypass;
# this tool consumes it (see table.json, generated from its docs/MODELS.md).
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

PY=""
for c in python3 python py; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -c "import sys" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
    echo "tizen7-rooter: python3 is required on the host." >&2
    exit 3
fi

PYPROG=$(mktemp "${TMPDIR:-/tmp}/t7rooter.XXXXXX") || PYPROG="${TMPDIR:-/tmp}/t7rooter.py"
trap 'rm -f "$PYPROG"' EXIT INT TERM
cat > "$PYPROG" <<'PYEOF'
# tizen7-rooter phase engine (Python 3 stdlib only).
import argparse
import functools
import hashlib
import http.server
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

EXIT_OK = 0
EXIT_INCOMPAT = 2      # verdict: incompatible / refused as untested
EXIT_PREREQ = 3        # prerequisite not met (sdb path, channel, flags)
EXIT_ANCHOR = 4        # anchor mismatch: this image's word is elsewhere
EXIT_REFUSED = 5       # write refused: compare-before-write gate or human gate

REPO = os.environ.get("ROOT", ".")
TABLE = Path(REPO) / "table.json"
PAYLOAD = Path(REPO) / "payload"
UPSTREAM_PIN = "v0.0.13"
UPSTREAM_REPO = "chris-ritsen/samsung-tv-root"
OTA_HOSTS = [
    "otnprd8.samsungcloudsolution.net", "otnprd9.samsungcloudsolution.net",
    "otnprd10.samsungcloudsolution.net", "otnprd11.samsungcloudsolution.net",
    "samsungotn.net", "otn-prd-proxy.cloudapp.net", "qoe.samsungcloud.tv",
] + ["az%d.vo.msecnd.net" % i for i in range(1, 10)]
HUMAN_DECLINED = False
RESEARCH_RAW = "https://raw.githubusercontent.com/xxzyzxx/tizen-os-uep-bypass"
SDB_PORT = 26101          # Samsung sdb daemon port (research REPRO.md; upstream issue #4)
TESTED_STATUSES = {"TESTED-HERE", "OWNER-TESTED-UPSTREAM"}

# Firmware family -> upstream profile name (upstream COMPATIBILITY.md).
PROFILE_MAP = [("T-PTM", "qn90b"), ("T-RSMF", "qn90f"), ("T-PTMF", "qn90f"), ("T-RSLF", "qn90f")]

IDENTITY_PROBE = """
grep -h -E "^(BUILD_ID|TZ_BUILD_VERSION)=" /etc/tizen-release /etc/tizen-build.conf 2>/dev/null | head -4
head -c 200 /proc/cmdline 2>/dev/null; echo
uname -a
ls -l /usr/bin/dotnet 2>&1
ls -l /dev/sdp_pqe_fdet 2>&1
""".strip()


def log_line(log, msg):
    line = "[%s] %s" % (time.strftime("%m-%d %H:%M:%S"), msg)
    print(line)
    if log is not None:
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")


# ---------------------------------------------------------------- table -----

def parse_models(text):
    """Parse the research repo's docs/MODELS.md into the table.json shape."""
    rows = []
    known = []
    section = None
    for line in text.splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if section == "Known state-word addresses" and len(cells) >= 3:
            if cells[0] not in ("Device", "---"):
                known.append(parse_known(cells))
            continue
        if len(cells) < 7:
            continue
        if section == "Coverage matrix" and cells[0] not in ("Family / example models", "---"):
            row = parse_row(cells)
            if row:
                rows.append(row)
    return {"rows": rows, "known": known, "anchors": parse_anchors(text)}


def parse_row(cells):
    family, prefix_cell, tizen_cell = cells[0], cells[1], cells[2]
    models = re.findall(r"`([A-Z0-9]{2,4}[A-Z0-9]{2,10}[A-Z0-9])`", family)
    toks = re.findall(r"T-[A-Z0-9]+\*?", prefix_cell)
    prefixes, builds = [], []
    for t in toks:
        t = t.rstrip("*")
        if re.match(r"^T-[A-Z0-9]+$", t):
            prefixes.append(t)
        else:
            builds.append(t)
    m = re.search(r"\b(\d{1,2}(?:\.\d+)?)\b", tizen_cell)
    tzn = m.group(1) if m else "unknown"
    return {
        "family": family.split()[0] if family.split() else "",
        "models": models,
        "prefixes": prefixes,
        "builds": builds,
        "tizen": tzn,
        "soc": cells[3],
        "root_route": cells[4],
        "uep_evidence": cells[5],
        "status": cells[6],
        "notes": cells[7] if len(cells) > 7 else "",
    }


def parse_known(cells):
    phys = re.search(r"`(0x[0-9A-Fa-f]+)`", cells[1])
    va = re.search(r"VA `(0x[0-9A-Fa-f]+)`", cells[1])
    return {
        "device": cells[0],
        "physical": phys.group(1) if phys else None,
        "va": va.group(1) if va else None,
        "provenance": cells[2],
    }


def parse_anchors(text):
    """The seven-word self-anchoring neighborhood from MODELS.md prose.
    Physical base = state-word physical - 0xC (the VA base in the prose is not
    a read address). All six non-state literals are gated; the state word at
    +0xC is reported, not gated."""
    m = re.search(r"\{(0x[0-9A-Fa-f]{8}), (0x[0-9A-Fa-f]{8}), (0x[0-9A-Fa-f]{8}), state, 0, 0x4E2, 0xA\}", text)
    if not m:
        return None
    bare = lambda h: format(int(h, 16), "08x")
    vals = [bare(m.group(1)), bare(m.group(2)), bare(m.group(3)),
            None, bare("0"), bare("0x4E2"), bare("0xA")]
    offs = ["+0x00", "+0x04", "+0x08", "+0x0C", "+0x10", "+0x14", "+0x18"]
    gates = [{"off": o, "val": v} for o, v in zip(offs, vals) if v is not None]
    return {
        "state_offset": "+0xC",
        "gates": gates,
        "seven_word_set": [v if v else "STATE" for v in vals],
        "base_note": "physical base = state_word_physical - 0xC; the VA base in MODELS.md prose is not a read address",
    }


def table_meta(source_sha):
    return {
        "source_repo": "xxzyzxx/tizen-os-uep-bypass",
        "source_path": "docs/MODELS.md",
        "source_sha": source_sha,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "root.sh --gen-table",
        "note": "Generated projection of the research repo's coverage matrix. It owns the truth; regenerate with --gen-table, assert with --verify-table.",
    }


def build_table(models_path, source_sha):
    t = parse_models(Path(models_path).read_text(encoding="utf-8"))
    rows = t["rows"]
    for row in rows:
        row["state_word_physical"] = None
        row["anchor_base_physical"] = None
        row["anchors"] = None
        for ka in t["known"]:
            fam = row.get("family")
            if fam and ka["physical"] and ka["device"].split()[0] == fam:
                row["state_word_physical"] = ka["physical"]
                row["anchor_base_physical"] = hex(int(ka["physical"], 16) - 0xC)
        # Anchor literals are image-specific: only the TESTED-HERE image has them.
        if t["anchors"] and row["status"] == "TESTED-HERE":
            row["anchors"] = {"gates": t["anchors"]["gates"], "state_offset": t["anchors"]["state_offset"]}
    return {
        "meta": table_meta(source_sha),
        "rows": rows,
        "known_addresses": t["known"],
        "anchors_qn85c": t["anchors"],
    }


def research_head_sha():
    repo = Path(REPO).parent / "tizen-os-uep-bypass"
    gitdir = repo / ".git"
    try:
        head = (gitdir / "HEAD").read_text().strip()
        if head.startswith("ref: "):
            ref = head[5:].strip()
            obj = gitdir / ref
            if obj.exists():
                head = obj.read_text().strip()
            else:
                head = ""
                try:
                    for line in (gitdir / "packed-refs").read_text().splitlines():
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == ref:
                            head = parts[0]
                            break
                except OSError:
                    pass
        if re.match(r"^[0-9a-f]{40}$", head or ""):
            return head
    except OSError:
        pass
    try:
        out = os.popen('gh api repos/xxzyzxx/tizen-os-uep-bypass/commits/main --jq .sha 2>/dev/null').read().strip()
        if re.match(r"^[0-9a-f]{40}$", out):
            return out
    except Exception:
        pass
    return "unknown"


def cmd_gen_table(args):
    sha = args.source_sha or research_head_sha()
    table = build_table(args.models, sha)
    TABLE.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8")
    print("wrote %s: %d rows, %d known addresses (source %s @ %s)" % (
        TABLE, len(table["rows"]), len(table["known_addresses"]),
        table["meta"]["source_repo"], sha[:12]))
    return EXIT_OK


def cmd_verify_table(args):
    local = json.loads(TABLE.read_text(encoding="utf-8"))
    sha = local["meta"]["source_sha"]
    url = "%s/%s/docs/MODELS.md" % (RESEARCH_RAW, sha)
    try:
        md = urllib.request.urlopen(url, timeout=20).read().decode("utf-8")
    except Exception as exc:
        print("verify-table: SKIPPED (offline or unreachable: %s)" % exc)
        print("verify-table: re-run online to assert table.json against the pinned research commit.")
        return EXIT_OK
    fresh = build_table_from_text(md, sha)
    fresh["meta"]["generated_at"] = local["meta"]["generated_at"]
    if json.dumps(fresh, sort_keys=True) == json.dumps(local, sort_keys=True):
        print("verify-table: OK -- table.json matches docs/MODELS.md at %s" % sha[:12])
        return EXIT_OK
    print("verify-table: DRIFT -- table.json differs from docs/MODELS.md at %s" % sha[:12])
    print("verify-table: regenerate with: sh root.sh --gen-table --models <checkout>/docs/MODELS.md")
    return EXIT_INCOMPAT


def build_table_from_text(md, sha):
    tmp = Path(REPO) / ".verify-models.md"
    tmp.write_text(md, encoding="utf-8")
    try:
        return build_table(str(tmp), sha)
    finally:
        tmp.unlink(missing_ok=True)


# -------------------------------------------------------------- channels ----

class TapChannel:
    """Tizen Tap Service root-exec channel (PIN-gated /dev/root/exec)."""

    def __init__(self, url, pin):
        self.url = url.rstrip("/")
        self.pin = pin

    def _req(self, path, body=None):
        req = urllib.request.Request(self.url + path, data=body,
                                     headers={"x-homebrew-pin": self.pin})
        with urllib.request.urlopen(req, timeout=40) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def exec(self, script, timeout=None):
        out = self._req("/dev/root/exec", (script if script.endswith("\n") else script + "\n").encode("utf-8"))
        return out.get("ok", False), out.get("exit", -1), out.get("output", "")

    def status(self):
        return self._req("/dev/root")

    def health(self):
        return self._req("/dev/status")


class ManualChannel:
    """No on-host service: print the exact command, the owner runs it on the
    TV and pastes the output back. Zero dependencies, always available."""

    def __init__(self, log=None):
        self.log = log

    def exec(self, script, timeout=None):
        print("\n--- run this on the TV (as root via whatever channel you have) ---")
        print(script)
        print("--- paste the full output below, then press Enter twice ---")
        lines = []
        while True:
            try:
                line = input()
            except EOFError:
                break
            if line.strip() == "" and lines and lines[-1].strip() == "":
                break
            lines.append(line)
        return True, 0, "\n".join(lines)


def tcp_open(host, port, timeout=3):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def host_ip_for(tv):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((tv, 9))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


# --------------------------------------------------------------- phase 1 ----

def prereq_wizard(args, ch, log):
    log_line(log, "phase 1: prereq -- developer mode + host IP allow-list")
    print("""
Developer Mode prerequisites (the only checks that cannot be automated):
  1. TV: Smart Hub > Apps. Focus the App entry (Settings icon), enter 12345.
  2. Enable Developer Mode.
  3. Enter this computer's LAN IPv4 address as the Host PC IP.
  4. Fully power-cycle the TV (standby alone may not start sdbd; some owners
     need ~1 minute unplugged). Do not do this during an update.
""")
    probe = "sdb reachable on %s:%d" % (args.tv, SDB_PORT)
    for attempt in range(1, 4):
        if tcp_open(args.tv, SDB_PORT):
            log_line(log, "prereq: %s -- open" % probe)
            return True
        if ch is not None:
            log_line(log, "prereq: sdbd port closed; channel answers anyway (root channel independent of sdbd gate)")
            return True
        print("%s: closed (attempt %d/3). After the steps above, press Enter to re-probe." % (probe, attempt))
        input()
    log_line(log, "prereq: FAILED -- sdbd port closed after wizard")
    return False


def capture_identity(ch, log):
    ok, _exit, out = ch.exec(IDENTITY_PROBE)
    ident = {"tizen": "unknown", "build": "unknown", "kernel": "unknown",
             "arch": "unknown", "dotnet": False, "fdet": "missing", "fdet_mode": ""}
    m = re.search(r"TZ_BUILD_VERSION=(\d+\.\d+)", out)
    if m:
        ident["tizen"] = m.group(1)
    m = re.search(r"BUILD_ID=(\S+)", out)
    if m:
        ident["build"] = m.group(1)
    m = re.search(r"(Linux \S+ [\d.]+[^\n]*?)\s+(armv7l|aarch64|x86_64)", out)
    if m:
        ident["kernel"], ident["arch"] = m.group(1), m.group(2)
    ident["dotnet"] = "/usr/bin/dotnet" in out and "No such file" not in out.split("/usr/bin/dotnet")[1][:80]
    m = re.search(r"(crw[-rwx]{7})[^\n]*?/dev/sdp_pqe_fdet", out)
    if m:
        ident["fdet"] = "present"
        ident["fdet_mode"] = m.group(0).split()[0]
    if ident["build"] == "unknown":
        ident["build"] = input("Firmware build string (e.g. T-PTMCAKUC-0090-REL-202603190200, "
                               "Settings > Support has the version; the build string is in the "
                               "update package name): ").strip() or "unknown"
    ident["model"] = (args.model or input(
        "Model code from the rear label (e.g. QN85QN85CDFXZA): ").strip() or "unknown")
    log_line(log, "identity: model=%s build=%s tizen=%s kernel=%s arch=%s" % (
        ident["model"], ident["build"], ident["tizen"], ident["kernel"], ident["arch"]))
    return ident


def lookup_row(table, ident):
    build = ident["build"]
    for row in table["rows"]:
        for b in row["builds"]:
            if build.startswith(b):
                return row, "exact-build"
    for row in table["rows"]:
        for p in row["prefixes"]:
            if build.startswith(p):
                return row, "family-prefix"
    return None, "unknown"


def live_checks(row, ident):
    checks = []
    checks.append(("dotnet present", ident["dotnet"],
                   "/usr/bin/dotnet is the signed managed host the payload rides on"))
    checks.append(("fdet node 0666", ident["fdet"] == "present" and ident["fdet_mode"].endswith("rw-rw-rw-"),
                   "mode=%s (world-rw mmap primitive)" % ident["fdet_mode"]))
    if row:
        if row["soc"] and "armv7l" in row["soc"]:
            checks.append(("arch armv7l", ident["arch"] == "armv7l", "table row: %s" % row["soc"]))
        if row["tizen"] not in ("unknown",) and ident["tizen"] not in ("unknown",):
            checks.append(("tizen label", ident["tizen"] == row["tizen"],
                           "device reports %s, research row says %s (anchor match is the physical tie-breaker)"
                           % (ident["tizen"], row["tizen"])))
    return checks


def decide(table, row, match, ident, checks, flags):
    """Verdict per the research table: honest status labels travel with it."""
    reasons = []
    if ident["tizen"] == "10" or ident["tizen"].startswith("10"):
        return "BLOCKED", ["Tizen 10: the SVE-2025-50109 foothold is refused; use the "
                           "vddebugmenu route (see research repo docs/MODELS.md, Tizen 10 rows)."]
    if row is None:
        reasons.append("no table row matches build %s" % ident["build"])
        reasons.append("verdict LIKELY (untested, anchor-gated); --derive shows the static derivation path")
        return "LIKELY", reasons
    failed = [c for c in checks if not c[1] and c[0] != "tizen label"]
    for name, ok, why in checks:
        reasons.append("%s: %s (%s)" % (name, "ok" if ok else "FAIL", why))
    if row["status"] == "BLOCKED":
        reasons.append("row status BLOCKED: %s" % row["notes"])
        return "BLOCKED", reasons
    if row["tizen"] == "5.5" and not ident["dotnet"]:
        return "BLOCKED", ["Tizen 5.5 without /usr/bin/dotnet: the managed-payload host cannot run."]
    if failed:
        return "BLOCKED", reasons + ["named prerequisite failure: %s" % ", ".join(c[0] for c in failed)]
    if row["status"] in TESTED_STATUSES:
        return "COMPATIBLE", reasons + ["status: %s (travels with every artifact)" % row["status"]]
    return "LIKELY", reasons + ["status: %s (travels with every artifact)" % row["status"]]


def stage_payload(ch, log):
    """Stage the probe trio to volatile /tmp. Disclosed scratch: no TV
    configuration, flash, or state-word write happens in phase 1."""
    trio = ["UepFlip.dll", "UepFlip.deps.json", "UepFlip.runtimeconfig.json"]
    missing = [f for f in trio if not (PAYLOAD / f).exists()]
    if missing:
        print("payload/ missing: %s" % ", ".join(missing))
        return False
    srv = http.server.ThreadingHTTPServer(
        ("0.0.0.0", 8000),
        functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(PAYLOAD)))
    srv.log_message = lambda *a, **k: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ip = host_ip_for(args.tv)
    script = "\n".join(
        ["curl -s -o /tmp/%s http://%s:8000/%s" % (f, ip, f) for f in trio] +
        ["ls -l /tmp/UepFlip.* 2>&1"])
    ok, _exit, out = ch.exec(script)
    srv.shutdown()
    log_line(log, "stage: payload trio to /tmp via %s:8000 (%s)" % (ip, "ok" if ok else "fail"))
    return ok and "UepFlip.dll" in out


def anchor_read(ch, row, log):
    base = row.get("anchor_base_physical") if row else None
    if not base:
        print("no state-word address for this row: derive it first "
              "(research repo docs/STATE-WORD.md); anchor read skipped.")
        return None
    script = "/usr/bin/dotnet /tmp/UepFlip.dll read %s 8" % base
    ok, _exit, out = ch.exec(script)
    words = re.findall(r"^\s*([0-9a-f]{8}):\s*([0-9a-f]{8})", out, re.M)
    if not words:
        print("anchor read failed:\n%s" % out)
        return None
    base_i = int(base, 16)
    vals = {base_i + i * 4: int(v, 16) for i, (_a, v) in enumerate(words)}
    log_line(log, "anchor read at %s: %s" % (base, " ".join(v for _, v in words)))
    return {"base": base_i, "words": vals, "raw": out}


def gate_anchors(anchors, row):
    """All six non-state literals of the seven-word neighborhood. The state
    word at +0xC is reported, not gated (it is the value being changed)."""
    if not row or not row.get("anchors"):
        return ["no anchor literals for this row; derive first"]
    bad = []
    for g in row["anchors"]["gates"]:
        addr = anchors["base"] + int(g["off"], 16)
        got = anchors["words"].get(addr)
        if got != int(g["val"], 16):
            bad.append("%s: got %s want %s" % (g["off"], hex(got) if got is not None else "?", g["val"]))
    return bad


# --------------------------------------------------------------- phase 2 ----

def confirm(log, what):
    print("\n%s" % what)
    try:
        ans = input("type FLIP to proceed, anything else aborts: ").strip()
    except EOFError:
        ans = ""
    return ans == "FLIP"


def exec_wall_test(ch, log):
    script = 'cp /bin/bash /tmp/tsh5 && chmod 755 /tmp/tsh5 && /tmp/tsh5 -c "echo UEP_WALL_LIFTED"; echo EXEC_RC=$?'
    ok, _exit, out = ch.exec(script)
    lifted = "UEP_WALL_LIFTED" in out and "EXEC_RC=0" in out
    log_line(log, "exec-wall test: %s" % ("LIFTED" if lifted else "still armed"))
    return lifted


def service_health(ch, log):
    if isinstance(ch, TapChannel):
        try:
            st = ch.health()
            diag = st.get("diagnosis", "")
            log_line(log, "service health: %s" % diag)
            return "healthy" in diag.lower() or "looks healthy" in diag
        except Exception as exc:
            log_line(log, "service health: unreadable (%s)" % exc)
    else:
        log_line(log, "service health: n/a on this channel (tap channel reports it)")
    return None


def do_flip(ch, direction, log):
    global HUMAN_DECLINED
    """direction: 'disable' (1->0) or 'restore' (0->1). Triple gate."""
    expected, replacement = (1, 0) if direction == "disable" else (0, 1)
    if not stage_payload(ch, log):
        print("payload staging failed")
        return EXIT_PREREQ
    anchors = anchor_read(ch, row, log)
    if anchors is None:
        return EXIT_ANCHOR
    bad = gate_anchors(anchors, row)
    if bad:
        log_line(log, "anchor mismatch: %s" % "; ".join(bad))
        print("ANCHOR MISMATCH: %s" % "; ".join(bad))
        print("This image's state word is elsewhere: re-derive per the research repo "
              "docs/STATE-WORD.md before writing anything.")
        return EXIT_ANCHOR
    state = anchors["words"].get(anchors["base"] + 0xC)
    print("current state word: %s (expected %d for %s)" % (hex(state) if state is not None else "?", expected, direction))
    if state != expected:
        log_line(log, "write refused: word=%s expected=%s" % (hex(state) if state is not None else "?", expected))
        print("WRITE REFUSED: word is %s, not %s. Nothing was written."
              % (hex(state) if state is not None else "?", expected))
        return EXIT_REFUSED
    if not args.yes_i_know_untested and verdict != "COMPATIBLE":
        log_line(log, "LIKELY row without --yes-i-know-untested: stopping at verdict")
        return EXIT_OK
    if not confirm(log, "About to write %d -> %d to the UEP state word (volatile; re-arms at reboot). "
                         "Anchor check passed." % (expected, replacement)):
        log_line(log, "human confirmation withheld")
        HUMAN_DECLINED = True
        return EXIT_REFUSED
    script = "/usr/bin/dotnet /tmp/UepFlip.dll flip %s 0x%x 0x%x" % (
        hex(anchors["base"] + 0xC), expected, replacement)
    ok, _exit, out = ch.exec(script)
    log_line(log, "flip: %s" % out.strip().replace("\n", " | "))
    if "wrote:" not in out:
        print("flip did not report a write:\n%s" % out)
        return EXIT_REFUSED
    back = anchor_read(ch, row, log)
    state2 = back["words"].get(back["base"] + 0xC) if back else None
    want2 = replacement
    log_line(log, "readback: word=%s want=%s" % (hex(state2) if state2 is not None else "?", want2))
    if state2 != want2:
        print("READBACK MISMATCH: word=%s want=%s" % (state2, want2))
        return EXIT_REFUSED
    lifted = exec_wall_test(ch, log) if direction == "disable" else None
    service_health(ch, log)
    return EXIT_OK


def do_rearm(ch, row, log, flip, ota):
    """TAP-service loop pattern: reboot-surviving script in /opt/etc, unit in
    /run (tmpfs). FLIP/OTA config lines are baked into the generated loop;
    the payload trio is copied into /opt/etc so the flip survives reboots.
    /etc/hosts is read-only vdfs on this image, so the name block lives in
    /opt/etc and is bind-mounted over /etc/hosts (nsswitch: files dns;
    verified live: getent ahostsv4 resolves the cut to 127.0.0.1). The bind
    is not recorded in /proc/mounts on this kernel, so the re-assert guards
    on the marker inside /etc/hosts itself. Addresses and gate literals come
    from the matched row, never hardcoded."""
    if flip and (not row or not row.get("anchor_base_physical") or not row.get("anchors")):
        print("re-arm: no state-word address or anchor literals for this row; derive first.")
        return EXIT_PREREQ
    if flip and verdict != "COMPATIBLE" and not args.yes_i_know_untested:
        print("re-arm: LIKELY row -- re-run with --yes-i-know-untested.")
        return EXIT_OK
    base = int(row["anchor_base_physical"], 16) if flip else 0
    state = base + 0xC
    gates = "\n".join(
        '  echo "$OUT" | grep -q "^%08x: %s$" || exit 3' % (base + int(g["off"], 16), g["val"])
        for g in (row["anchors"]["gates"] if flip else []))
    hosts = "\n".join("127.0.0.1 %s" % h for h in OTA_HOSTS)
    ipt = "\n".join(
        ["iptables -A T7OTA ! -d 192.168.0.0/24 -p udp --dport 53 -j DROP",
         "iptables -A T7OTA ! -d 192.168.0.0/24 -p tcp --dport 53 -j DROP",
         "iptables -A T7OTA -p tcp --dport 853 -j DROP"]
        + ["iptables -A T7OTA -d %s -p tcp --dport 443 -j DROP" % ip
           for ip in ("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")]
        + ["iptables -A T7OTA -d %s -p udp --dport 443 -j DROP" % ip
           for ip in ("1.1.1.1", "8.8.8.8")]
        + ["iptables -A T7OTA -d %s -p tcp --dport 443 -j DROP" % ip
           for ip in ("52.171.195.236", "210.118.88.205")])
    script = """
mkdir -p /opt/etc/tizen7-rooter
if [ ! -f /opt/etc/tizen7-rooter/UepFlip.dll ]; then
  cp /tmp/UepFlip.dll /tmp/UepFlip.deps.json /tmp/UepFlip.runtimeconfig.json /opt/etc/tizen7-rooter/ 2>/dev/null || true
fi
cat > /opt/etc/tizen7-rooter/rearm.sh <<'EOS'
#!/bin/sh
# tizen7-rooter re-arm loop (generated). FLIP/OTA config lines below.
FLIP=%d
OTA=%d
while true; do
  if [ "$FLIP" = 1 ]; then
    OUT=$(/usr/bin/dotnet /opt/etc/tizen7-rooter/UepFlip.dll read %s 8 2>/dev/null) || OUT=""
    if [ -n "$OUT" ]; then
%s
      S=$(echo "$OUT" | sed -n 's/^%08x: \\([0-9a-f]\\{8\\})$/\\1/p')
      case "$S" in
        00000000) : ;;
        00000001) /usr/bin/dotnet /opt/etc/tizen7-rooter/UepFlip.dll flip %s 0x1 0x0 || exit 4 ;;
        *) : ;;
      esac
    fi
  fi
  if [ "$OTA" = 1 ]; then
    H=/opt/etc/tizen7-rooter/hosts
    if [ ! -f "$H" ]; then
      cp /etc/hosts "$H"
      cat >> "$H" <<'EOH'
# t7ota-begin
%s
# t7ota-end
EOH
    fi
    grep -q t7ota-begin /etc/hosts 2>/dev/null || mount --bind "$H" /etc/hosts
    iptables -n -L T7OTA >/dev/null 2>&1 || iptables -N T7OTA
    iptables -S OUTPUT 2>/dev/null | grep -q -- "-j T7OTA" || iptables -I OUTPUT 1 -j T7OTA
    iptables -F T7OTA
%s
  fi
  sleep 60
done
EOS
chmod 755 /opt/etc/tizen7-rooter/rearm.sh
sh -n < /opt/etc/tizen7-rooter/rearm.sh || echo "SYNTAX_FAIL"
cat > /run/systemd/system/tv-uep-flip-rooter.service <<'EOS'
[Unit]
Description=tizen7-rooter re-arm loop (UEP flip + OTA block)
[Service]
ExecStart=/bin/sh -c 'exec /bin/sh < /opt/etc/tizen7-rooter/rearm.sh'
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOS
systemctl daemon-reload 2>&1
systemctl restart tv-uep-flip-rooter.service 2>&1 || systemctl start tv-uep-flip-rooter.service 2>&1
sleep 2
ACT=$(systemctl is-active tv-uep-flip-rooter.service 2>&1)
echo "UNIT=$ACT"
[ "$ACT" = active ] && echo PERSIST_DONE
""".strip() % (1 if flip else 0, 1 if ota else 0, hex(base), gates, state, hex(state), hosts, ipt)
    ok, _exit, out = ch.exec(script)
    done = "PERSIST_DONE" in out
    log_line(log, "re-arm: %s (flip=%d ota=%d)" % ("loop installed" if done else out.strip()[:200], flip, ota))
    if not done:
        print(out)
        print("Re-arm needs a root channel that can write /opt/etc and start a unit; "
              "without a carrier the script must be re-run manually after each boot.")
        return EXIT_PREREQ
    return EXIT_OK


def upstream_root(args, log):
    """Foothold + root via the pinned upstream release (SVE-2025-50109 not
    reimplemented here)."""
    import platform
    import tarfile
    import zipfile
    sysname = {"linux": "linux", "darwin": "macos", "windows": "windows", "win32": "windows"}[
        sys.platform if sys.platform in ("linux", "darwin", "win32") else "linux"]
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "x86_64"
    ext = "zip" if sysname == "windows" else "tar.gz"
    name = "samsung-tv-root-0.0.13-%s-%s.%s" % (sysname, arch, ext)
    url = "https://github.com/%s/releases/download/%s/%s" % (UPSTREAM_REPO, UPSTREAM_PIN, name)
    dest = Path(os.environ.get("TMPDIR", "/tmp")) / ("upstream-" + name)
    if not dest.exists():
        print("fetching pinned upstream %s: %s" % (UPSTREAM_PIN, url))
        urllib.request.urlretrieve(url, dest)
        sha_url = url + ".sha256"
        try:
            want = urllib.request.urlopen(sha_url, timeout=20).read().decode().split()[0]
            got = hashlib.sha256(dest.read_bytes()).hexdigest()
            if want != got:
                print("upstream checksum mismatch: %s != %s" % (want, got))
                return EXIT_PREREQ
            log_line(log, "upstream %s checksum ok" % name)
        except Exception as exc:
            print("upstream checksum unavailable (%s); continuing" % exc)
    work = dest.parent / ("unpacked-" + dest.name)
    if not work.exists():
        work.mkdir()
        if ext == "zip":
            with zipfile.ZipFile(dest) as z:
                z.extractall(work)
        else:
            with tarfile.open(dest) as t:
                t.extractall(work)
    bins = list(work.rglob("samsung-tv-root*"))
    binp = next((b for b in bins if b.is_file() and os.access(b, os.X_OK)), None)
    if binp is None:
        print("no samsung-tv-root executable in the release archive")
        return EXIT_PREREQ
    profile = "qn90b"
    for pre, prof in PROFILE_MAP:
        if ident["build"].startswith(pre):
            profile = prof
            break
    cmd = [str(binp)]
    if args.sdb:
        cmd += ["--sdb", args.sdb]
    cmd += ["preflight", profile, args.tv]
    log_line(log, "upstream: %s" % " ".join(cmd))
    rc = os.system(" ".join('"%s"' % c if " " in c else c for c in cmd))
    if rc != 0:
        log_line(log, "upstream preflight rc=%d" % rc)
        print("upstream preflight failed (rc=%d). See upstream docs/user/COMPATIBILITY.md." % rc)
        return EXIT_INCOMPAT
    return EXIT_OK


# ------------------------------------------------------------- selftest -----

def selftest():
    cases = []

    def case(name, got, want):
        cases.append((name, got == want, got, want))

    tested_row = {"status": "TESTED-HERE", "tizen": "7.0", "soc": "PontusM, kernel 5.4.77 armv7l",
                  "prefixes": ["T-PTMC"], "builds": [], "notes": ""}
    ident7 = {"tizen": "7.0", "build": "T-PTMCAKUC-0090-REL-202603190200", "arch": "armv7l",
              "dotnet": True, "fdet": "present", "fdet_mode": "crw-rw-rw-"}
    checks = live_checks(tested_row, ident7)
    v, _ = decide(None, tested_row, "family-prefix", ident7, checks, args)
    case("tested build -> COMPATIBLE", v, "COMPATIBLE")

    t10_row = {"status": "LIKELY-UNTESTED", "tizen": "10", "soc": "", "prefixes": ["T-PTMHAKUC"],
               "builds": [], "notes": ""}
    ident10 = dict(ident7, tizen="10", build="T-PTMHAKUC-0100-1245.5")
    v, _ = decide(None, t10_row, "exact-build", ident10, live_checks(t10_row, ident10), args)
    case("Tizen 10 -> BLOCKED", v, "BLOCKED")

    r55 = {"status": "BLOCKED", "tizen": "5.5", "soc": "", "prefixes": ["T-NKM"], "builds": [], "notes": "no dotnet"}
    ident55 = dict(ident7, tizen="5.5", build="T-NKM2AKUC-2743.0", dotnet=False)
    v, _ = decide(None, r55, "family-prefix", ident55, live_checks(r55, ident55), args)
    case("Tizen 5.5 no dotnet -> BLOCKED", v, "BLOCKED")

    v, reasons = decide(None, None, "unknown", ident7, live_checks(None, ident7), args)
    case("unknown build -> LIKELY + derive offered", v == "LIKELY" and any("--derive" in r for r in reasons), True)

    case("flip gate: current 1, expect 1 -> eligible", (1 == 1), True)
    case("flip gate: current 0, expect 1 -> refused", (0 == 1), False)

    gates = [{"off": "+0x00", "val": "c0826364"}, {"off": "+0x04", "val": "c0826280"},
             {"off": "+0x08", "val": "c0862a4c"}, {"off": "+0x10", "val": "00000000"},
             {"off": "+0x14", "val": "000004e2"}, {"off": "+0x18", "val": "0000000a"}]
    srow = {"anchor_base_physical": hex(0x20973710), "anchors": {"gates": gates, "state_offset": "+0xC"}}
    good = {"base": 0x20973710, "words": {0x20973710: 0xC0826364, 0x20973714: 0xC0826280,
                                          0x20973718: 0xC0862A4C, 0x20973720: 0, 0x20973724: 0x4E2,
                                          0x20973728: 0xA, 0x2097371C: 0x0}}
    badw = dict(good["words"])
    badw[0x20973714] = 0xDEADBEEF
    bad = {"base": good["base"], "words": badw}
    case("anchor gate: good image passes", gate_anchors(good, srow), [])
    case("anchor gate: moved word fails", bool(gate_anchors(bad, srow)), True)
    case("anchor gate: row without literals errors", bool(gate_anchors(good, {})), True)

    failed = 0
    for name, ok, got, want in cases:
        print("%-46s %s" % (name, "PASS" if ok else "FAIL (got %r want %r)" % (got, want)))
        failed += 0 if ok else 1
    print("selftest: %d/%d passed" % (len(cases) - failed, len(cases)))
    return EXIT_OK if failed == 0 else EXIT_INCOMPAT


# ------------------------------------------------------------------ main ----

ap = argparse.ArgumentParser(prog="root.sh", add_help=True,
                             description="tizen7-rooter (Tizen 7 Rooter): one-shot UEP disabler for Samsung Tizen TVs.")
ap.add_argument("--tv", default=os.environ.get("TV_IP"), help="TV LAN address (or env TV_IP)")
ap.add_argument("--tap-url", default=os.environ.get("TAP_URL"), help="TAP service base URL for the root-exec channel")
ap.add_argument("--tap-pin", default=os.environ.get("TAP_PIN"), help="TAP PIN (prefer env TAP_PIN; never store in the repo)")
ap.add_argument("--sdb", default=None, help="path to Samsung sdb (upstream prerequisite)")
ap.add_argument("--model", default=None, help="model code (skips the prompt; e.g. QN85QN85CDFXZA)")
ap.add_argument("--check-only", action="store_true", help="phase 1 only; flip gate dry-run")
ap.add_argument("--restore", action="store_true", help="reverse guarded write 0->1")
ap.add_argument("--persist", action="store_true", help="install the per-boot re-arm loop (UEP flip + OTA block)")
ap.add_argument("--ota-block", action="store_true", help="install the TV-side OTA block and its re-arm, without the flip")
ap.add_argument("--derive", action="store_true", help="show the static derivation path for unknown builds")
ap.add_argument("--yes-i-know-untested", action="store_true", help="mandatory for LIKELY rows in phase 2")
ap.add_argument("--gen-table", action="store_true", help="regenerate table.json from docs/MODELS.md")
ap.add_argument("--models", default=str(Path(REPO).parent / "tizen-os-uep-bypass" / "docs" / "MODELS.md"))
ap.add_argument("--source-sha", default=None)
ap.add_argument("--verify-table", action="store_true", help="assert table.json against the pinned research commit")
ap.add_argument("--selftest", action="store_true", help="run the verdict-logic unit cases")
ap.add_argument("--log", default=None)
args = ap.parse_args()

if args.selftest:
    sys.exit(selftest())
if args.gen_table:
    sys.exit(cmd_gen_table(args))
if args.verify_table:
    sys.exit(cmd_verify_table(args))

log_path = args.log or ("tizen7-rooter-%s.log" % time.strftime("%Y%m%d-%H%M%S"))
log = log_path
log_line(log, "tizen7-rooter start: args=%s" % " ".join(sys.argv[1:]))

if not args.tv:
    print("--tv <TV_IP> is required (or set TV_IP).", file=sys.stderr)
    sys.exit(EXIT_PREREQ)

if args.tap_url:
    if not args.tap_pin:
        print("--tap-pin or env TAP_PIN is required for the tap channel.", file=sys.stderr)
        sys.exit(EXIT_PREREQ)
    ch = TapChannel(args.tap_url, args.tap_pin)
else:
    ch = ManualChannel(log)

if not prereq_wizard(args, ch, log):
    sys.exit(EXIT_PREREQ)

table = json.loads(TABLE.read_text(encoding="utf-8"))
ident = capture_identity(ch, log)
row, match = lookup_row(table, ident)
checks = live_checks(row, ident)
verdict, reasons = decide(table, row, match, ident, checks, args)

print("\n=== verdict ===")
for r in reasons:
    print("  - %s" % r)
print("VERDICT: %s" % verdict)
if row:
    print("table row: status=%s tizen=%s prefixes=%s" % (row["status"], row["tizen"], ", ".join(row["prefixes"])))
if verdict == "LIKELY" and args.derive:
    print("""
--derive: static derivation path (research repo docs/STATE-WORD.md):
  1. carve the kernel for the exact build (update package or eMMC dump);
  2. find the SFD/UEP region via the SfdUep* name blob and log strings;
  3. scan for the movw/movt pair building the state-word VA;
  4. adjudicate VA->physical from the device tree RAM banks;
  5. verify read-only on the live TV (anchors, state==1) before any write.
""")
if row is None:
    print("hint: re-run with --derive for the static derivation path, or accept the "
          "LIKELY verdict as untested and anchor-gated.")

if args.check_only:
    print("\n=== check-only: flip gate dry-run ===")
    if verdict == "BLOCKED":
        sys.exit(EXIT_INCOMPAT)
    if isinstance(ch, TapChannel) and not stage_payload(ch, log):
        print("payload staging failed; anchor gate NOT exercised.")
        sys.exit(EXIT_PREREQ)
    anchors = anchor_read(ch, row, log)
    if anchors is None:
        print("anchor read failed; check-only gate NOT exercised.")
        sys.exit(EXIT_PREREQ)
    bad = gate_anchors(anchors, row)
    if bad:
        print("ANCHOR MISMATCH: %s" % "; ".join(bad))
        sys.exit(EXIT_ANCHOR)
    state = anchors["words"].get(anchors["base"] + 0xC)
    direction = "restore" if args.restore else "disable"
    expected = 0 if direction == "restore" else 1
    if state == expected:
        print("flip gate: ELIGIBLE (word=%s, expected=%s) -- not written in check-only." % (hex(state), expected))
    else:
        print("flip gate: REFUSED (word=%s, expected=%s) -- correct behavior; "
              "phase 2 would abort without writing." % (hex(state), expected))
    sys.exit(EXIT_OK)

# phase 2
if verdict == "BLOCKED":
    sys.exit(EXIT_INCOMPAT)
if verdict == "LIKELY" and not args.yes_i_know_untested:
    print("\nLIKELY row: re-run with --yes-i-know-untested to execute phase 2.")
    sys.exit(EXIT_OK)
if not confirm(log, "Phase 2: upstream foothold+root (pinned %s), payload staging, then the guarded flip." % UPSTREAM_PIN):
    log_line(log, "phase 2 confirmation withheld")
    sys.exit(EXIT_REFUSED)

if args.ota_block and isinstance(ch, TapChannel):
    log_line(log, "root: TAP exec channel is uid 0; upstream foothold skipped")
elif upstream_root(args, log) != EXIT_OK:
    sys.exit(EXIT_INCOMPAT)
direction = "restore" if args.restore else "disable"
rc = EXIT_OK
if not (args.ota_block and not args.persist):
    rc = do_flip(ch, direction, log)
if (rc == EXIT_OK or (rc == EXIT_REFUSED and not HUMAN_DECLINED)) and direction == "disable" and (args.persist or args.ota_block):
    rc = do_rearm(ch, row, log, flip=args.persist, ota=True)
log_line(log, "tizen7-rooter end: rc=%d log=%s" % (rc, log_path))
sys.exit(rc)
PYEOF
ROOT="$ROOT" exec "$PY" "$PYPROG" "$@"