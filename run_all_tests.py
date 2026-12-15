#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""run_all_tests.py -- the one command that answers "is the whole thing OK?".

Order matters: the gate SELFTEST first (a gate without teeth certifies
nothing -- M2-A/P1-1) and beside it the runner's own selftest (0a2,
DV-R31/G: a runner that cannot surface the reason behind its own red lines
certifies nothing either), then the packaging red lines (they decide whether
this repo may be pushed at all), then each package's own suite. Ports:
smoke_test.py binds only fixed loopback ports in 9120-9199 (9298 is an
in-process config value, never bound); tests_rmon.py stays inside loopback
canary ports 9311-9318 (plus port-0 ephemerals; self-cleaning, never the
smoke band) and is layout-free
-- a plain copy of monitor/ alone must go green
(M2-B/P2-1 fixed the one test that leaned on the monorepo's ../router).

FAIL-SAFE DOCTRINE (M2-A/P1-3, triggered once on this very machine's
cp950 console): a red check must never eat the dashboard. Every print
here goes through errors="replace", and every child runs with
PYTHONIOENCODING=utf-8:replace, so a CJK detail printed by a failing
check arrives as mojibake instead of a UnicodeEncodeError that kills
the runner BEFORE the second suite starts and swallows the verdict.

RED-LINE FLOORS (merge verdict, red-team F4): the suites grow, they do not
shrink -- a check that silently vanished because a path moved or a file was
"tidied" is worse than a red test, because green lies. A missing suite file,
a parse failure, or a count below the floor FAILS this runner. When a check
is deliberately retired, lower the floor IN THE SAME COMMIT and say why.

Current floors: router smoke >= 210 (204 added the open-source named-error
lock for a missing --config, 205 the sibling lock for an unreadable one,
206-208 the fail-closed pair refusing an empty listen plus the never-echo
lock for malformed inline keys, 209-210 the same BY-TYPE door for a
non-string listen -- pre-1.2.18 solo-review rounds 1-2),
rmon tests >= 204 (watchdog R2 fix-batch era + the IO-encoding hygiene
guard -- the first real-CI-red batch, cp1252 lesson).
The root-entry check (0c) is not a suite: it guards the owner's double-click.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

try:                     # M2-A/P1-3: this runner speaks on ANSI codepages too;
    sys.stdout.reconfigure(errors="replace")   # a verdict must print even when
    sys.stderr.reconfigure(errors="replace")   # the details cannot encode
except Exception:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable or "python"
MIN_SMOKE = 210     # router v1.2.17 era: 198 + five R6 regressions
                    # + open-source L2: a missing --config must die by name
                    # + open-source L2 round-2: so must an unreadable one
                    # + pre-1.2.18 round-1: empty listen refused by name in
                    #   probe and strict (it bound 0.0.0.0 behind a guard that
                    #   trusts Host: localhost), and a malformed inline key
                    #   never echoes its value -- type name only
                    # + pre-1.2.18 round-2: a non-string listen is refused BY
                    #   TYPE pre-bind (int 0 re-opened the guard-collapse
                    #   fail-open on glibc; null/false died in a traceback
                    #   after a lying "listening" INFO)
MIN_RMON = 204      # rmon v0.2.0 era: 96 + frame engine 8 + live frame flow 7
                    # + NO_COLOR 1 + round-1 L2 locks 5 (self-heal ESC[J, shrink
                    # clamp, VT-arbiter x2, 2J cadence; clip mid-cut rides an old test)
                    # + round-2 L2 locks 4 (EL-per-row, LF structure, no-2J-in-frame,
                    # exit-ritual CRLF)
                    # + watchdog knife-0 11 (port-owner oracle 3 states, cfg/clock
                    # injection, atomic write_pid+target, do_stop dead-branch keep/
                    # clear, remote gate, three-factor record)
                    # + watchdog knife-1 11 (two-stage trigger, streak union algebra,
                    # sleep-gate freeze, 4-condition AND, cooldown table + fuse at 4,
                    # already-alive no-burn, stable 10-min reset, disable-once,
                    # footer priority order)
                    # + watchdog knife-2 14 (watch tag/paths, byte0 NBLCK lock +
                    # meta offset 1024 + AST order + unlock-at-origin, per-tick
                    # retry, disable releases lock, halt asymmetry both ways,
                    # construction gates incl. NO_WATCH, arm line once zero-stdout,
                    # log never stdout, os.replace rotation, blocked rotation
                    # degrades-not-disables + self-heal, tally mapping never
                    # assume_yes, adopted counts and stabilizes)
                    # + watchdog knife-3 9 (do_live(watch=None) byte-identical both
                    # paths, watched footer locked frame+append, Dead.kind feeds
                    # watch, state sequence, q cancels pending, hook exception
                    # exits watch honestly, 80-col footer width table, single-hook
                    # duck surface AST lock)
                    # + watchdog knife-4 7 (go feeds make_watch into do_live,
                    # non-tty never arms, zero assume_yes callers in production
                    # sources; canaries: crash full chain with real spawn +
                    # kernel-owner stamping + do_stop cleanup, squat/alive never
                    # trigger via real panel signals, two-process NBLCK mutual
                    # exclusion + handoff)
                    # + watchdog L2-A fix batch 10 (lock released on every panel
                    # exit incl. [G] re-entry, disabled window never reacquires,
                    # owner-oracle query-failure = conservative fail, restart
                    # events land in watchdog.log, lock meta padded (ghost-pid),
                    # stable reset requires continuous alive, failed spawn keeps
                    # streak, disable footer snapshot + exception diag to log,
                    # [K] warns when halt-intent write fails)
                    # + watchdog L2-B teeth 10 (one lock per WD-B mutation that
                    # survived: disable idempotent, kept keeps halt, already
                    # clears halt, trigger-point loopback second gate, cooldown
                    # note ceils never says 0s, watchdog.log logs note CHANGES
                    # only, image factor of the three-factor kill, make_watch
                    # construction failure abstains with a voice, real halt file
                    # reaches HostWatch; later-tick hook exception restores the
                    # unwatched footer -- M23's mutant dies on tick 3 only)
                    # + watchdog R2 fix batch 10 (round-2 L2 solo review closed
                    # inline, red-first: slow spawn block re-anchors the sleep
                    # gate so "streak survives, re-arms after cooldown" holds on
                    # real timing, router.log held by another program degrades
                    # the child to DEVNULL instead of disabling the watch, a
                    # blocked watchdog.log backlogs <=64 lines and backfills
                    # with a 延補: prefix on recovery, cooldown table walked to
                    # the exact second, decode hard-resets both the vote and the
                    # stable legs, HostWatch->Watch wiring identity, already
                    # clears the streak but not the counts, sleep-gate boundary
                    # formula, restart + disable diagnostics reach stderr AND log)
                    # + CI/cp1252 batch 1: AST guard that text-mode write opens
                    # carrying non-ASCII literals must declare encoding= (the
                    # stdout side was already fail-safed below; file encoding was
                    # the half the console-codepage blind spot left open)

# Children of this runner always emit UTF-8 (errors replaced), whatever the
# console's codepage is -- see FAIL-SAFE DOCTRINE above.
ENV = os.environ.copy()
ENV["PYTHONIOENCODING"] = "utf-8:replace"

FAILS = []


def _stdlib_era(exe):
    # DV-R26 law: a version NUMBER proves nothing about parse behavior -- CI
    # ran "3.13.17" twice before anyone read what that number DOES, and run
    # #17's era reds died unseen because of it. Stamp the interpreter from its
    # OWN parse_request source: the one era evidence that cannot rot
    # (bisect CONTENT, trust the SHIP).
    try:
        q = subprocess.run(
            [exe, "-c", "import inspect,http.server;"
                        "print('gh-70765-skip' if 'is_http_0_9' in inspect.getsource"
                        "(http.server.BaseHTTPRequestHandler.parse_request)"
                        "else 'pre-gh-70765')"],
            capture_output=True, text=True, timeout=20)
        s = q.stdout.strip()
        return s if s in ("gh-70765-skip", "pre-gh-70765") else "?unreadable"
    except Exception:
        return "?unreadable"


def _red_evidence(lines):
    """DV-R31/G: a red whose reason is hidden certifies nothing -- the DV-R26
    "print every red line" lesson, finished. unittest prints the WHY *under*
    the header::

        FAIL: test_x (cls.test_x)
        ----------------------------------------------------------------------
        Traceback (most recent call last): ...
        AssertionError: <reason>

    The old extraction stopped at the "FAIL: " line and silently dropped every
    AssertionError (sealed accusation, this round: against CI run #21's real
    output it surfaced 5/5 headers and 0/6 assertion lines). Rule: each
    unittest "FAIL: " header travels with the evidence block under it, up to
    the next header, the verdict footer, or a ===== block start (12-line cap
    per block, and the cap speaks). smoke-style "FAILED: label -- detail"
    lines carry their reason in-line and travel alone.
    """
    out = []
    i, n = 0, len(lines)
    while i < n:
        s = lines[i].strip()
        if s.startswith("FAIL: ") or s.startswith("ERROR: "):
            out.append(s[:200])
            j, got = i + 1, 0
            while j < n:
                t = lines[j].strip()
                if (t.startswith("FAIL: ") or t.startswith("ERROR:")
                        or t.startswith("FAILED") or t.startswith("Ran ")
                        or t == "OK" or t[:4] == "===="):
                    break
                if t and t[:4] != "----":
                    got += 1
                    if got <= 12:
                        out.append(t[:200])
                j += 1
            if got > 12:
                out.append("(evidence block capped at 12 lines; %d more)" % (got - 12))
            i = j
        elif s.startswith("FAILED:"):
            out.append(s[:200])
            i += 1
        else:
            i += 1
    return out


def selftest():
    """Teeth for the teeth (same doctrine as audit_package --selftest): the
    extraction above must surface NAME + REASON, proven by running a real
    synthetic unittest child (zero ports, one temp dir, cleaned up)."""
    import shutil
    import tempfile
    tmp = tempfile.mkdtemp(prefix="r31g-selftest-")
    try:
        with open(os.path.join(tmp, "synth_test.py"), "w", encoding="utf-8") as fh:
            fh.write(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_marker(self):\n"
                "        self.assertNotIn('750', 'panel 750 line',"
                " 'R31G-MUST-SURFACE')\n"
                "    def test_error_marker(self):\n"
                "        raise ValueError('R31G-THIRD')\n"
                "if __name__ == '__main__':\n"
                "    unittest.main()\n")
        r = subprocess.run([PY, "-I", "synth_test.py"], cwd=tmp,
                           capture_output=True, env=ENV)
        out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
        if r.returncode == 0:
            print("run_all_tests --selftest: RED -- the synthetic failing "
                  "test PASSED; the harness lies about lying")
            return 1
        joined = "\n".join(_red_evidence(out.splitlines()))
        bad = []
        if "FAIL: test_marker" not in joined:
            bad.append("red test name not surfaced")
        if "R31G-MUST-SURFACE" not in joined:
            bad.append("assertion REASON not surfaced (the G defect)")
        if "ERROR: test_error_marker" not in joined:
            bad.append("errored test name not surfaced")
        if "R31G-THIRD" not in joined:
            bad.append("ERROR block (a crash, not an assert) not surfaced")
        if "R31G-SECOND" not in "\n".join(
                _red_evidence(["chatter", "FAILED: S99/x -- detail R31G-SECOND",
                               "PASS tail"])):
            bad.append("FAILED: in-line detail lost")
        if _red_evidence(["a FAILed chatter line", "nothing red here"]):
            bad.append("chatter treated as red")
        if bad:
            print("run_all_tests --selftest: RED (%s)" % "; ".join(bad))
            return 1
        print("run_all_tests --selftest: ALL GREEN (reds keep name AND reason)")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_suite(name, argv, cwd, pattern, floor, floor_word):
    path = os.path.join(cwd, argv[1])
    if not os.path.isfile(path):
        FAILS.append("%s: SUITE FILE MISSING: %s" % (name, path))
        print("  FAIL  %s -- suite file is gone (%s)" % (name, path))
        return
    print("-- %s: %s [stdlib era: %s]"
          % (name, " ".join(argv), _stdlib_era(argv[0])))
    sys.stdout.flush()   # child writes the fd directly; flush first or the
    r = subprocess.run(argv, cwd=cwd, capture_output=True, env=ENV)   # header lands after its output
    out = r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")
    ms = re.findall(pattern, out)   # LAST match counts: an earlier suite
    if not ms:                      # chatter must not masquerade as a result
        FAILS.append("%s: could not parse a result line (suite crashed? renamed?)" % name)
        print("  FAIL  %s -- no parsable result; tail:" % name)
        print("\n".join(out.splitlines()[-12:]))
        return
    last = ms[-1]
    n = int(last[0] if isinstance(last, tuple) else last)
    lines = out.splitlines()
    # R2A/P3-5: the PASS tail must be the verdict line the gate PARSED, not the
    # suite's literal last line -- rmon's last line is a bare "OK", which proves
    # nothing about which count passed the floor. The verdict line is printed
    # primary; a different literal last line is shown alongside, secondary.
    verdict = ""
    for ln in lines:
        if re.search(pattern, ln):
            verdict = ln
    tail = next((ln for ln in reversed(lines) if ln.strip()), "")   # old strip() semantics
    if r.returncode != 0:
        # The old FAIL tail printed the literal last line of stdout+stderr --
        # for smoke that is ALWAYS a benign _vsm refusal line while the real
        # evidence (the "FAILED: label -- detail" lines on stdout) stayed
        # captured and invisible: a red whose name is hidden certifies nothing
        # (same doctrine as R2A/P3-5, now applied to the FAIL path too).
        evi = [ln.strip() for ln in lines
               if ln.strip().startswith(("FAILED:", "FAIL: ", "ERROR: "))]
        why = "; ".join(e.split(":", 1)[1].strip()[:150] for e in evi[:8])
        FAILS.append("%s: exit %d (%s)" % (name, r.returncode, why or tail[:120]))
        print("  FAIL  %s -- exit %d (%d red line(s) surfaced)" % (name, r.returncode, len(evi)))
        # DV-R26 lesson, paid in full: run #17's era trio sat in THIS print's
        # trimmed tail -- 8 of 14 shown, and the hidden reds slept through a
        # fix round and an erratum. A count without names certifies nothing:
        # print every red line (64 cap, and the cap itself speaks).
        # DV-R31/G finished the lesson one layer down: NAMES without reasons
        # are the same lie -- printed lines are now _red_evidence, each
        # unittest FAIL header travelling with its AssertionError block.
        evidence = _red_evidence(lines)
        for e in evidence[:64]:
            print("        " + e)
        if len(evidence) > 64:
            print("        ... %d more evidence line(s) beyond the 64-line cap"
                  % (len(evidence) - 64))
        if not evi:
            print("        no FAILED/FAIL line parsed; tail:")
            print("\n".join(("        " + ln) for ln in lines[-12:]))
        return
    if n < floor:
        FAILS.append("%s: RED LINE -- %d %s < floor %d (a suite silently shrank)"
                     % (name, n, floor_word, floor))
        print("  FAIL  %s -- %d %s, floor is %d" % (name, n, floor_word, floor))
        return
    print("  PASS  %s -- %d %s (floor %d)" % (name, n, floor_word, floor))
    # D-P2-4 completion (L2-B/P2-6) + R2A/P3-5: skipped tests still count in
    # "Ran N", so a floor-passing PASS can hide a suite that silently stopped
    # running. The PASS shows the parsed verdict line, plus the literal last
    # line when it differs, and a skip count gets its own loud line -- green
    # must not mean "everything ran".
    if verdict:
        print("        verdict: %s" % verdict.strip()[:160])
    if tail.strip() and tail.strip() != verdict.strip():
        print("        last line: %s" % tail.strip()[:160])
    if "skipped" in (verdict + "\n" + tail).lower():
        print("        !!  %s: SKIPPED tests inside a PASS -- a suite silently "
              "not running is worse than a red one; read the tail above" % name)


def check_root_entry():
    """Root unified entry (v0.2.0, owner-mandated): the repo-root !-start.bat
    must exist, be pure ASCII + CRLF, and delegate to monitor's launch.py go.
    The check lives HERE, not in tests_rmon -- a pure monitor/ copy cannot see
    the root, and a layout-dependent test would break that red line (M2-B/P2-1)."""
    path = os.path.join(HERE, "!-start.bat")
    if not os.path.isfile(path):
        FAILS.append("root entry: !-start.bat is missing from the repo root")
        print("  FAIL  root entry -- !-start.bat missing")
        return
    with open(path, "rb") as fh:
        raw = fh.read()
    problems = []
    if any(b > 127 for b in raw):
        problems.append("non-ASCII bytes (cp950 cmd parsing hazard, R1-A/F4)")
    if b"\n" in raw.replace(b"\r\n", b""):
        problems.append("bare LF line endings (cmd needs CRLF)")
    if b"\r\n" not in raw:
        problems.append("no CRLF line endings at all")
    text = raw.decode("ascii", "replace")
    # Delegation must be a line cmd really EXECUTES (round-1/A-P3-1 + round-2/A2-P3-2:
    # @-prefixed remarks, echo-printed fakes, monitor-word-only-in-rem, and a bare
    # "launch.py go" without an interpreter ALL satisfied the earlier checks). Rules:
    # a leading '@' (echo-mute) is stripped before anything is decided; '::'/'rem '
    # never count; 'echo' prints, it never delegates; the delegate line must invoke a
    # real interpreter (python/py) on launch.py go; the monitor/ anchor must sit on an
    # executable line too (cd/pushd), decoration does not anchor the double-click.
    interp = re.compile(r"(?:^|[\s(<])(?:python(?:\.exe)?|py)(?:[\s)>]|$)")
    executable = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("@"):
            s = s[1:].strip()          # '@' only mutes echo; the rest really runs
        low = s.lower()
        if not s or low.startswith("::") or low.startswith("rem ") or low.startswith("echo"):
            continue
        executable.append(low)
    if not any("launch.py go" in s and interp.search(s) for s in executable):
        problems.append("no executable line invokes an interpreter on launch.py go"
                        " (rem/echo/@rem fakes do not count)")
    if not any("monitor" in s for s in executable):
        problems.append("no executable line anchors into the monitor/ folder")
    if problems:
        FAILS.append("root entry: " + "; ".join(problems))
        print("  FAIL  root entry -- " + "; ".join(problems))
        return
    print("  PASS  root entry -- exists, pure ASCII, CRLF, an executable line runs"
          " an interpreter on monitor launch.py go")


def main():
    if "--selftest" in sys.argv[1:]:
        return selftest()
    print("== 0a. gate selftest (does the audit still have teeth?) ==")
    sys.stdout.flush()
    r = subprocess.run([PY, os.path.join(HERE, "audit_package.py"), "--selftest"],
                       cwd=HERE, env=ENV)
    if r.returncode != 0:
        FAILS.append("audit_package --selftest failed -- a blind gate certifies "
                     "nothing; fix the patterns before trusting any push")
    print("")
    print("== 0a2. runner selftest (do our reds keep their reasons?) ==")
    sys.stdout.flush()
    r = subprocess.run([PY, os.path.join(HERE, "run_all_tests.py"), "--selftest"],
                       cwd=HERE, env=ENV)
    if r.returncode != 0:
        FAILS.append("run_all_tests --selftest failed -- the runner cannot name "
                     "the reason behind its own red lines; fix the extraction "
                     "before trusting any verdict it prints")
    print("")
    print("== 0b. packaging gate ==")
    sys.stdout.flush()
    r = subprocess.run([PY, os.path.join(HERE, "audit_package.py")], cwd=HERE, env=ENV)
    if r.returncode != 0:
        FAILS.append("audit_package gate failed (see above) -- DO NOT PUSH")

    print("")
    print("== 0c. root entry (owner-facing double-click) ==")
    check_root_entry()

    print("")
    print("== 1. router package ==")
    run_suite("router smoke",
              [PY, "smoke_test.py"], os.path.join(HERE, "router"),
              r"(\d+) checks passed, (\d+) failed", MIN_SMOKE, "checks")
    # 'failed' must be zero -- returncode covers it (smoke exits 1 on any fail)

    print("")
    print("== 2. monitor package ==")
    run_suite("monitor tests",
              [PY, "tests_rmon.py"], os.path.join(HERE, "monitor"),
              r"Ran (\d+) tests", MIN_RMON, "tests")

    print("")
    if FAILS:
        for f in FAILS:
            print("FAILED: " + f)
        print("run_all_tests: RED (%d problem(s))" % len(FAILS))
        return 1
    print("run_all_tests: ALL GREEN (gate + both suites above their floors)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
