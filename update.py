#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""update.py -- one-key repo update: pull the public line from origin,
preserve everything local, touch nothing you did not ask to touch.

THE PROMISE (owner order, v1.1.0): a friend who cloned this repo can
run one command (double-click !-update.bat, or ./update.sh) and walk
away with the current public code and their local settings EXACTLY as
they left them. That promise rests on two laws, and this tool exists to
PROVE THE FIRST BEFORE IT MOVES A BYTE:

  1. git law -- a fast-forward never touches untracked files, and every
     local setting of this product (router.json, the keyrings, logs,
     monitor.json) is untracked BY DESIGN: .gitignore ships that design.
  2. this tool's law -- fail closed at every state it did not predict.
     Dirty tracked files, diverged history, a detached HEAD, a branch
     that tracks something other than origin, an unreachable origin, or
     a merge that would step on an untracked file all ABORT with a
     "NOTHING WAS CHANGED" line and a nonzero exit. The tool never
     stashes, never merges for you, never pushes, never kills or
     restarts a running router -- loading new code is a restart, and a
     restart is the operator's decision, never a script's.

EXIT CODES ARE LAW (locked by the suite, S35):
  0  updated, or already up to date
  1  refused -- this repo state needs a human; nothing was changed
  2  environment -- git missing, not this repository, origin unreachable

Stdlib only, floor 3.8; ASCII output (the console-codepage doctrine,
run_all_tests FAIL-SAFE); every git verb runs "git -C REPO" so this
tool neither depends on nor changes your working directory, and the
repository it updates is the one this file sits in -- not whatever
folder you happened to launch it from.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

# Anchored at LOAD time, never __file__ late: <=3.8 keeps __file__
# relative (bpo-20443), and the loader's cwd is nobody's promise. The
# suite's own _SELF lesson (DV-fix25), applied to the product.
HERE = os.path.dirname(os.path.abspath(__file__))

# The one remote this tool ever talks to, and the only question it asks
# of the network. Credential-bearing URLs get a caution (secrets do not
# belong in .git/config), never a silent pass or a surprise pull-back.
_REFUSE = "NOTHING WAS CHANGED."


def say(line):
    print(line)
    sys.stdout.flush()


# After a bounded verb's kill, how long to wait for its pipes to close
# before abandoning them (C-R1, council reproduction of L1b-OBS-2: a
# transport tree that INHERITS the pipes -- a GIT_SSH_COMMAND wrapper
# .bat, the everyday Windows proxy-chain shape -- holds them past the
# kill, and an ungraced wait lets a stranger's lifetime set this
# tool's wall time. 5 s covers every well-behaved child; an inheritor
# never gets more.)
_KILL_GRACE = 5


def _git(*args, **kw):
    """Every git verb, anchored at HERE, bounded, decoded no matter what
    the console codepage is doing -- a verdict must arrive readable.

    L1b-P2-1 (the wedge): a fetch that neither answers nor fails inside
    its bound (black-holing proxy, wedged ssh, waiting credential helper
    -- all friend-reachable) used to propagate TimeoutExpired as a
    Python traceback with exit 1 -- breaking the tool's own printed
    exit law in the one output shape it promises never to produce. The
    bound now SYNTHESIZES a failed result, so every caller's existing
    named branch speaks: the wedge becomes "could not reach origin",
    NOTHING WAS CHANGED, and the law's own exit code. A timeout is an
    environment event; environment events get environment sentences.

    C-R1 (the bound bounds WALL TIME, not just the kill): killing git
    does not close pipes its transport tree inherited, and on Windows
    a killed child's pipes keep communicate() waiting -- measured past
    240 s with a 300-s wrapper transport. So after the kill the pipes
    get _KILL_GRACE seconds, and then the tool walks away: partial
    output salvaged, the synthesized verdict stands. C-R2 fixed what
    "walks away" means: the pipe ends are left OPEN on purpose -- the
    pre-fix cleanup CLOSED them, and that close was itself the wedge,
    visible only to an in-process stack capture in the real-terminal
    context (every sandbox context released the handle and hid it;
    the abandon-path comment carries the mechanism). The orphan may
    still outlive the call (L1b-OBS-2, inherent to Windows process
    trees) -- the bound protects the user from waiting, not the
    machine from every orphan; nobody should "fix" the wedge by
    trusting the kill, and nobody should "tidy" it by closing our
    ends."""
    cmd = ["git", "-C", HERE] + [str(a) for a in args]
    to = kw.get("timeout", 120)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace")
    try:
        out, err = proc.communicate(timeout=to)
        return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            out, err = proc.communicate(timeout=_KILL_GRACE)
        except subprocess.TimeoutExpired as late:
            out, err = late.stdout, late.stderr
            # The abandoned pipes are LEFT OPEN ON PURPOSE -- closing
            # our ends here was itself the wedge (C-R2): with an
            # orphan holding the far end, the abandoned reader thread
            # still has a synchronous read pending on the handle, and
            # Windows does not complete CloseHandle until that read
            # does. An in-process stack capture -- the only instrument
            # that could see it, because every sandbox context
            # released the handle and hid it -- caught main blocked at
            # exactly the pre-fix close line, forever, past a 223 s
            # watchdog: the "cleanup" gave a stranger's lifetime
            # command of this tool's wall time, the precise thing the
            # whole bound exists to prevent. Two handles die with this
            # process moments later, and process teardown releases
            # them without waiting on anyone. The poll() reaps the
            # killed child so the interpreter's GC stays silent (a
            # Popen GC'd with returncode None prints a ResourceWarning
            # onto the user's stderr); it waits on the process handle
            # only -- kernel-bounded, orphan-proof. S35/X bans these
            # close shapes in this file's source; S35/U1 grades this
            # path's behavior. Nobody should add the "tidy" close
            # back.
            proc.poll()
        salvaged = (late_text(err))
        tail = ("git %s timed out after %s s (the call was killed; "
                "the repo was not touched by this tool)" % (args[0], to))
        return subprocess.CompletedProcess(
            cmd, 124, late_text(out),
            (salvaged + "\n" + tail) if salvaged else tail)


def late_text(value):
    """What the abandoned read salvaged, in text -- a text-mode
    TimeoutExpired carries str-or-None fragments; None is empty."""
    return value if isinstance(value, str) else ""


def _version_at(ref):
    """The router's version at a given ref, read from git's OWN object
    store (`git show ref:path`) -- content, not a working-file write."""
    r = _git("show", "%s:router/router.py" % ref)
    if r.returncode != 0:
        return None
    mm = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']',
                   r.stdout, re.MULTILINE)
    return mm.group(1) if mm else None


def main():
    # ---- environment: without git there is nothing to reason about ----
    try:
        # C-R2 scope: the LAST pipe-capturing call in this file rides
        # the same bounded capturer as every other verb. git --version
        # spawns no transport tree today -- but "today" is not a law,
        # and a rule enumerated door by door is a law the next door
        # forgets (DV-fix27's own words); subprocess.run's timeout
        # path also carries an UNBOUNDED communicate after its kill,
        # which this file has no reason to keep trusting. _git's
        # failure shapes are identical here: a missing git raises
        # FileNotFoundError straight through to this same except.
        g = _git("--version", timeout=30)
    except OSError:
        say("git is not installed or not on PATH -- this update needs git.")
        say(_REFUSE)
        return 2
    if g.returncode != 0:
        say("git answered the version question with an error -- refusing to "
            "build on a git that is not itself.")
        say(_REFUSE)
        return 2

    # ---- this folder is the repository: not a subfolder of one, not a
    # folder that merely happens to sit inside someone's repo ----
    top = _git("rev-parse", "--show-toplevel")
    if top.returncode != 0:
        say("%s is not inside a git work tree -- clone the repo first "
            "(git clone), then run this tool inside the clone." % HERE)
        say(_REFUSE)
        return 2
    # L1b-P3-1: REALPATH both sides, not abspath -- git's --show-toplevel
    # resolves junctions/symlinks while abspath keeps the linked spelling,
    # and a friend whose projects folder is a junction (Known-Folder
    # redirect, migrated-drive shim -- a common Windows layout) got a
    # fail-closed refusal naming a path they never typed.
    if os.path.normcase(os.path.realpath(top.stdout.strip())) != \
            os.path.normcase(os.path.realpath(HERE)):
        say("this script does not sit at the TOP of the repository it is "
            "in (%s) -- an update belongs at the top, where this file "
            "ships. Not running it from here." % top.stdout.strip())
        say(_REFUSE)
        return 2

    url = _git("remote", "get-url", "origin")
    remote_url = url.stdout.strip()
    if url.returncode != 0 or not remote_url:
        say("this clone has no 'origin' remote -- there is no far end this "
            "tool could honestly call THE public line. Add one "
            "(git remote add origin <url>) or re-clone.")
        say(_REFUSE)
        return 1
    say("-- updating this repo from origin: %s" % remote_url)
    if re.search(r"://[^/@]*@", remote_url):
        say("   caution: that URL embeds credentials -- a git credential "
            "helper gives the same access without the secret sitting in "
            ".git/config.")

    # ---- branch shape: refuse to move a HEAD that is not a branch ----
    br = _git("symbolic-ref", "--short", "-q", "HEAD")
    if br.returncode != 0:
        say("HEAD is detached -- you are browsing history, not sitting on "
            "a branch. Check out a branch first (git switch main); this "
            "tool will not move a detached HEAD.")
        say(_REFUSE)
        return 1
    branch = br.stdout.strip()

    up = _git("rev-parse", "--abbrev-ref", "-q", "@{upstream}")
    expect = "origin/" + branch
    if up.returncode != 0 or up.stdout.strip() != expect:
        # L1b-P4-1: git answers a branch with NO upstream by echoing the
        # literal argument "@{upstream}" on stdout (rc 128). A sentence
        # whose job is to NAME what the branch tracks must not recite
        # git's error echo as if it were a ref -- name it only when the
        # lookup succeeded; "nothing" is the honest name for no upstream.
        say("branch '%s' does not track '%s' (it tracks: %s) -- refusing "
            "to guess which far end you mean."
            % (branch, expect,
               (up.stdout.strip() if up.returncode == 0 else "")
               or "nothing"))
        say(_REFUSE)
        return 1

    # ---- the user's uncommitted work outranks everything: untracked and
    # ignored files are git-untouchable and stay; EDITED TRACKED files are
    # the user's decision, and this tool never makes it (no stash, no
    # overwrite, no "ours/theirs"). ----
    st = _git("status", "--porcelain")
    if st.returncode != 0:
        say("git could not read the working tree state -- refusing to "
            "update a repo git itself cannot see.")
        say(_REFUSE)
        return 2
    dirty = [ln[3:] for ln in st.stdout.splitlines()
             if ln.strip() and not ln.startswith("??")]
    if dirty:
        say("You have edited tracked files. An update could collide with "
            "your work, and this tool never stashes, merges, or "
            "overwrites edits on your behalf:")
        for p in dirty[:20]:
            say("   " + p)
        if len(dirty) > 20:
            say("   ... and %d more (run: git status)" % (len(dirty) - 20))
        say("Commit them (git add + git commit) or undo them (git restore "
            "<file>) -- your work, your call, always.")
        say(_REFUSE)
        return 1

    old = _git("rev-parse", "HEAD").stdout.strip()

    # ---- the network question, asked exactly once ----
    f = _git("fetch", "origin", branch, timeout=180)
    if f.returncode != 0:
        say("could not reach origin to fetch '%s' -- offline? firewall? "
            "the far end gone? No update was applied."
            % branch)
        for ln in (f.stderr or "").splitlines()[-4:]:
            say("   git: " + ln)
        say(_REFUSE)
        return 2

    lr = _git("rev-list", "--left-right", "--count",
              "HEAD...origin/" + branch)
    try:
        ahead, behind = (int(x) for x in lr.stdout.split())
    except ValueError:
        say("git answered the compare question in a shape this tool "
            "cannot read -- refusing to act on an unreadable verdict.")
        say(_REFUSE)
        return 2

    if behind == 0:
        say("You are already up to date with %s." % expect)
        if ahead:
            say("(and %d local commit(s) ahead of it -- pushing is yours; "
                "this tool never pushes.)" % ahead)
        return 0
    if ahead:
        say("Both sides moved: you have %d local commit(s) AND %s has %d "
            "newer commit(s). That is a divergence, and resolving a "
            "divergence is a decision -- this tool fast-forwards only, so "
            "it merges nothing: 'git pull' here will ask git to do the "
            "merging under YOUR review." % (ahead, expect, behind))
        say(_REFUSE)
        return 1

    say("%d new commit(s) on %s -- fast-forwarding. Files you added or "
        "edited locally (router.json, the keyring, logs, monitor.json, "
        "anything you made) are never part of a fast-forward."
        % (behind, expect))
    m = _git("merge", "--ff-only", "refs/remotes/origin/" + branch)
    if m.returncode != 0:
        for ln in ((m.stdout or "") + "\n" + (m.stderr or "")).splitlines()[-8:]:
            say("   git: " + ln)
        # The promise word is NOTHING WAS CHANGED -- so verify the promise
        # before making it: --ff-only normally refuses BEFORE writing, but
        # a tool that prints verdicts checks its own verdict (DV-R26).
        st2 = _git("status", "--porcelain")
        if any(ln.strip() and not ln.startswith("??")
               for ln in st2.stdout.splitlines()):
            say("git stopped mid-way -- run 'git status' in this folder "
                "and follow git's own words before updating again.")
        else:
            say(_REFUSE)
        return 1

    new = _git("rev-parse", "HEAD").stdout.strip()
    oldv, newv = _version_at(old), _version_at(new)
    if oldv and newv:
        say("-- updated: v %s -> v %s" % (oldv, newv))
    else:
        say("-- updated: %s -> %s" % (old[:8], new[:8]))
    files = [ln for ln in _git("diff", "--name-only",
                               old + ".." + new).stdout.splitlines()
             if ln.strip()]
    say("%d file(s) changed in this fast-forward." % len(files))
    say("Your local settings are untouched: they are untracked by design, "
        "and a fast-forward never touches untracked files.")
    say("To load the new code, restart the router yourself -- stop it "
        "first, then start it the usual way. This tool never stops or "
        "restarts anything: new code on disk is safe to sit un-loaded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
