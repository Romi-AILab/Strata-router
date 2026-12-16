# Changelog

All versions are public releases of the Strata router. `DV-RNN` names an
internal review ROUND and `DV-fixNN` names the commit that lands that
round's harvest -- neither is ever a release version, and rehearsals of a
release never get a tag.

## v1.2.0 -- 2026-12-16

Five things a user can feel. The router now runs on macOS -- including a
Mac with no local compute, where every call goes out over ports to your
remote endpoints and the router splits them smartly from the first
request. Setup and running are ONE entry: a blank clone, answered in a
few questions, is a running router. When one endpoint dies, its lanes
move -- a conversation in flight is served by a live box, not a 502.
And the dashboard learned to tell measurement from guesswork: the only
tokens-per-second on screen that claims to be current, while a box
generates, is that box's own per-SECOND rate it reports about itself (a
per-request average never poses as current -- it survives only labeled as
an average), every
other number says plainly what it counts (forwarded bytes stay labeled
bytes), nothing stale is allowed to pose as current, and the panel was
redesigned so every line on it justifies its place; it also
stopped shrugging -- when the router can know, the panel says, and its
quantitative chart stays on screen -- which is what an
external judge (e.g. the `converged` review program reading `/stats`)
needs. No config migration: drop-in from v1.1.0.

- macOS, for real hardware. `start.command` (double-click) is the same
  one-key wizard as Windows' `!-start.bat`: first run asks, later runs
  go straight up. The launcher's process census is POSIX (ps-based),
  the wizard's URL validation refuses malformed shapes with an honest
  sentence and a re-ask instead of a traceback, and CI runs both suites
  on macOS runners on every push that clears the gate -- the legs that
  certify Apple silicon are executed, not promised. The first live runs
  of those legs (CI #21) came back red -- seven reds, six of them the
  test layer speaking a hidden Windows
  assumption (a creationflags assert fired off Windows, a canary child
  imported `msvcrt` before it could answer, a `ctypes.windll` reach on a
  kernel without one, a first-boot probe reading "connection refused" as
  a verdict instead of "not yet", a 20.44 s real chain inside a 20 s
  cap, a mocked subprocess blinding a ps-oracle's own eyes), the seventh
  exposed one structural seam asymmetry in the monitor's pid adapters,
  repaired at the seam with zero behavior change. The re-runs after those
  fixes (CI #22, then #23 on the fix itself) still left exactly one red,
  and the story turned out humbler than "a lying probe": the watchdog
  test's own lab stub -- a raw stdlib HTTP server -- stalled in the
  reverse-DNS lookup that the router itself already skips (bind-first
  doctrine: a boot may not hang on what the bind does not need), so it
  never reached the listening state within the boot's liveness window.
  The kernel probe answered "no listener" truthfully. The stub now takes
  the product's own bypass and reports its boot milestones. Absence is
  believed only after a bounded re-probe (three tries, 600 ms apart;
  still fail-closed -- a real empty port says empty, it just takes the
  probe a moment to be sure); the Windows oracle is a syscall and stays
  single-shot. The same law then caught a live specimen of its own:
  rehearsing these fixes on the local Linux box, the ps leg of the
  three-factor kill check -- the watchdog's oracle for a process's
  creation time and image name -- answered "absent" exactly once where
  re-runs came back clean; a green suite buys no immunity, so process
  facts now go through the same bounded re-probe (three tries, 300 ms
  apart) before the watchdog believes an absence and withholds a
  restart, and the never-kill-what-you-cannot-identify law is
  untouched. The first real run of the smoke suite on macOS -- it had
  never executed there -- spoke four more test-layer assumptions for
  what they are: an address bindable on Linux is the runner's gift, not
  POSIX's law (BSD loopback refuses it, now probed at run time and the
  refusal asserted by name), and a parked listener's close() behaves
  differently on XNU than on Linux (the lock now pins per kernel).
  The laws they guard did not move. The same runs exposed a tail
  runtime cap speaking Windows units on a runner whose front leg alone
  measured 20.44 s; caps now name their platform. With those fixed by
  platform, both full suites ran green on real POSIX hardware locally
  for the first time, on exactly this code -- and lab listeners now
  retire shutdown-before-close, the difference between a free port and
  one held hostage by a listener parked inside `accept()` until the
  process dies. Floor: Python 3.9+
  on macOS (no official 3.8 ever shipped for Apple silicon -- stated,
  not faked); Windows keeps its 3.8 floor, CI-tested.
- One entry does everything. Blank environment: the wizard asks for
  your endpoints (each probed before it is accepted), writes a complete
  key-free `router.json`, and starts the router; keys enter only through
  one door (`--set-key`, hidden typing, never echoed, never stored where
  the wizard looks). Aborting before the write changes no file; aborting
  after leaves a complete key-free config, never a half-written one.
- Endpoint death moves your lanes. Affinity is two-level (conversation
  scope + a lane from the stable prompt prefix, so one session's
  parallel subagents don't pile onto one box while a second idles); a
  lane whose home box went DOWN migrates to a live peer and stays
  sticky there -- no ping-pong back to a recovering box, no new lane
  queued behind a dead one, and even an operator pin to a dead box
  degrades to live placement instead of forcing an error. The last
  resort (every box cooling) forwards anyway and says so by name.
- Endpoint management without editing files by hand. The launcher menu
  gained `[A]`: add a named endpoint (same NAME/URL yardstick as the
  wizard, live probe before accepting, dead boxes need an explicit
  yes), delete one by name (never the last one), and open the key door
  for any listed id. Every write appends or removes exactly the named
  entry -- all other endpoints stay byte-identical (template copied,
  keys never touched: they enter only through `router.py --set-key`);
  a corrupt config is refused, never "repaired"; if the file changed
  under the tool mid-operation, the write is refused outright; EOF
  means not one byte was written. The tool never starts or stops the
  running router -- making changes live is your `[K]` then `[S]`.
- The dashboard re-earned its pixels. Every displayed datum now feeds a
  decision; the two internal telemetry rows (GPU %, box uptime) moved
  behind a visible `rmon.py live -v` door, with keep-out locks so the
  lean default panel stays lean. The tokens/sec question got the honest
  answer in two steps (rmon v0.5.0; re-anchored by DV-R29/F6 before this
  release landed): while a box generates, the only tok/s on screen
  claiming to be current is the per-SECOND rate the box reports about
  itself (`tok_s_now`, its
  `/metrics` instant rate relayed untouched); the box's own per-request
  average (`decode_tok_s` -- the measured speed of the LAST finished
  request) never poses as current and survives only labeled as an
  average. The relay's forwarded bytes
  are shown as what they are -- a PLAIN byte rate (`live_bytes_s`,
  per-chunk accounting, d/dt) -- and a busy box that reports no
  per-second rate right now does not shrug. A recent-enough sample
of that same per-second rate carries on WITH ITS AGE spoken
(`生成 40 tok/s(盒實測,取樣 4.0s前)`); past that, the row speaks the
stage it is in -- `生成中(本輪已跑 12.3s)`, the router's own clock on the
busy stretch -- one clock per box, stamped when it stops being empty and
reset only when it empties again; overlapping requests share the stretch --
with the finished-request average beside it only as
a named average (`上一單均值 N tok/s(盒實測)`). A headline that cannot
sum any per-second rate speaks its one measurement bare:
`生成中 轉發 2.9 KB/s`.
  The earlier live estimate
  (wire bytes ÷ 4, shown as tok/s) was retired by owner acceptance
  after production measured a ~61x overstatement on Claude-shaped SSE
  (panel 1603 vs box 26.2: every SSE event wraps 1-2 tokens in a
  100-250 B JSON envelope); the field name itself is banned by shape
  at the export surface so the caliber cannot walk back in by accident,
  and the byte-rate band lock proves the two channels measure different
  units. The router side pays nothing it does not need for that instant
  value: a busy box whose primary status endpoint already carries it
  costs zero extra probes; a busy box whose primary does not gets one
  best-effort probe of EACH status path not yet tried this tick (one
  that already answered -- 200, 404 or timeout -- is a closed case:
  re-probing the dead first path every busy tick was this hop's own
  second victim, and the hop now pays no more traffic than the
  full-concurrent model the round rejected -- the arity and no-reprobe
  locks pin the budget) -- each hop fills
  only the rate slot, can never fail a healthy box, and a refusal there
  reads as honest blindness, not DOWN; an idle box never pays. A NOW
  claim on any line needs a sample the panel is entitled to believe: a
  box counts as generating while its last report rides a NON-NEGATIVE
  age inside the HOLD window max(6x status_interval, 15s) and the
  router has not called it down; inside the freshness window
  max(3x status_interval, 5s) it may claim NOW (`(盒實測·秒級)`), past
  that the same number keeps its place ON SCREEN WITH ITS AGE
  (`最舊取樣 X.Xs前`), and only past the HOLD window -- a truly frozen
  last sample (dead box, dead polling) -- does the box fall to
  busy/idle unknown beside its honest state. The idle headline prints no
  number (a still-labeled average may live on a row); busy-but-unknown
  says so. Freshness is
  unchanged law: silence goes `null` on schedule (a fresh-frozen number
  is a lie about now), and a newborn box says `null`, not a `0.0`
  dressed as measurement. The panel itself was redefined around an
  existence table (every line justifies its place): `schema@`, p95 and
  self-reported load totals moved to `-v`; the ledger row stays silent
  while green or in motion and speaks whenever the books are
  untrustworthy; two recovered views -- a 40-tick rate-trend
sparkline (a resident dedicated line since DV-R30) and named
failover/recovery/migration event lines.
- The panel stopped shrugging and its chart stayed on (DV-R30, the
  owner watching the live panel). Labels in the 「速率問不到/不知道」
  family have no business appearing while the information is
  obtainable: the working stages differ (prefill, decode), every stage
  has an honest thing to say, and only a real fault earns an "I don't
  know" -- and the compute column's bar chart must be resident, not
  flickering in and out. The law landed as a three-tier NOW: fresh
  per-second value as before; a just-stale per-second sample continues
  to show its number with its age (the boxes' live.tok_s supply is
  bursty -- a 4-minute production sample: 21 of 136 decode ticks and
  71 of 80 prefill-phase ticks carried no value at the read instant --
  and a number blinking out for one tick while nothing is wrong is a
  lie in the other direction, the flicker the owner saw); and a busy
  box with no displayable rate speaks its STAGE -- 「本輪已跑 X.Xs」
  rides a new `/stats` field (`cur_req_age_s`, stamped at the box's
  0->nonzero inflight edge, `null` once the box is empty: the router's
  own account, no box cooperation required). The exit-word family
  (問不到/不知道/未報) is banned from the normal path -- router
  reachable, box not down, requests in flight -- by a behavioral
  master-gate lock, and survives only for true faults: down boxes,
  unreachable status endpoints, all-stale fleets. The trend ring now
  appends EVERY tick (busy known or held = the value, idle = 0, unknown
  = a dot) and the sparkline is a resident line: F4's "idle ticks
  never enter the ring" rule is hereby abolished -- a named law change,
  and a one-point ring shows a neutral dot instead of a self-scaled
  bar. The sweep retired the 「未報」 parenthetical from the byte-rate
  fallback too (the unit labels itself; a failure tone has no place
  where nothing failed).
- The locks (667 -> 704 router checks on Windows; 702 off Windows --
  two locks are Windows-only by construction and the count lock names
  them, so the README number is a stated platform caliber, not an
  assumption; monitor suite 247 -> 308). S36
  pins the eleven affinity/failover laws in-process (lane keying, the
  weight arithmetic that makes steering not luck, migrate/sticky/
  avoid/degrade/last-resort); S37's rows test the live leg -- the
  mid-stream row that could not exist before this feature, the freshness
  decay, the dispatch-gate contract re-checked on the post-change
  `/stats` surface, and the F4 ground-truth pair: a wire-band lock on
  the byte rate that the old ÷4 number mathematically cannot hit, and
  a bytes-per-token ratio lock that proves relayed token truth and
  forwarded bytes are different units. The monitor suite adds
  the wizard battery (scripted blank-env runs, hostile URL shapes,
  abort semantics), the [A] endpoint-admin battery (append-only
  semantics, refuse-last, corrupt-never-repair, mid-flight change
  refusal, named EOF abandons, key-door argv), the panel-V2 existence locks (the only
  tok/s is the box's; banned calibers cannot return; ledger speaks
  exactly when untrustworthy), and macOS-portability locks that
  execute on the macOS CI legs (six honest skips on Windows until then).
  The F6 locks ride both suites: one payload's two scales stay in two
  slots and the busy-only extra probe fills only the per-second slot
  (a refusal there is blind, not dead, and it never re-prices health),
  while the panel may show ONLY the box's own per-second rate as current
  -- every average on screen must wear its label. The L1 harvest of that
  ruling rides the same locks: frozen-sample freshness (a stale or
  router-called-down box never enters "generating", never joins the
  headline sum, and an unknown box cancels an idle claim), the per-extra
  -path probe budget with tick-local no-reprobe (arity + no-reprobe locks),
  reader-side sign and finite doors (a negative load number rejects the
  whole sample; non-finite picks never reach print), the single-tick
  estimate leg riding the same freshness gate, and down-vs-idle symmetry,
  a fleet-blind headline that speaks for
  ALL generating boxes, and diagnose event-log ids passing through the
  same box-A anonymizer as box rows -- the paste-ready artifact keeps no
  real ids at all.
  DV-R30's law rides its own locks: `F7/A` pins the stage clock on
  the wire (>0 while in flight, growing across polls, `null` once the
  box empties -- negative shapes die at the reader), and the monitor's
  `TestRateContinuityLaw` holds twenty rows: the hold layer carries
  the instant WITH its spoken age and expires on schedule -- and
  survives BOTH persistence doors (a real cache_save/cache_load round
  trip and the replay _tick_prev carry; the blind behavior face found
  the layer alive in unit memory yet dead at the persistence boundary,
  which is exactly why the suite now walks the real doors), the master
  gate sweeps every normal phase for the banned exit words, the ring
  appends on idle ticks, the trend line renders in EVERY phase, a
  negative stage age is never believed, a lone positive ring point
  stays a neutral dot (no self-scaled bar), the headline byte claim
  sums generating boxes only, an un-timed sample never stamps `0.0s`,
  the courtesy gate speaks waiting-not-failure, and -- the
  anti-blanket-sweep row -- an all-stale fleet still speaks its fault
  sentence. The red team's harvest landed with locks of its own:
  a box whose `serving` field is missing but whose `inflight` (the
  router's own positive evidence) is above zero is generating -- the
  「unknown busy/idle」 that once shared a screen with 「N requests in
  flight」 contradicted this file's own promise, and the fix made code
  meet the published law rather than shrinking the law (option 乙,
  owner-law first); a per-box type gate at `cache_load` treats
  hand-edited or stale-shape carried fields as no-previous-tick (the
  R3-P2-1 doctrine applied one layer deeper -- a poison string reached
  the arithmetic and died, a poison `true` rendered a forged 「1 tok/s
  (measured)」); the carry chain guards its reader too; the fixture's
  previous-tick shape must equal the production persistence
  enumeration (the P1 blind spot's seed, deleted); the README gate row
  is locked word-for-word against the code's sentence; and the
  waiting-gate renders in the watch-yellow family, not gray.

## v1.1.0 -- 2026-11-29

One new capability: keep your clone current with one click.
`!-update.bat` (Windows double-click), `update.sh`, or
`python update.py` fast-forward the public line from origin and leave
everything local exactly where it was. Nothing else changes -- no API,
no config, drop-in from v1.0.1.

- How the promise is kept. Your local settings (`router.json`, the
  keyrings, logs, `monitor.json`) are untracked by design, and a
  fast-forward never touches untracked files -- so "local settings
  preserved" is git law, not a feature. What the tool adds is honesty
  about every state it does not predict: edited tracked files, a
  history that diverged from origin, a detached HEAD, a branch that
  tracks something else, or an unreachable origin all abort with
  `NOTHING WAS CHANGED` and no changes to your files, commits, or
  branch. It never stashes, never creates a merge, never pushes,
  never force-overwrites an untracked file, and never restarts a
  running router -- loading new code is a restart, and a restart is
  the operator's decision. On success it reports `v 1.0.1 -> v 1.1.0`
  (the number read from git's own object store, not a working-file
  guess) and how many files moved.
- The locks (657 -> 667 checks). The suite runs the real tool inside
  throwaway repo pairs over file-path remotes -- no network, no ports,
  the repo itself never operated on. An update lands new files and
  reports the bump; the settings that sat in the clone BEFORE the
  update come out byte-identical AFTER it; every refusal state names
  itself and moves nothing; a dead far end is an environment fact
  (its own exit code), not a repo defect -- including a fetch that
  neither answers nor fails inside its bound, which is reported as
  that same environment fact, bounded and named, never a traceback;
  a detached HEAD is refused its update; the double-click wrappers
  are graded by the same structural rules as the root launcher --
  rem/echo fakes do not count; and the timeout shield is itself
  locked by an in-process unit that fires the bound without burning
  180 seconds of real waiting.

## v1.0.1 -- 2026-11-26

Compatibility and correctness fixes. Anyone running the router on a
current CPython, or on a machine that gets rebooted, should upgrade from
v1.0.0; nothing else changes -- no API, no config, drop-in.

The fix rounds since v1.0.0 were the internal ledger DV-R23..DV-R26
(the program's post-release collateral rounds, one fix commit each);
two of them changed what a user can feel:

- Modern Python, two-word requests. CPython 3.13.10 onward (and
  3.14.1 onward -- the lone stable on the 3.14 line, v3.14.0, missed
  the stdlib change; the era boundaries sit in the source comments,
  the full per-tag census in the release commits) reworked the HTTP
  request parser so a bare two-word request line short-circuits the
  header block: the router received a plain dict where a headers
  object was expected, its duplicate-content-length gate died on it,
  and the caller read ZERO bytes. The router now re-reads the skipped
  block at its one parse choke -- bounded (one 0.4 s quiet window),
  fail-closed, gated by the era's own runtime marker and never by a
  version number -- so for every request the parse lets through, the
  router's law (named, framed, fail-closed) answers on every era.
  Verified on both eras (3.13.17 and 3.12.10)
  and, for the first time in this suite era, on CI's 3.8 floor leg.
- Rebooted machines. The smart-placement cooldown clocks were born at
  zero, and zero on a monotonic clock is the machine's power-on -- so
  a recently booted host made every lane look like it had just moved,
  and the mover and homing never fired. A never-moved sentinel now
  separates "never" from "just now" on every machine.

The rest was the harness and the release discipline: the packaging gate
learned to tell audit-ledger citations from tokens; the suite grew two
CI-era locks and seven parse-era locks (648 -> 657 checks); the test
harness now prints every red line's name -- past a 64-line cap that
announces itself -- instead of trimming the list, and era-stamps the
suite interpreters it spawns by reading the stdlib's own source; a
workflow_dispatch door lets CI be refired on demand when a platform
incident eats a push event -- built in response to the 2026-11-25
GitHub incident, which ate one outright, and proven live on 2026-11-26
after the incident resolved; and one published commit message was
corrected TWICE by errata -- a
label that hid which layer failed, then an attribution wrong by three
-- because a claim that outruns its evidence is a defect whoever wrote
it, including us.

## v1.0.0 -- 2026-11-25 (prepared 2026-11-21)

First public release. This version is the beginning of the public line;
what shipped before it lives only in the commit history and is not
numbered as if the world had seen it.

The engine: a small single-file OpenAI-compatible router
(`router/router.py`, stdlib only) that spreads callers across one or more
Strata/llama.cpp boxes with an honest placement ladder -- per-key
affinity that respects capacity, sticky sessions behind a control token,
overflow that never silently queues, and stats that are aggregates only
(no key ever leaves the process). Security posture was built by 22
adversarial review rounds (blind faces -> independent red team ->
council reproduction) and is enforced by a 648-check local suite
(`router/smoke_test.py`): fail-closed doors for Host/Origin rebinding and
userinfo shapes, framed-refusal delivery on both legs, a duplicate
content-length door (RFC 7230 3.3.3, request and response), inbound and
outbound header-name policing, chunked-framing law with a bounded drain
(the price of a closing door is documented per mechanism), and a
capacity door that refuses over-cap bodies by name before any box opens.

Pre-history (internal ledger, unnumbered): the line hardened through
rounds DV-R1..DV-R22 with fixes DV-fix1..DV-fix23 on top of the last
pre-open-source build; the earlier tags (v1.2.x and rmon-0.x) were
removed from this repository before v1.0.0 because they numbered work
no user ever received.
