#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rmon.py -- Strata router 即時監控面板(純唯讀,結構性零 POST)。

本檔案永遠只發 GET;任何 POST/操作只准出現在 launch.py。朋友複製這一個檔案
加上 launch.py 與 bat 即可用。純 stdlib,Python 3.8+,零監聽 port、零告警:
這是「低頭就能看」的儀表板(cc-switch/strata 原生監控同款體驗),不是值守哨兵。

誠實教義:None 不編 0;計數絕對值永不判斷對錯;缺欄=永灰=意圖行為;
每個數字的口徑都標在畫面邊上。金鑰紅線:本檔不讀 router.json、不讀任何
*keys*.json、不請求金鑰,資料 100% 來自 /__router/stats + /healthz + monitor.json。

ctypes 在本檔只准用於 Get/SetConsoleMode(防凍窗與 VT 輸出),這是紅線級約束,
tests_rmon.py 對 windll 呼叫點計數把關 —— 拿 ctypes 去打網路就違反本檔的存在理由。
"""
import argparse
import hashlib
import http.client
import json
import math
import os
import re
import shutil
import socket
import sys
import time
import unicodedata

VERSION = "0.5.0"
SCHEMA_KNOWN_MAX = (1, 2, 17)           # rmon 內建對照的 router schema 上限
TERMS = ["sticky_hits", "new_placements", "migrations", "pinned", "last_resort",
         "overflow_placements", "overflow_rollbacks", "overflow_fizzles",
         "overflow_evictions", "operator_cancelled", "passthrough_gets"]
TRUNC = 100
INTERVAL_DEF = 2.0

# ---------------------------------------------------------------- 路徑與狀態

def state_dir():
    d = os.environ.get("RMON_STATE_DIR")
    if d:
        return d
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "strata-monitor")


def my_dir():
    return os.path.dirname(os.path.abspath(__file__))


def cfg_path():
    return os.environ.get("RMON_CONFIG") or os.path.join(my_dir(), "monitor.json")


def _atomic_write(path, text):
    tmp = "%s.tmp%d" % (path, os.getpid())     # per-pid:雙實例不得共寫同一 tmp
    try:
        with open(tmp, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except OSError:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

# ---------------------------------------------------------------- monitor.json

_SECRET_TOKENS = {"key", "keys", "token", "tokens", "secret", "secrets", "password", "passwords"}
_CFG_FIELDS = {"host": str, "port": int, "mode": str, "names": dict, "interval": float}


def _is_secret_name(name):
    toks = [t for t in re.split(r"[^0-9a-zA-Z]+", str(name).lower()) if t]
    return any(t in _SECRET_TOKENS for t in toks)      # token 邊界,不殺 monkey


class ConfigError(Exception):
    pass


def load_cfg():
    p = cfg_path()
    if not os.path.exists(p):
        raise ConfigError(
            "找不到設定檔 %s\n"
            "  請複製 monitor.json.example 為 monitor.json,填上 router 的 host 與 port。" % p)
    try:
        with open(p, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception:
        raise ConfigError("設定檔 %s 讀不起來(JSON 格式問題)。修好它,rmon 不去猜。" % p)
    if not isinstance(raw, dict):
        raise ConfigError("設定檔 %s 必須是一個 JSON 物件。" % p)
    bad = [k for k in raw if _is_secret_name(k)]
    if bad:
        raise ConfigError("設定檔含疑似金鑰欄位 %s -- rmon 不收金鑰(紅線)。金鑰請用 "
                          "router.py --set-key。" % ", ".join(sorted(str(b) for b in bad)))
    cfg = {"host": "127.0.0.1", "port": 8088, "mode": "friend", "names": {},
           "interval": INTERVAL_DEF}
    for k, v in raw.items():
        if k.startswith("_"):
            continue                                   # 註解欄,靜默忽略
        if k not in _CFG_FIELDS:
            print("警告:monitor.json 未知欄位 %r 已忽略(與 router 同款紀律)。" % k)
            continue
        if k == "interval":
            try:
                cfg[k] = max(0.5, float(v))
            except (TypeError, ValueError):
                raise ConfigError("monitor.json 欄位 %s 必須是數字(秒)。" % k)
        elif k == "port":
            if not isinstance(v, int) or isinstance(v, bool) or not (1 <= v <= 65535):
                raise ConfigError("monitor.json 欄位 port 必須是 1-65535 的整數。")
            cfg[k] = v
        elif k == "mode":
            if v not in ("owner", "friend"):
                raise ConfigError("monitor.json mode 只能是 'owner' 或 'friend'。")
            cfg[k] = v
        elif k == "names":
            if not isinstance(v, dict):
                raise ConfigError("monitor.json names 必須是 盒id->顯示名 的扁平物件。")
            out = {}
            for a, b in v.items():
                if isinstance(b, (dict, list)) or b is None or isinstance(b, bool):
                    raise ConfigError("monitor.json names 的值必須是純字串(盒 %r)。" % (a,))
                if _is_secret_name(a):                 # 盒 id 也不准長成金鑰欄名
                    raise ConfigError("monitor.json names 含疑似金鑰欄名 %r(紅線)。" % (a,))
                out[clean(str(a))] = clean(str(b))
            cfg[k] = out
        else:                                          # host
            if not isinstance(v, str) or not v:
                raise ConfigError("monitor.json 欄位 %s 必須是非空字串。" % k)
            cfg[k] = clean(v)
    return cfg

# ---------------------------------------------------------------- 不可信字串

_RX_CSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_RX_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_RX_ESC2 = re.compile(r"\x1b.")
_RX_C0 = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RX_C1 = re.compile(u"[\x80-\x9f]")


def clean(s):
    """任何來自 /stats 或 monitor.json 的字串都是不可信資料:
    換行/歸位/定位先轉可見(整行偽造是真實攻擊,R1-A/B),再剝 escape、C0、DEL、
    C1、Cf(RLO/ZWSP 類視覺欺騙)、孤立代理字元(讓 UTF-8 寫檔崩潰的 R1-B/F3),
    超長截斷並標記。render 只准吃清洗後的副本。"""
    if not isinstance(s, str):
        return s
    s = s.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    s = _RX_OSC.sub("", s)
    s = _RX_CSI.sub("", s)
    s = _RX_ESC2.sub("", s)
    s = _RX_C0.sub("", s)
    s = _RX_C1.sub("", s)
    s = "".join(ch for ch in s
                if unicodedata.category(ch) != "Cf" and not (u"\ud800" <= ch <= u"\udfff"))
    if len(s) > TRUNC:
        s = s[:TRUNC] + "[截斷]"
    return s

# ---------------------------------------------------------------- 連線(唯讀)

def http_get(host, port, path, timeout=1.0):
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Connection": "close", "Host": "%s:%d" % (host, port)})
        resp = conn.getresponse()
        body = resp.read(4 * 1024 * 1024)
        return resp.status, body
    finally:
        conn.close()                                    # 永不託命給 GC


class Dead(Exception):
    def __init__(self, kind, detail):        # kind: refused|timeout|dns|reset|http|decode
        Exception.__init__(self, detail)
        self.kind = kind
        self.detail = detail


GUIDE = {
    "refused": "refused=沒人監聽這個埠(router 沒起:launch 選單 [S],或 launch.py start)",
    "dns": "dns=主機名解析不了(VPN 斷了?機器改名?)-- 先修網路,不是 router 的問題",
    "timeout": "timeout=可能在應但太慢(查慢客戶端/線程,README 有教)",
    "reset": "reset=連線中途被切(VPN 抖動/router 重啟瞬間)-- 幾秒後自動重試",
    "http": "http=那個埠回話了但不是 router 協定(填錯 port?被別的程序佔了?)",
    "decode": "decode=HTTP 200 但內容不是合法 JSON(router/-proxy 出事,跑 diagnose 看)",
}


def _classify(exc):
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(exc, socket.gaierror):
        return "dns"
    if isinstance(exc, (ConnectionResetError, http.client.RemoteDisconnected)):
        return "reset"
    if isinstance(exc, OSError) and getattr(exc, "winerror", None) in (10053, 10054):
        # WSAECONNABORTED:Windows 端偶發直接中止(本機堆疊/軟體切線),語意是
        # 「中途被切」,不是「沒人監聽」-- 誤報 refused 會把使用者導向錯誤那帖藥。
        return "reset"
    if isinstance(exc, (http.client.HTTPException, ValueError, UnicodeError)):
        return "http"
    if "timed out" in str(exc).lower():
        return "timeout"
    if isinstance(exc, (ConnectionRefusedError, BrokenPipeError, ConnectionAbortedError, OSError)):
        return "refused"
    return "http"


def http_get_safe(host, port, path, timeout=1.0):
    """http_get + 例外分類:任何底層炸點都收斂成 Dead(kind),
    絕不把 traceback 或攻擊者的位元組帶進使用者的終端(R1-B/F4)。"""
    try:
        return http_get(host, port, path, timeout)
    except Dead:
        raise
    except Exception as exc:
        raise Dead(_classify(exc), clean(str(exc))[:120])


def fetch(cfg):
    st, body = http_get_safe(cfg["host"], cfg["port"], "/__router/stats")
    if st != 200:
        raise Dead("http", "HTTP %s" % st)
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except Exception:
        raise Dead("decode", "/stats 回應不是合法 JSON")

# ---------------------------------------------------------------- 小工具

def _pick_int(d, k):
    v = (d or {}).get(k)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _pick_float(d, k):
    v = (d or {}).get(k)
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        # L2/P4: nan/inf never reach print. The router finite-gates its wire
        # (locks at the parse choke), but a reader never trusts a sender
        # (R4-B/F1 family, reader side).
        try:
            _f = float(v)
        except (OverflowError, ValueError):
            return None
        return _f if math.isfinite(_f) else None
    return None


def _ver(t):
    out = []
    t = re.sub(r"^[^0-9]+", "", str(t or ""))   # "v2.0.0"/"ver1.2" 類前綴先剝(R2-D):
    for p in t.split("."):                      # 否則 () falsy 掉進紅燈分支=對健康新版誤報
        m = re.match(r"^(\d+)", p)
        if not m:
            break
        out.append(int(m.group(1)))
    return tuple(out)


def dw(s):
    n = 0
    for ch in str(s):
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def pad(s, w, right=False):
    gap = max(0, w - dw(s))
    return (s + " " * gap) if right else (" " * gap + s)


def fmt_dur(sec):
    sec = int(sec or 0)
    if sec < 90:
        return "%ds" % sec
    if sec < 5400:
        return "%dm%02ds" % (sec // 60, sec % 60)
    return "%dh%02dm" % (sec // 3600, (sec % 3600) // 60)

# ---------------------------------------------------------------- build

def _loopback(url):
    return "://" in url and re.search(r"://(127\.0\.0\.1|localhost|\[::1\])", url) is not None


def _is_loopback_host(host):
    return str(host) in ("127.0.0.1", "localhost", "::1")


def _gate_state(be, si_eff, si_assumed):
    """禮讓閘以 router 自己的 accepting(放不放行)為首訊號(R2-C):
    只報「狀態新鮮」卻不報「router 其實拒放」會讓使用者把請求送進拒絕放置的盒。"""
    if not be.get("require_idle"):
        return "不適用", None
    tag = "(間隔假設1.0s)" if si_assumed else ""
    acc = be.get("accepting")
    if acc is False:
        why = "ext_streak=%s:盒上有非經本 router 的流量" % be.get("ext_streak") \
            if (_pick_int(be, "ext_streak") or 0) >= 2 else None
        return "關:router 現正拒絕放置", why
    if acc is None:
        return "接單狀態待確認(重試中)", None
    blind = max(3.0 * si_eff, 5.0)
    age = _pick_float(be, "reported_age_s")
    if age is None:                    # router 端 reported_age_s=None => 從未回報
        return "從未證明空閒(fail-closed)", None      # 原因已寫在閘字裡,不另養死資料(R3)
    if age > blind:
        return "盲:狀態 %ss 前更新 > %ss%s" % (age, blind, tag), None
    return "開:可證空閒(%ss 前有回報)%s" % (age, tag), None


def build(snapshot, prev, now):
    """snapshot: /stats dict(不可信)|prev: 上一拍快取|now: epoch float"""
    snap = snapshot or {}
    router = snap.get("router") if isinstance(snap.get("router"), dict) else {}
    boxes = snap.get("backends") if isinstance(snap.get("backends"), list) else []
    ver = clean(str(snap.get("version") or ""))
    m = {"kind": "snapshot", "rmon": VERSION, "schema_known": ".".join(str(x) for x in SCHEMA_KNOWN_MAX),
         "ts": now, "router_ver": ver or None,
         "started_at": _pick_int(snap, "started_at"), "uptime_s": _pick_int(snap, "uptime_s"),
         "status_interval": _pick_float(snap, "status_interval"),
         "time_skew_s": None, "requests": _pick_int(router, "requests"),
         "inflight_fleet": 0, "inflight_unknown": 0, "boxes": [], "prev": prev is not None}
    if m["uptime_s"] is not None and m["uptime_s"] < 0:
        m["uptime_s"] = None           # 時鐘後調的負上線時間:如實說問不到(R1-A/F14)
    ts = _pick_float(snap, "time")
    if ts is not None:
        skew = now - ts
        m["time_skew_s"] = round(skew, 1) if abs(skew) > 5 else None
    si = m["status_interval"]
    m["si_assumed"] = si is None
    si_eff = si if si is not None else 1.0
    # DV-R30(主人令:不真壞不標不知道):NOW 宣稱三級=新鮮(原 FRESH30 窗)/
    # 持有(HOLD30 內同源秒級值具齡續顯)/階段齡(cur_req_age_s)。兩窗同族尺,
    # HOLD=6×si 下限 15s -- 對齊盒端 live.tok_s 爆發供樣的缺樣度量(21/136)。
    FRESH30 = max(3.0 * si_eff, 5.0)
    HOLD30 = max(6.0 * si_eff, 15.0)

    inst_change = False
    if prev:
        if prev.get("ver") not in (None, m["router_ver"]):
            inst_change = True
        pr = prev.get("requests")
        if pr is not None and m["requests"] is not None and m["requests"] < pr:
            inst_change = True
        # C2 的正解用法:started_at 不同 = 換了實例,就算版本與計數都接得上。
        # 容忍 ≤5s 漂移:合規 router 的 started_at 是啟動常數,但「以 now-uptime 現算」的
        # 相容實作每秒都在漂;嚴格相等會讓估算腿對這種伺服器終身死亡。漂移>5s 才算換實例;
        # 5s 內的真重啟由「版本變/計數倒退」兩條腿兜住。
        ps = prev.get("started_at")
        if ps is not None and m["started_at"] is not None and abs(ps - m["started_at"]) > 5:
            inst_change = True
    m["instance"] = "changed" if inst_change else "same"

    total_bytes = 0.0
    have_bytes = False
    # 相鄰拍的跨度閘:dreq 與估算腿共用同一把尺(R2-C:一天前的差值不配叫「本窗」)
    dt_prev = None
    if prev and isinstance(prev.get("ts"), (int, float)):
        dt_prev = now - float(prev["ts"])
    span_ok = dt_prev is not None and 0.2 < dt_prev <= 180
    prev_boxes = {}
    if prev:
        prev_boxes = {b.get("id"): b for b in (prev.get("boxes") or [])}
    for be in boxes:
        if not isinstance(be, dict):
            continue
        bid = clean(str(be.get("id") or "?"))     # id 也是 /stats 來的,一律洗
        st = _pick_int(be, "inflight")
        if st is None:
            m["inflight_unknown"] += 1           # 缺欄盒:總數只能宣稱「至少」(R2-C)
        else:
            m["inflight_fleet"] += max(0, st)
        rep = be.get("reported") if isinstance(be.get("reported"), dict) else {}
        b = {"id": bid,
             "state": clean(str(be.get("state") or "")) or None,
             "url": clean(str(be.get("url") or "")),
             "inflight": st, "max_inflight": _pick_int(be, "max_inflight"),
             "accepting": be.get("accepting") if isinstance(be.get("accepting"), bool) else None,
             "require_idle": be.get("require_idle") if isinstance(be.get("require_idle"), bool) else None,
             "has_api_key": be.get("has_api_key") if isinstance(be.get("has_api_key"), bool) else None,
             "serving": _pick_float(rep, "serving"), "queued": _pick_float(rep, "queued"),
             "reported_age_s": _pick_float(be, "reported_age_s"),
             "ext_streak": _pick_int(be, "ext_streak"),
             "decode_tok_s": _pick_float(rep, "decode_tok_s"),
             # DV-R29/F6 兩把尺兩個槽:tok_s_now=盒自報秒級即時值(/metrics 的
             # live.tok_s,router busy 時補槽),屏上「生成中」的唯一合法來源
             # -- 且只准新鮮樣本發言(新舊閘見 rep_fresh,L1b-P2-1);
             # decode_tok_s 自此淪為每單均值殘值 -- 出現在畫面上必帶「均值」具名。
             # 缺欄(較舊 router)=盲,不是 0(加性欄位律)。
             "tok_s_now": _pick_float(rep, "tok_s_now"),
             # 即時腿(DV-R28/F3,F4 口徑):router 逐 chunk 計帳的 poller-window
             # PLAIN 位元組率。舊 live_tok_s(字節/4)已被主人驗收判死(61x),
             # 面板不再有任何來源用它冒充 tok/s;缺欄(較舊 router)與 None
             # 同義=盲,不是 0。
             "live_bytes_s": _pick_float(be, "live_bytes_s"),
             "box_uptime_s": _pick_int(rep, "box_uptime_s"),
             "gpu_util_pct": _pick_int(rep, "gpu_util_pct"),
             "avg_ttfb_s": _pick_float(be, "avg_ttfb_s"),
             "recent_ttfb_avg_s": _pick_float(be, "recent_ttfb_avg_s"),
             "recent_ttfb_p95_s": _pick_float(be, "recent_ttfb_p95_s"),
             "recent_ttfb_n": _pick_int(be, "recent_ttfb_n"),
             "down_remaining_s": _pick_float(be, "down_remaining_s"),
             "half_open_trial": be.get("half_open_trial") if isinstance(be.get("half_open_trial"), bool) else None,
             "connect_failures": _pick_int(be, "connect_failures"),
             "migrations_from": _pick_int(be.get("stats") if isinstance(be.get("stats"), dict) else {}, "migrations_from"),
             "box_requests": _pick_int(be.get("stats") if isinstance(be.get("stats"), dict) else {}, "requests"),
             "bytes_out": _pick_int(be.get("stats") if isinstance(be.get("stats"), dict) else {}, "bytes_out")}
        b["loopback"] = _loopback(b["url"] or "")
        # DV-R30:router 自家常階段鐘(inflight 0→非零沿蓋戳、歸零 None);
        # 負值=時鐘僞像→None(R1-A/F14 家風)。
        _cra = _pick_float(be, "cur_req_age_s")
        b["cur_req_age_s"] = _cra if (_cra is not None and _cra >= 0.0) else None
        # 新舊閘(DV-R29/L1b-P2-1):宣稱「現在」的面(生成中/秒級率/空置)一律要求
        # max(3×status_interval, 5s) 以內的樣本 -- 借用者估計與禮讓盲窗同一把尺,
        # 非新常數;/stats 不發布逐盒間隔,統一採全局間隔只会偏嚴永不偏信(R6a-F3 註)。
        b["rep_fresh"] = (b["reported_age_s"] is not None
                          and 0.0 <= b["reported_age_s"]
                          and b["reported_age_s"] <= FRESH30)
        # DV-R30 速率顯示鏈:本拍帶秒級=取本拍(齡=本拍齡);缺=上一拍同源值
        # 仍在 HOLD30 內且盒未閒未 down→持有續顯(齡上屏);否則不顯(落階段語)。
        _tv30 = b["tok_s_now"]
        _pt30 = prev_boxes.get(bid) or {}
        if (_tv30 is not None and b["reported_age_s"] is not None
                and b["reported_age_s"] >= 0.0):
            b["tok_disp"] = _tv30
            b["tok_at"] = now - b["reported_age_s"]
        else:
            _pv30, _pa30 = _pt30.get("tok_disp"), _pt30.get("tok_at")
            if (_pv30 is not None and isinstance(_pv30, (int, float))
                    and not isinstance(_pv30, bool)
                    and isinstance(_pa30, (int, float))
                    and not isinstance(_pa30, bool)
                    and (b["serving"] or (b["inflight"] or 0) > 0)
                    and (b["state"] or "").lower() != "down"
                    and 0.0 <= now - _pa30 <= HOLD30):
                b["tok_disp"] = _pv30
                b["tok_at"] = _pa30
            else:
                b["tok_disp"] = None
                b["tok_at"] = None
        b["tok_disp_age"] = (now - b["tok_at"]) if b["tok_at"] is not None else None
        # 「新鮮」= 本拍盒自報且本拍樣本新鮮(齡≤FRESH30);持有值縱齡合窗也是持有,
        # 必掛「取樣 Xs前」-- 4.0s 的持有值說「秒級」就是在說現在,而它不是(R30 律)。
        b["tok_fresh"] = (b["tok_s_now"] is not None and b["rep_fresh"])
        b["in_hold_window"] = (b["reported_age_s"] is not None
                               and 0.0 <= b["reported_age_s"] <= HOLD30)
        if b["require_idle"]:
            g, ev = _gate_state(b, si_eff, m["si_assumed"])
            b["gate"] = g
            b["gate_ev"] = ev
        else:
            b["gate"] = None
        # 借用者估計:ext_streak>=2 ∧ 新鮮 ∧ 本機盒(去「朋友」點名;新舊判定共用 rep_fresh)
        if b["ext_streak"] is not None and b["ext_streak"] >= 2 and b["loopback"] and b["rep_fresh"]:
            b["borrow"] = "盒上有非經本 router 的流量(估計,來源不限)"
        elif b["ext_streak"] == 1 and b["rep_fresh"]:
            b["borrow"] = "未確認(單拍證據)"
        else:
            b["borrow"] = None
        pb = prev_boxes.get(bid) or {}
        dreq = None
        if (not inst_change) and span_ok and b["box_requests"] is not None \
                and isinstance(pb.get("requests"), int):
            dreq = b["box_requests"] - pb["requests"]
            if dreq < 0:
                dreq = None                              # 負 Δ:取樣丟棄
        b["dreq"] = dreq
        if (not inst_change) and b["bytes_out"] is not None and isinstance(pb.get("bytes_out"), int):
            d = b["bytes_out"] - pb["bytes_out"]
            if d >= 0:
                total_bytes += d
                have_bytes = True
        m["boxes"].append(b)

    # 混合算力 tok/s(估算腿:字節/4)。F4(主人驗收判死 61x):此值自此只活在
    # 模型與 diagnose JSON(=/converged 判讀腿),主畫面不再印它 -- 屏上唯一
    # tok/s 來源是盒自報秒級 instantaneous(DV-R29/F6 後;見 headline 分類)。
    m["tok_s_est"] = None
    m["tok_s_span_s"] = None
    m["no_bytes_leg"] = bool(boxes) and all(b["bytes_out"] is None for b in m["boxes"])
    if prev and not inst_change and have_bytes and span_ok:
        m["tok_s_est"] = round(total_bytes / dt_prev / 4.0, 1)
        m["tok_s_span_s"] = round(dt_prev, 1)

    # 即時腿(DV-R28/F3,F4 口徑):生成中的盒 PLAIN 位元組率求和;盲盒(None/缺欄)
    # 不計入也不冒充 0 -- 全盲=None,缺席本身就是「現在沒有東西在生成」的陳述
    _live_vals = [b["live_bytes_s"] for b in m["boxes"] if b.get("live_bytes_s") is not None]
    m["live_bytes_s"] = round(sum(_live_vals), 1) if _live_vals else None

    # headline 分類(DV-R28/F4 存在表,DV-R29/F6 秒級重錨,DV-R30 持有窗):
    # 生成中屏上 tok/s 的唯一來源=盒自報**秒級**即時值(每單均值 decode_tok_s 已
    # 退為殘值,永不入 headline)。busy 判= serving 真值 ∧ 樣本在 HOLD30 內 ∧ state≠
    # down;DV-R29 只准新鮮窗 -- R30(主人令)把「過窗即盲」升為「窗內具齡持有」:
    # 數字不閃,齡必須上屏(持有句/頭列最舊取樣齡),越 HOLD 才是真盲落過去式。
    # None(忙閒問不到)從不冒充非 0=在忙(R3-P3-3 家風)。L2-P3-1 乙案:inflight>0
    # 是 router 自報的正面證據,視同在忙(serving 缺欄不豁免) -- 承載鏈本就用同一
    # disjunct,兩處判据自此一致;None 本身仍永不製造證據(缺欄+無在飛=如實未知)。
    _busy = [b for b in m["boxes"]
             if (b["serving"] or (b["inflight"] or 0) > 0) and b["in_hold_window"]
             and (b["state"] or "").lower() != "down"]
    _idle_known = (bool(m["boxes"]) and not _busy
                   # 死機艦隊不得被頭列稱「空閒」(L2 OBS 升採:_busy 已排 down,對稱)
                   and all(b["serving"] == 0 and b["rep_fresh"]
                           and (b["state"] or "").lower() != "down"
                           for b in m["boxes"]))
    # DV-R30/L1b: 頭列「生成中 轉發」說的是生成中的位元組 -- 求和只准收 busy 盒;
    # idle 盒的 fresh 0.0/弱樣本不得把頭列推到「轉發 0 B/s」(數不謊,語氣謊)。
    _busy_bytes = [b["live_bytes_s"] for b in _busy
                   if b.get("live_bytes_s") is not None]
    m["live_bytes_busy_s"] = round(sum(_busy_bytes), 1) if _busy_bytes else None
    _known = [b["tok_disp"] for b in _busy if b["tok_disp"] is not None]
    _ages30 = [b["tok_disp_age"] for b in _busy
               if b["tok_disp"] is not None and b["tok_disp_age"] is not None]
    m["head_all_fresh"] = bool(_known) and all(
        b["tok_fresh"] for b in _busy if b["tok_disp"] is not None)
    m["head_age_s"] = max(_ages30) if _ages30 else None
    m["busy_n"] = len(_busy)
    m["head_tok_s"] = round(sum(_known), 1) if _known else None
    m["head_unreported_n"] = len(_busy) - len(_known)
    m["idle_known"] = _idle_known
    # 算力趨勢 ring(DV-R30 常駐版,主人令「量化圖要常駐」):每拍入列 --
    # busy 已知/持有有效=數值、busy 持有失效=None 畫「·」、空置=0(真實佔空比)。
    # F4「空置不入列」經此廢止(法律變更具名):圖不再一下有一下沒有。
    _hist = list(prev.get("hist") or []) if isinstance(prev, dict) else []
    if _busy:
        _hist.append(m["head_tok_s"])
    elif m["idle_known"]:
        _hist.append(0)
    else:
        _hist.append(None)
    m["hist"] = _hist[-40:]
    # 事件 ring(找回的資訊):DOWN / 恢復 / 搬遷(遷移=本拍 migrations_from 前進)
    _ev = list(prev.get("events_log") or []) if isinstance(prev, dict) else []
    if prev:
        for b in m["boxes"]:
            pb = prev_boxes.get(b["id"]) or {}
            ps = pb.get("state")
            cs = b.get("state")
            if cs == "down" and ps is not None and ps != "down":
                _ev.append({"t": now, "id": b["id"], "kind": "down"})
            elif cs and cs != "down" and ps == "down":
                _ev.append({"t": now, "id": b["id"], "kind": "up"})
            pm = pb.get("migrations_from")
            if b["migrations_from"] is not None and pm is not None:
                _dm = b["migrations_from"] - pm
                if _dm > 0:
                    _ev.append({"t": now, "id": b["id"], "kind": "migrate", "n": _dm})
    m["events_log"] = _ev[-30:]

    # 帳目燈(三態;缺欄=永灰=意圖;新版失配=灰但措辭誠實;綠需連續 3 拍靜止)
    req = m["requests"]
    missing_terms = [t for t in TERMS if t not in router]
    bad_terms = [t for t in TERMS if t in router and _pick_int(router, t) is None]
    if missing_terms:
        why = "缺欄(等 router 提供完整終態欄位;永灰=預設行為)"
    elif bad_terms:
        why = "欄位型別不符(%s;欄在但非整數,已拒用)" % "、".join(bad_terms[:3])
    else:
        why = "requests 欄缺或型別不符"
    m["ledger"] = {"light": "gray", "why": why}
    if not missing_terms and not bad_terms and req is not None:
        total = sum(_pick_int(router, t) for t in TERMS)
        delta = req - total
        prev_tot = prev.get("ledger_total") if prev else None
        prev_req = prev.get("requests") if prev else None
        streak_prev = prev.get("ledger_streak") if prev else None
        streak_prev = streak_prev if isinstance(streak_prev, int) else 0
        stable = prev is not None and req == prev_req and total == prev_tot
        if prev is None:
            m["ledger"] = {"light": "gray", "total": total, "delta": delta, "streak": 0,
                           "why": "首拍無基準(尚無第二拍可比)"}
        elif not stable:
            m["ledger"] = {"light": "motion", "total": total, "delta": delta, "streak": 0,
                           "why": "運動中(計數在變,靜態帳目不適用)"}
        elif req == total:
            streak = streak_prev + 1
            if streak >= 2:                    # 連續 3 拍相同才宣稱綠(spec §验收 ≥3 拍)
                m["ledger"] = {"light": "green", "total": total, "delta": 0, "streak": streak,
                               "why": "連續 %d 拍靜止且 Σ 合" % (streak + 1)}
            else:
                m["ledger"] = {"light": "motion", "total": total, "delta": delta, "streak": streak,
                               "why": "靜止 2 拍(第 3 拍仍同才轉綠)"}
        elif _ver(ver) and _ver(ver) > SCHEMA_KNOWN_MAX:
            # R2-D:單方面歸因「疑似新增欄位」會把新版真帳目 bug 永久偽裝成「等更新」
            m["ledger"] = {"light": "gray", "total": total, "delta": delta,
                           "why": "未知新版 router(%s):無法區分「新增帳目欄位」與「真失配」,"
                                  "先當未知並更新 rmon" % ver}
        else:
            m["ledger"] = {"light": "red", "total": total, "delta": delta,
                           "why": "靜止帳目失配(差 %s)" % delta}
    return m

# ---------------------------------------------------------------- 快取(跨 once 拍)

def _cache_file(cfg):
    tag = hashlib.sha1(("%s:%s" % (cfg["host"], cfg["port"])).encode("utf-8")).hexdigest()[:12]
    return os.path.join(state_dir(), "rmon-cache-%s.json" % tag)


def cache_load(cfg):
    try:
        with open(_cache_file(cfg), "r", encoding="utf-8") as fh:
            d = json.load(fh)
    except Exception:
        return None
    # 形態驗證(R2-C):舊版寫過/手改過/半寫入的 cache 只准當「無前拍」,
    # 形態不對就讓 build 吃下是拿裸 traceback 換使用者體驗。
    if not isinstance(d, dict) or not isinstance(d.get("ts"), (int, float)) \
            or isinstance(d.get("ts"), bool):
        return None
    boxes = d.get("boxes")
    if boxes is not None and (not isinstance(boxes, list)
                              or not all(isinstance(b, dict) for b in boxes)):
        return None
    # DV-R30/L2-P2-1:逐盒承載欄也被 build 讀進算術(持有鏈 sum/格式化/比較) --
    # top-level 同款病 R3-P2-1 修過一次,逐盒欄是同族漏網:型別不對=整檔當無前拍。
    for _pbox in (boxes or []):
        for k in ("tok_disp", "tok_at", "migrations_from"):
            v = _pbox.get(k)
            if v is not None and (not isinstance(v, (int, float))
                                  or isinstance(v, bool)):
                return None
    # build 會對這些 top-level 欄做算術/比較(R3-P2-1):任一型別不對就是裸
    # TypeError,而且拋在 cache_save 之前 -- 壞 cache 將永不自癒。只准 int|None。
    for k in ("requests", "started_at", "ledger_total", "ledger_streak"):
        v = d.get(k)
        if v is not None and (not isinstance(v, int) or isinstance(v, bool)):
            return None
    # hist/events ring(F4)同風形態閘:型別不對=當無前拍,不拿裸 traceback 換 UX
    hist = d.get("hist")
    if hist is not None and (not isinstance(hist, list)
                             or not all(h is None or (isinstance(h, (int, float)) and not isinstance(h, bool))
                                        for h in hist)):
        return None
    evl = d.get("events_log")
    if evl is not None and (not isinstance(evl, list)
                            or not all(isinstance(e, dict) for e in evl)):
        return None
    return d


def _persist_boxes(model):
    """DV-R30/L1b-P1: 跨拍承載的逐盒欄位只有這一份列舉 -- cache_save 與
    replay 的 _tick_prev 共用,持有鏈(tok_disp/tok_at)必須過得了持久化邊界
    (上一拍五欄各自枚舉,恰好把持有的兩欄漏在門外;兩枚舉必漂移,故收成一扇)。"""
    return [{"id": b["id"], "requests": b.get("box_requests"),
             "bytes_out": b.get("bytes_out"), "state": b.get("state"),
             "migrations_from": b.get("migrations_from"),
             "tok_disp": b.get("tok_disp"), "tok_at": b.get("tok_at")}
            for b in model["boxes"]]


def cache_save(cfg, model):
    try:
        os.makedirs(state_dir(), exist_ok=True)
        c = {"target": "%s:%s" % (cfg["host"], cfg["port"]), "ts": model["ts"],
             "ver": model.get("router_ver"), "requests": model.get("requests"),
             "started_at": model.get("started_at"),
             "ledger_total": (model.get("ledger") or {}).get("total"),
             "ledger_streak": (model.get("ledger") or {}).get("streak"),
             "hist": list(model.get("hist") or [])[-40:],
             "events_log": list(model.get("events_log") or [])[-30:],
             "boxes": _persist_boxes(model)}
        path = _cache_file(cfg)
        _atomic_write(path, json.dumps(c, ensure_ascii=True))
        _gc_caches(path)
    except OSError:
        pass


def _gc_caches(keep):
    """host 改名/搬機後的幽魂 cache 回收(R2-D):同前綴、90 天未動才刪,
    宁可不刪也不動正在輪替的目標。"""
    cutoff = time.time() - 90 * 86400
    try:
        names = os.listdir(state_dir())
    except OSError:
        return
    for n in names:
        if not (n.startswith("rmon-cache-") and n.endswith(".json")):
            continue
        p = os.path.join(state_dir(), n)
        try:
            if p != keep and os.path.getmtime(p) < cutoff:
                os.remove(p)
        except OSError:
            pass

# ---------------------------------------------------------------- 渲染

def _term_ok(force_ascii):
    if force_ascii:
        return False
    if os.environ.get("NO_COLOR"):
        # NO_COLOR 慣例(no-color.org):環境層一票否決自動開色,連 WT 也不開;
        # 顯式 --color 是使用者當下的手勢,仍可越過(與 --ascii 的強制相反)。
        return False
    # 只在確定支援 ANSI 的終端自動開色(Windows Terminal);legacy cmd 要色用
    # --color(屆時由 _console_nice 的 want_vt 去開 VT 輸出模式並讀回確認)。
    return bool(os.environ.get("WT_SESSION"))


def _c(text, code, use_color):
    if not use_color:
        return text
    return "\x1b[%sm%s\x1b[0m" % (code, text)


STATE_LABEL = {"healthy": "健康", "down": "DOWN", "suspect": "連線不穩(仍在服務)"}
# 帳目自此只在不可信時說話(F4 存在表):綠/運動態零敘事,灰=不驗、紅=失配不可信。
_SPARK = "▁▂▃▄▅▆▇█"


def _fmt_br(v):
    """誠實位元組率:盲盒生成中的唯一速率語言(F4,口徑甲)。"""
    if v >= 1024.0:
        return "%.1f KB/s" % (v / 1024.0)
    return "%.0f B/s" % v


def _spark(hist):
    """算力趨勢(DV-R30 常駐版):數值柱按比例、空置拍畫 ▁(底)、盲拍畫 ·。
    「少於兩拍不畫」隨常駐律退場:環有內容線就在;高矮只在環內自比,且已知
    正值不足兩拍時連自比都不做 -- 中性「·」,一拍不豎尺。"""
    vals = [h for h in hist if isinstance(h, (int, float)) and not isinstance(h, bool) and h > 0]
    if not hist:
        return ""
    mx = max(vals) if vals else 1.0
    g = ""
    for h in hist:
        if not isinstance(h, (int, float)) or isinstance(h, bool):
            g += "·"
        elif h <= 0:
            g += _SPARK[0]
        else:
            # 環內已知正值 <2 拍:一把尺量不出比較 -- 畫中性「·」(CHANGELOG 原文
            # 「a one-point ring shows a neutral dot」由本行兌現;L1b-P2)。
            g += "·" if len(vals) < 2 else _SPARK[max(0, min(7, int(round(h / mx * 7.0))))]
    return g


def _ttfb_bar(avg):
    """首字延迟柱:<1s ▁ / <2s ▃ / <4s ▅ / 否則 ▇(直觀化,數值仍在旁)。"""
    return "▁" if avg < 1.0 else ("▃" if avg < 2.0 else ("▅" if avg < 4.0 else "▇"))


def _inflight_bar(inf, mx):
    """在飛槽位圖:▉=占用 ▯=空;數字仍具名在旁,圖只是加速閱讀。"""
    if mx is None or mx <= 0 or mx > 8 or inf is None or inf < 0:
        return ""
    return " " + "".join("▉" if i < inf else "▯" for i in range(mx))


def render(model, cfg, width=None, color=False, dead=None, replay=False, verbose=False):
    # width 自此不消耗面板列(F3b 後無寬度閘列:降級改由 verbose 門決定);
    # 參數保留 -- 呼叫端與鎖都傳它,契约不動、死算式不留。
    L = []
    head = "rmon v%s" % model.get("rmon", VERSION)
    if verbose:
        head += " · schema@%s" % model.get("schema_known", "?")
    if replay:
        head = "REPLAY 回放(非即時)"
    L.append(_c(head, "90", color))
    if dead is not None:
        L.append(_c("router 摸不到:%s(%s)" % (dead.kind, dead.detail[:60]), "1;31", color))
        L.append("  " + GUIDE.get(dead.kind, "未知連線病名 -- 拍 debug 給 rmon"))
        return L
    ver = model.get("router_ver") or "?"
    up = _c("● 在線", "1;32", color)
    line1 = "%s router v%s" % (up, ver)
    if model.get("uptime_s") is not None:
        line1 += " · 啟動至今 %s" % fmt_dur(model["uptime_s"])
    if model.get("time_skew_s") is not None:
        line1 += " · 與 router 時鐘差 %ss(延遲/校時,非漂移)" % model["time_skew_s"]
    L.append(line1)
    # 帳目(F4 存在表):綠/運動態=零敘事(它只是在動,不是資訊);灰紅必說話。
    led = model.get("ledger") or {}
    light = led.get("light")
    if light in ("gray", "red"):
        ledline = "!!帳目失配(不可信)" if light == "red" else "○帳目不驗"
        if led.get("delta"):
            ledline += "(差%s)" % led["delta"]
        ledline += " -- %s" % led.get("why", "")
        L.append(_c(ledline, "1;31" if light == "red" else "90", color))
    # 算力 headline(F4 口徑甲,DV-R29/F6 秒級重錨,L1b-P2-1 新舊閘):生成中
    # tok/s 只來自盒自報秒級即時值(tok_s_now),且只數新鮮未判 down 的盒 --
    # 凍結樣本(router 仍掛舊值)永不冒充現在,連同不可見盒一起走問不到;
    # 盲盒生成中只說位元組率並自報「未報秒級」;空置不印任何數字。
    # 估算腿(字節/4)已死於主屏。
    tk = []
    if model.get("busy_n"):
        if model.get("head_tok_s") is not None:
            if model.get("head_all_fresh"):
                seg = "生成中 %g tok/s(盒實測·秒級)" % model["head_tok_s"]
            else:
                # 持有樣本入和必帶齡 -- 這是持有態唯一合法語態(主人律)。
                seg = "生成中 %g tok/s(盒實測·秒級,最舊取樣 %.1fs前)" % (
                    model["head_tok_s"], model.get("head_age_s") or 0.0)
            if model.get("head_unreported_n"):
                seg += ";另有 %d 盒速率未入和" % model["head_unreported_n"]
            tk.append(seg)
        elif model.get("live_bytes_busy_s") is not None:
            # 兜底只說自己在說的事:生成中盒的轉發位元組率(單位自明)。
            tk.append("生成中 轉發 %s" % _fmt_br(model["live_bytes_busy_s"]))
        else:
            tk.append("生成中")
    elif model.get("idle_known"):
        tk.append("空閒")
    else:
        tk.append("問不到(忙閒未知)")
    if model.get("inflight_unknown"):
        tk.append("≥%d 個請求在飛(%d 盒未知)" % (model.get("inflight_fleet", 0),
                                                 model["inflight_unknown"]))
    else:
        tk.append("%d 個請求在飛" % model.get("inflight_fleet", 0))
    L.append("算力:" + " · ".join(tk))
    # DV-R30:趨勢常駐成行(主人令) -- 不再嵌 busy 分支,任何相位都在。
    L.append("算力趨勢: " + _spark(model.get("hist") or []))
    if verbose and model.get("tok_s_est") is not None:
        L.append(_c("估算腿(字節/4,僅判讀用,非屏上口徑):%s tok/s 近 %ss"
                    % (model["tok_s_est"], model.get("tok_s_span_s")), "90", color))
    elif verbose and model.get("no_bytes_leg"):
        L.append(_c("估算腿:此 router 未發布 bytes_out(較舊版無此欄)", "90", color))
    L.append("")
    for b in model["boxes"]:
        nm = cfg["names"].get(b["id"], b["id"])
        sl = STATE_LABEL.get((b.get("state") or "").lower(), b.get("state") or "問不到")
        stc = {"健康": "1;32", "DOWN": "1;31", "連線不穩(仍在服務)": "1;33"}.get(sl, "0")
        row = "%s %s" % (_c(pad(nm, 12, True), stc, color), sl)
        inf = "%s/%s" % (b["inflight"] if b["inflight"] is not None else "?",
                         b["max_inflight"] if b["max_inflight"] is not None else "?")
        row += " · 在飛 %s%s" % (inf, _inflight_bar(b["inflight"], b["max_inflight"]))
        if verbose:
            if b["serving"] is not None:
                row += " · 盒自報總載入 %g" % b["serving"]
                if b["queued"] is not None:
                    row += "(含排隊 %g)" % b["queued"]
            elif b["reported_age_s"] is None:
                row += " · 盒自報:從未回報"
        if b["gate"]:
            # 「待確認」入黃族(DV-R30/OBS-3):退場詞換新句後色調別跟丟 -- 需要盯的黃。
            gc = "1;33" if any(w in b["gate"] for w in ("盲", "從未", "關", "問不到", "待確認")) else "90"
            row += "\n    禮讓閘:" + _c(b["gate"], gc, color)
            if b.get("gate_ev"):
                # 拒放原因必須到得了畫面(R3-P3-1):borrow 行要 loopback∧新鮮才出,
                # 遠端拒放盒的「為什麼」否則永遠 invisible。
                row += _c("(%s)" % b["gate_ev"], "90", color)
        r2 = []
        _fresh_now = b["rep_fresh"] and (b["state"] or "").lower() != "down"
        _busy30 = ((b["serving"] or (b["inflight"] or 0) > 0)
                   and b["in_hold_window"]
                   and (b["state"] or "").lower() != "down")
        if _busy30 and b["tok_disp"] is not None:
            # F6+R30:busy 盒現速唯一呈現=秒級槽;新鮮原句,持有必帶「取樣 Xs前」
            # -- 齡是持有態唯一合法語態(主人律:不真壞不標不知道)。
            if b["tok_fresh"]:
                r2.append("生成 %g tok/s(盒實測·秒級)" % b["tok_disp"])
            else:
                r2.append("生成 %g tok/s(盒實測,取樣 %.1fs前)" % (
                    b["tok_disp"], b["tok_disp_age"]))
        elif _busy30:
            # 忙而秒級不可得(真 prefill 首樣前/盒不發秒級):階段即資訊 --
            # 「本輪已跑 Xs」是 router 自家帳;均值只准具名殘值;退場詞族零出現。
            r2.append("生成中(本輪已跑 %.1fs)" % b["cur_req_age_s"]
                      if b["cur_req_age_s"] is not None else "生成中")
            if b.get("live_bytes_s") is not None:
                r2.append("轉發 %s" % _fmt_br(b["live_bytes_s"]))
            if b["decode_tok_s"] is not None:
                r2.append("上一單均值 %g tok/s(盒實測)" % b["decode_tok_s"])
        elif b["serving"] == 0 and _fresh_now and b["decode_tok_s"] is not None:
            # 空置盒的殘值要標「上一單均值」(C-P3 家風,DV-R29 把「均值」二字入句)
            r2.append("上一單均值 %g tok/s(盒實測,現空置)" % b["decode_tok_s"])
        elif b["decode_tok_s"] is not None:
            # serving 缺欄**且無在飛請求**、樣本過舊、或 router 已判 down:三種問不到
            # (缺欄但在飛=inflight 是忙,L2-P3-1 乙案,落上面生成中分支),
            # 均值句只准過去式(R3-P3-3;L1b-P2-1 補後兩種 -- 實驗室裡凍結的
            # 66.6 曾頂著 DOWN 狀態印成現行生成速率)
            r2.append("最近實測均值 %g tok/s(盒實測,忙閒未知)" % b["decode_tok_s"])
        if verbose:
            # F3b(主人令:每個資訊有其存在意義)+ F4:-v 加映贏來的資訊。
            if b["gpu_util_pct"] is not None:
                r2.append("GPU %d%%" % b["gpu_util_pct"])
            if b["box_uptime_s"] is not None:
                r2.append("盒上線 %s" % fmt_dur(b["box_uptime_s"]))
            if b["recent_ttfb_p95_s"] is not None:
                r2.append("p95 %ss" % b["recent_ttfb_p95_s"])
            if b.get("live_bytes_s") is not None:
                r2.append("轉發計數 %s" % _fmt_br(b["live_bytes_s"]))
        if r2:
            row += "\n    " + " · ".join(r2)
        r3 = []
        if b["recent_ttfb_n"] and b["recent_ttfb_avg_s"] is not None:
            # 主屏只印 avg+柱+p95 退 -v(F4);n>0 卻缺 avg 時不准印 "Nones"(R3-P3-2):
            # 整個 avg 缺就退終身腿。
            r3.append("近期首字 avg %ss %s(近 %d 筆)" % (b["recent_ttfb_avg_s"],
                                                         _ttfb_bar(b["recent_ttfb_avg_s"]),
                                                         b["recent_ttfb_n"]))
        elif b["avg_ttfb_s"] is not None:
            r3.append("首字終身均值 %ss(含探測;無近期窗欄位=router 較舊)" % b["avg_ttfb_s"])
        if b.get("dreq"):
            r3.append("本窗轉發 +%d" % b["dreq"])
        if b["state"] == "down" and b.get("down_remaining_s") is not None:
            r3.append("約 %ds 後自動重試(可能更早恢復)" % b["down_remaining_s"])
        if b["borrow"]:
            r3.append(_c(b["borrow"], "1;33", color))
        if r3:
            row += "\n    " + " · ".join(r3)
        L.append(row)
    # 事件行(F4 找回):最近 3 條,FAILDOWN/恢復/搬遷各自具名時刻。
    for ev in (model.get("events_log") or [])[-3:]:
        _lbl = {"down": "DOWN", "up": "恢復", "migrate": "搬遷 ×%d" % (ev.get("n") or 1)}.get(ev.get("kind"))
        if _lbl is None:
            continue
        _nm = cfg["names"].get(ev.get("id"), ev.get("id"))
        _ts = ev.get("t")
        _tm = time.strftime("%H:%M:%S", time.localtime(_ts)) if isinstance(_ts, (int, float)) else "?"
        col_ev = "1;31" if ev.get("kind") == "down" else ("1;33" if ev.get("kind") == "migrate" else "1;32")
        L.append(_c("  事件 %s %s %s" % (_tm, _nm, _lbl), col_ev, color))
    if model.get("instance") == "changed":
        L.append("")
        L.append(_c("(偵測到 router 實例更換:計數倒退、版本變或 started_at 跳變>5s -- 速率與窗口從頭預熱)", "90", color))
    return L

# ---------------------------------------------------------------- 输出模式

def _print_lines(L):
    for line in L:
        print(line)


# ---------------------------------------------------------------- 固定框重繪引擎(v0.2.0)
# 教義:只用絕對歸位(ESC[H);禁發相對游標移動(ESC[<n>A/B)——源碼+行為雙測鎖
# (tests_rmon.TestFrameEngine)。每拍重新歸位 = 每拍自我修復,誤差不可能累積。

_RX_SGR = re.compile(r"\x1b\[[0-9;]*m")   # 串流中唯一的 escape 來源是自家 _c(資料面已被 clean() 剝光 ESC)


def _clip(s, cols):
    """可見寬用 dw()(全角=2)裁到 cols;SGR 整段跳過、不准攔腰剪;
    截斷補誠實標記 `…`(與 clean 的 [截斷] 同族:截了要看得出來)+ 一律 reset。"""
    if dw(_RX_SGR.sub("", s)) <= cols:
        return s
    mark = "…"
    budget, vis, n, i = cols - 1, [], 0, 0
    while i < len(s):
        m = _RX_SGR.match(s, i)
        if m:
            vis.append(m.group(0)); i = m.end(); continue
        cw = 2 if unicodedata.east_asian_width(s[i]) in ("W", "F") else 1
        if n + cw > budget:
            break
        vis.append(s[i]); n += cw; i += 1
    return "".join(vis) + mark + "\x1b[0m"


def fit_lines(L, cols):
    """render 的邏輯行 → 物理行:先攤平行內嵌 `\\n`(禮讓閘行),再逐行裁寬。
    框行數 = len(回傳清單),這是行數算式的輸入契約。"""
    out = []
    for logical in L:
        for ph in str(logical).split("\n"):
            out.append(_clip(ph, cols))
    return out


class _Frame:
    """固定框原地重繪:游標絕對歸位 + 逐行 EL + 尾行不換行。
    只准在「已驗證吃得到 VT 的真實 console」路徑上使用。不准出現相對游標移動。
    行數算式(可證):最後一行寫完即停 ⇒ 游標停第 N 行行尾;殘行擦除只在縮框時
    發生,擦除後總行數 = 上一拍行數 ≤ 終端行數 ⇒ 永不越過視窗底、永不捲動。"""

    def __init__(self, out=None):
        self.out = out if out is not None else sys.stdout
        self.rows = 0            # 上一拍拍出幾物理行
        self.first = True

    def draw(self, lines):       # lines:已裁寬的物理行(list[str]),不含尾換行
        buf = ["\x1b[H"]
        for i, ln in enumerate(lines):
            if i:
                buf.append("\r\n")
            buf.append(ln)
            buf.append("\x1b[K")             # 抹掉本行右側殘留(上一拍較長的尾巴)
        if self.first:
            buf.append("\x1b[J")             # 首拍:框以下的橫幅殘字,清一次
            self.first = False
        else:
            for _ in range(max(0, self.rows - len(lines))):
                buf.append("\r\n\x1b[K")     # 上一拍多出來的行整行擦掉
        self.rows = len(lines)
        self.out.write("".join(buf))
        self.out.flush()


def _term_size():
    """終端尺寸測試縫(供 monkeypatch):回 (cols, rows);get_terminal_size 失敗自返慣例值。"""
    ts = shutil.get_terminal_size((88, 24))
    return ts.columns, ts.lines


def _live_wait(interval):
    """等鍵測試縫(v0.1.4 do_live 內圈的純搬移,行為等價):0.15s 輪詢 q/r。
    回 "q"(離開)、"r"(立刻補一拍)、None(節奏到)。無 msvcrt(非 nt)就乾等。"""
    waited = 0.0
    while waited < interval:
        try:
            import msvcrt
            if msvcrt.kbhit():
                ch = msvcrt.getwch().lower()
                if ch == "q":
                    return "q"
                if ch == "r":
                    return "r"
        except ImportError:
            pass
        time.sleep(0.15)
        waited += 0.15
    return None


def _frame_probe():
    """能力探測測試縫,回 (可原地重繪?, VT 輸出已讀回確認?)。
    nt:GetConsoleMode 讀回成功才算吃 VT(只信讀回,不信 SetConsoleMode 的 rc);
    POSIX:tty 即假設吃 VT(非主戰場)。非 console(redirect/pipe)→ (False, False)。"""
    if os.name == "nt":
        vt = _console_nice(True, want_vt=True)
        return vt, vt
    return bool(sys.stdout and sys.stdout.isatty()), True


def _warn_stderr(msg):
    """降級宣告走 stderr:stdout 保持與 v0.1.4 逐字元相容(`live > log` 存檔用途
    一個位元都不多),人類的終端仍然看得到這句。寫不进就算,不許反殺主流程。"""
    try:
        sys.stderr.write(msg)
        sys.stderr.flush()
    except Exception:
        pass


def _snapshot_state(cfg):
    try:
        snap = fetch(cfg)
    except Dead as d:
        return None, d, None
    now = time.time()
    prev = cache_load(cfg)
    model = build(snap, prev, now)
    cache_save(cfg, model)
    return model, None, snap

# ---------------------------------------------------------------- diagnose

def do_diagnose(cfg, full=False):
    model, dead, _ = _snapshot_state(cfg)
    out = {"rmon": VERSION, "ts": time.strftime("%F %T")}
    if full:
        out["target"] = "%s:%s" % (cfg["host"], cfg["port"])
    else:                              # 去識別化:貼群求援不帶實址(R1-A/B/F5)
        out["target_kind"] = "loopback" if _is_loopback_host(cfg["host"]) else "remote"
    if dead is not None:
        out["reach"] = dead.kind
        out["note"] = "router 摸不到,以下是監控側事實"
        print(json.dumps(out, ensure_ascii=True, indent=2))
        return 0
    out["reach"] = "ok"
    out["router_version"] = model.get("router_ver")
    out["uptime_s"] = model.get("uptime_s")
    out["status_interval"] = model.get("status_interval")
    out["ledger"] = model.get("ledger")
    out["tok_s_est"] = model.get("tok_s_est")         # 估算腿(僅 JSON 判讀,非屏上口徑)
    out["live_bytes_s"] = model.get("live_bytes_s")   # 即時腿 PLAIN 位元組率(DV-R28/F4)
    out["hist"] = model.get("hist") or []             # 算力趨勢 ring(判讀用)
    # 去識別化地圖(DV-R29/L1b-P2-2 改判 P1):事件與盒行同一張 box-A 表 --
    # 非 --full 預設輸出即貼群求援 artifact,真實盒名不得混入;--full 保留。
    _alias = {}
    for _i, _b0 in enumerate(model["boxes"]):
        _alias[_b0["id"]] = ("box-" + (chr(ord("A") + _i) if _i < 26 else str(_i + 1))) if not full else _b0["id"]
    _ev_out = []
    for _ev in (model.get("events_log") or [])[-30:]:
        if full:
            _ev_out.append(_ev)
        else:
            _ev2 = dict(_ev)
            if "id" in _ev2:
                _ev2["id"] = _alias.get(_ev2.get("id"), "box-?")   # 換拍的盒:圖外永不裸出
            _ev_out.append(_ev2)
    out["events_log"] = _ev_out
    boxes = []
    for i, b in enumerate(model["boxes"]):
        disp = _alias[b["id"]]
        row = {"id": disp, "state": b["state"], "inflight": b["inflight"],
               "max_inflight": b["max_inflight"], "serving": b["serving"], "queued": b["queued"],
               "gate": b["gate"], "gate_ev": b.get("gate_ev"), "ext_streak": b["ext_streak"],
               "decode_tok_s": b["decode_tok_s"],
               "tok_s_now": b.get("tok_s_now"),        # 秒級即時槽(DV-R29/F6,/converged 判讀腿)
               "live_bytes_s": b.get("live_bytes_s"),
               "gpu_util_pct": b["gpu_util_pct"], "recent_ttfb_n": b["recent_ttfb_n"],
               "recent_ttfb_avg_s": b["recent_ttfb_avg_s"], "recent_ttfb_p95_s": b["recent_ttfb_p95_s"],
               "has_api_key": b["has_api_key"], "loopback": b["loopback"]}
        if full:
            row["url"] = b["url"]
        boxes.append(row)
    out["boxes"] = boxes
    print(json.dumps(out, ensure_ascii=True, indent=2))
    return 0

# ---------------------------------------------------------------- replay / live / once

def _replay_ticks(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read(10 * 1024 * 1024)
    except OSError as exc:
        # L1b-2:缺檔與損壞同門同句級 -- 具名一句、不吐 traceback(對稱律)
        raise SystemExit("replay 檔讀不進去(開不起來:%s):%s"
                         % (clean(str(exc))[:80], path))
    try:
        return [json.loads(text)]
    except ValueError:
        pass
    ticks = []
    for ln in text.splitlines():
        ln = ln.strip()
        if ln:
            try:
                ticks.append(json.loads(ln))
            except ValueError:
                continue
    if not ticks:
        raise SystemExit("replay 檔讀不進去(既不是單一 JSON 也不是 JSONL 拍序列):%s" % path)
    return ticks


def _tick_prev(model, ts):
    return {"ts": ts, "ver": model.get("router_ver"), "requests": model.get("requests"),
            "started_at": model.get("started_at"),
            "ledger_total": (model.get("ledger") or {}).get("total"),
            "hist": list(model.get("hist") or [])[-40:],
            "events_log": list(model.get("events_log") or [])[-30:],
            "boxes": _persist_boxes(model)}


def do_replay(cfg, path, color, verbose=False):
    ticks = _replay_ticks(path)
    prev = None
    now = time.time()
    base = now - 2.0 * len(ticks)
    model = None
    for i, t in enumerate(ticks):
        model = build(t, prev, base + 2.0 * i)
        prev = _tick_prev(model, base + 2.0 * i)
    _print_lines(render(model, cfg, color=color, replay=True, verbose=verbose))
    print("")
    print("(回放 %d 拍;回放模式不碰網路、不碰操作,重播完就結束)" % len(ticks))
    return 0


def do_once(cfg, color, verbose=False):
    model, dead, _ = _snapshot_state(cfg)
    _print_lines(render(model or {}, cfg, color=color, dead=dead, verbose=verbose))
    return 0 if dead is None else 2


def do_live(cfg, interval, color, verbose=False, watch=None):
    """常駐面板。v0.2.0:VT 讀回確認的終端走「固定框原地重繪」;其餘環境逐字元
    回到 v0.1.4 追加(降級=最壞情況就是今天)。逃生門 `RMON_NO_FRAME=1`:能力
    俱全也自願退回追加(含 v0.1.4 的每拍 2J 節奏)。
    值守單鉤子(刀3,D3'/D''):watch=None(今日語意,footer 逐字元不動);非 None 時
    每拍對面板快照訊號調 watch.on_tick(kind|None),回條并入 footer(框+追加兩路)。
    rmon 對 watch 只認 on_tick/cancel_pending(源碼鎖罩);宿主爆炸只退出值守並誠實
    宣告 -- 面板必须說話(F1),比照幀 fail-safe 的降級哲學。"""
    no_frame = bool(os.environ.get("RMON_NO_FRAME"))
    frame_on, vt_ok = _frame_probe()
    frame_on = frame_on and not no_frame
    if color and not vt_ok:
        # 誠實降色:VT 未讀回確認就發 SGR = 賭終端吃裸 escape(R1-A/F11);不賭。
        # 這同時轉正 M0 latent 缺口:--color 開 VT 的承諾自此真的生效(讀回為準)。
        _warn_stderr("(此終端未讀回確認 VT:色彩強制關閉,改素色。)\n")
        color = False
    if not frame_on:
        _warn_stderr("(此終端不支援原地重繪:逐拍追加,同 v0.1.4。)\n")
    full_clear = color and not frame_on   # v0.1.4 鎖:有色+無框(RMON_NO_FRAME 路徑)才每拍 2J 清屏
    entered_frame = frame_on
    foot = "q 離開 · r 立刻刷新 · 關窗就關窗(無值守承諾)"
    fr = _Frame() if frame_on else None
    if entered_frame:
        sys.stdout.write("\x1b[?25l")      # 游標碼綁 frame_on(比舊「綁 color」更嚴)
    try:
        while True:
            model, dead, _ = _snapshot_state(cfg)
            if watch is not None:
                try:
                    note = watch.on_tick(dead.kind if dead is not None else None)
                except Exception:
                    # rmon 側兜底(比照幀 fail-safe,D3'):宿主異常=值守退出並宣告,
                    # 面板續跑;footer 自此退回未值守承諾(逐字元=如實,不裝還在守)
                    _warn_stderr("(值守鉤子異常:值守就此退出,面板續跑;重開窗再武裝。)\n")
                    watch = None
                    foot = "q 離開 · r 立刻刷新 · 關窗就關窗(無值守承諾)"
                else:
                    foot = "q 離開 · r 立刻刷新 · 窗開值守:" + str(note)
            if frame_on:
                cols, rows = _term_size()
                L = render(model or {}, cfg, width=min(cols, 100), color=color, dead=dead,
                           verbose=verbose)
                phys = fit_lines(L, cols)
                phys.append(_clip(foot, cols))
                if len(phys) > rows:
                    # 高度不足:寧可退化成會滾,不可截掉帳目燈(誠實教義);下拍自癒接管
                    print("(視窗高度不足:本拍追加輸出;拉高視窗即回復原地重繪)")
                    _print_lines(phys)
                    sys.stdout.flush()
                    fr.rows = 0
                    fr.first = True   # 追加過=框以下又有了字:復原拍必須再清一次框下(P1§3.6 首拍重置)
                else:
                    # 中途縮窗:舊行數以現高為帽,殘行擦除永不走 LF 過視窗底
                    # (「永不捲動」的行數算式由此恢复完整:行間 LF + 擦除 ≤ rows-1)
                    fr.rows = min(fr.rows, rows)
                    try:
                        fr.draw(phys)
                    except Exception:
                        # 框壞最多退回今天,不許把 tick 迴圈炸成 traceback 瀑佈(cp950 fail-safe)
                        print("(重繪失敗:本拍起轉追加,同 v0.1.4。)")
                        _print_lines(phys)
                        sys.stdout.flush()
                        frame_on = False   # full_clear 不動:降級不回頭補 2J 閃爍
            else:
                L = render(model or {}, cfg, color=color, dead=dead, verbose=verbose)
                if full_clear:
                    sys.stdout.write("\x1b[H\x1b[2J")
                _print_lines(L)
                sys.stdout.write("\n" + foot + "\n")
                sys.stdout.flush()
            if _live_wait(interval) == "q":
                cancel = getattr(watch, "cancel_pending", None)
                if cancel is not None:
                    cancel()      # 等待拍間按 q=使用者離上面板優先(D''1 兩段式觸發)
                return 0
    except KeyboardInterrupt:
        return 0
    finally:
        if entered_frame:
            sys.stdout.write("\x1b[0m\r\n\x1b[?25h")   # 出框儀式:reset、落一行、還游標
        elif color:
            sys.stdout.write("\x1b[0m\x1b[?25h\n")     # v0.1.4 逐字元鎖(R1-A/F11)
        sys.stdout.flush()
        if os.name == "nt":
            _console_nice(False)

# ---------------------------------------------------------------- 控制台


_SAVED_MODE = [None]


def _console_nice(on, want_vt=False):
    """live/選單期間關掉本窗快速編輯/游標並(若要 VT)開 VT 輸出(R1-A/F11);
    退出全部還原原值。本檔 ctypes 只准出現在這裡與 VT 開啟的分工內。
    回傳 = 「VT 輸出位已開啟」的讀回事實(v0.2.0 固定框的能力閘;on=False、
    stdout 非 console、或讀回失敗一律 False —— SetConsoleMode 成功不等於 VT
    開成,只信 GetConsoleMode 的讀回)。want_vt 舊名 want_color,語意升格:
    「這條流會發 escape」(要色或重繪皆算)——escape 只進已驗證吃 VT 的流。"""
    vt_ok = False
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k32.GetConsoleMode(h, ctypes.byref(mode)):
            QE, INS, VT = 0x0040, 0x0020, 0x0004
            if on:
                _SAVED_MODE[0] = mode.value
                newm = mode.value & ~QE & ~INS
                if want_vt:
                    newm |= VT                 # legacy cmd --color / live 框:先開 VT 再談 escape
                if k32.SetConsoleMode(h, newm):
                    back = ctypes.c_uint32()
                    if want_vt and k32.GetConsoleMode(h, ctypes.byref(back)):
                        vt_ok = bool(back.value & VT)   # 讀回閘:證明吃 VT 的終端才收 escape
            elif _SAVED_MODE[0] is not None:
                k32.SetConsoleMode(h, _SAVED_MODE[0])
                _SAVED_MODE[0] = None
    except Exception:
        pass
    return vt_ok

# ---------------------------------------------------------------- main

def main(argv=None):
    try:                     # 編碼防呆:cp950 等小編碼下 ≈/● 只能降級,不准崩潰
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(prog="rmon", description="Strata router 唯讀監控面板(零 POST、零金鑰、零告警)")
    ap.add_argument("cmd", nargs="?", default="once", choices=["once", "live", "diagnose"])
    ap.add_argument("--replay", metavar="FILE", help="回放 JSON 單拍或 JSONL 拍序列(同一條 build 管線)")
    ap.add_argument("--full", action="store_true", help="diagnose 出實址與真實盒名(預設去識別化)")
    ap.add_argument("--ascii", action="store_true", help="強制純 ASCII(無色)")
    ap.add_argument("--color", action="store_true", help="強制開色(legacy cmd 會順手開 VT 輸出)")
    ap.add_argument("--interval", type=float, help="live 更新秒數(預設 monitor.json 或 2s)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="加映詳細列(GPU %%、盒上線時長)——默認面板只留決策欄位(F3b)")
    a = ap.parse_args(argv)
    color = (not a.ascii) and (a.color or _term_ok(False))
    if a.replay:
        cfg = {"host": "-", "port": 0, "mode": "friend", "names": {}, "interval": INTERVAL_DEF}
        return do_replay(cfg, a.replay, color, verbose=a.verbose)
    try:
        cfg = load_cfg()
    except ConfigError as exc:
        print(str(exc))
        return 2
    if a.cmd == "diagnose":
        return do_diagnose(cfg, full=a.full)
    if a.cmd == "live":
        return do_live(cfg, a.interval or cfg["interval"], color, verbose=a.verbose)
    return do_once(cfg, color, verbose=a.verbose)


if __name__ == "__main__":
    sys.exit(main())
