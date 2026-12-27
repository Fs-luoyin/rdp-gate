#!/usr/bin/env python3
"""Read-only stats/events summary of the RDP gate log. Run on VPS via ssh from hinas admin server.
Usage: python3 stats.py [--hours N] [--events M]
"""
import json, sys, time, collections
from datetime import datetime, timezone, timedelta

LOG = "/var/log/rdp-gate.log"
TZ = timezone(timedelta(hours=8))


def parse_args(argv):
    hours = 24
    events = 40
    i = 1
    while i < len(argv):
        if argv[i] == "--hours" and i + 1 < len(argv):
            hours = float(argv[i + 1]); i += 2
        elif argv[i] == "--events" and i + 1 < len(argv):
            events = int(argv[i + 1]); i += 2
        else:
            i += 1
    return hours, events


def main():
    hours, n_events = parse_args(sys.argv)
    cutoff = datetime.now(TZ) - timedelta(hours=hours)
    cut_iso = cutoff.strftime("%Y-%m-%dT%H:%M:%S")
    verdicts = collections.Counter()
    usernames = collections.Counter()
    src_ips = collections.Counter()
    events_hist = collections.Counter()
    per_hour = collections.Counter()      # rejections by hour
    wl_hits = 0
    total_lines = 0
    bad_json = 0
    recent = collections.deque(maxlen=max(1, n_events))
    whitelist_ips = collections.Counter()
    first_ts = None
    last_ts = None
    for line in open(LOG, errors="replace"):
        if '"ts"' not in line:
            continue
        try:
            j = json.loads(line)
        except Exception:
            bad_json += 1
            continue
        ts = j.get("ts", "")
        if first_ts is None or ts < first_ts:
            first_ts = ts
        if last_ts is None or ts > last_ts:
            last_ts = ts
        if ts < cut_iso:
            continue
        total_lines += 1
        ev = j.get("event", "")
        events_hist[ev] += 1
        if ev == "ntlm_type3":
            v = j.get("verdict", "?")
            verdicts[v] += 1
            usernames[j.get("username", "?")] += 1
            src_ips[j.get("src_ip", "?")] += 1
            per_hour[ts[:13]] += 1
            if j.get("whitelist_hit"):
                wl_hits += 1
                whitelist_ips[j.get("src_ip", "?")] += 1
            # keep recent: brief record
            recent.append({
                "ts": ts, "event": ev, "src_ip": j.get("src_ip"), "username": j.get("username"),
                "verdict": v, "whitelist_hit": bool(j.get("whitelist_hit")), "mode": j.get("mode"),
            })
        elif ev in ("splice", "splice_closed", "relay_t1", "relay_upstream", "client_pubkeyauth",
                    "client_verify", "pc_type2", "pc_type3", "upstream_tls", "whitelist_io_fail",
                    "fatal", "bad_tpkt") and len(recent) < n_events:
            pass
        # also include recent notable events (not just ntlm_type3)
        if ev in ("splice", "splice_closed", "relay_t1", "fatal"):
            recent.append({
                "ts": ts, "event": ev, "src_ip": j.get("src_ip"), "username": j.get("username"),
                "verdict": j.get("verdict"), "result": j.get("result"), "detail": j.get("detail") or j.get("mode"),
                "client_to_pc": j.get("client_to_pc"), "pc_to_client": j.get("pc_to_client"),
            })

    # fill missing hours in the window with 0 -> continuous chart
    if per_hour:
        from datetime import datetime as _dt
        first = cutoff.replace(minute=0, second=0, microsecond=0)
        last = _dt.now(TZ).replace(minute=0, second=0, microsecond=0)
        filled = []
        cur = first
        while cur <= last:
            key = cur.strftime("%Y-%m-%dT%H")
            filled.append((key, per_hour.get(key, 0)))
            cur = cur + timedelta(hours=1)
        per_hour = filled

    out = {
        "ok": True,
        "hours": hours,
        "generated_at": datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "log_first_ts": first_ts,
        "log_last_ts": last_ts,
        "total_lines_in_window": total_lines,
        "bad_json": bad_json,
        "verdicts": dict(verdicts),
        "whitelist_hits": wl_hits,
        "whitelist_ips": whitelist_ips.most_common(10),
        "distinct_src_ips": len(src_ips),
        "top_src_ips": src_ips.most_common(12),
        "top_usernames": usernames.most_common(12),
        "events": events_hist.most_common(20),
        "per_hour": per_hour,
        "recent": list(recent)[-n_events:],
    }
    sys.stdout.write(json.dumps(out, ensure_ascii=False))


if __name__ == "__main__":
    main()
