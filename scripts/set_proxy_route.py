#!/usr/bin/env python3
"""Switch the FreeRDP proxy graphics route in a proxy config.ini.

Routes:
  direct   - [Channels] GFX=true, Microsoft::Windows::RDS::Graphics in Passthrough
             (RDPGFX channel is forwarded without decoding/re-encoding)
  reencode - [Channels] GFX=false, Graphics removed from Passthrough
             (proxy negotiates classic GDI updates and re-encodes them)

Default is a dry-run printing a unified diff.  Use --apply to write the file
with a timestamped backup next to it.  Restart freerdp-proxy after applying.
The gate-side config.json already selects the route; keep both consistent.
"""
import argparse
import difflib
import os
import re
import shutil
import stat
import sys
import tempfile
import time

GRAPHICS = "Microsoft::Windows::RDS::Graphics"


def switch_route(text, route):
    """Return config text switched to route ('direct' or 'reencode')."""
    if route not in ("direct", "reencode"):
        raise ValueError("route must be 'direct' or 'reencode'")
    lines = text.splitlines(keepends=True)
    start = end = None
    for i, line in enumerate(lines):
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            if start is not None:
                end = i
                break
            if s[1:-1].strip().lower() == "channels":
                start = i
    if start is None:
        raise ValueError("no [Channels] section in config")
    if end is None:
        end = len(lines)
    block = lines[start + 1:end]
    nl = "\r\n" if any(x.endswith("\r\n") for x in block) else "\n"
    gfx_idx = pass_idx = None
    for j, raw in enumerate(block):
        stripped = raw.strip()
        if not stripped or stripped[0] in "#;" or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        k = key.strip().lower()
        if k == "passthroughisblacklist" and val.strip().lower() in ("true", "1", "yes"):
            raise ValueError("PassthroughIsBlacklist=true is not supported by this helper")
        if k == "gfx":
            gfx_idx = j
        elif k == "passthrough":
            pass_idx = j

    def comma_list(v):
        return [x.strip() for x in v.split(",") if x.strip()]

    if pass_idx is not None:
        try:
            _, val = block[pass_idx].strip().split("=", 1)
        except ValueError:
            val = ""
        tokens = comma_list(val)
        if route == "direct":
            if GRAPHICS not in tokens:
                tokens.append(GRAPHICS)
        else:
            tokens = [t for t in tokens if t != GRAPHICS]
        if tokens != comma_list(val):
            block[pass_idx] = "Passthrough=" + ",".join(tokens) + nl
    elif route == "direct":
        block.append("Passthrough=" + GRAPHICS + nl)

    gfx_value = "true" if route == "direct" else "false"
    if gfx_idx is not None:
        if block[gfx_idx].strip().split("=", 1)[-1].strip().lower() != gfx_value:
            block[gfx_idx] = "GFX=" + gfx_value + nl
    else:
        block.append("GFX=" + gfx_value + nl)

    return "".join(lines[:start + 1] + block + lines[end:])


def main(argv=None):
    p = argparse.ArgumentParser(description="Switch FreeRDP proxy graphics route (direct/reencode)")
    p.add_argument("route", choices=("direct", "reencode"))
    p.add_argument("--config", default="/opt/freerdp335/etc/config.ini")
    p.add_argument("--apply", action="store_true", help="write changes (default: dry-run diff)")
    args = p.parse_args(argv)
    try:
        with open(args.config, "r", encoding="utf-8", newline="") as f:
            old = f.read()
    except OSError as e:
        print("cannot read config: %s" % e, file=sys.stderr)
        return 1
    try:
        new = switch_route(old, args.route)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    if new == old:
        print("already on route %s; no changes" % args.route)
        return 0
    sys.stdout.writelines(difflib.unified_diff(old.splitlines(True), new.splitlines(True),
                                              fromfile=args.config, tofile=args.config + " (%s)" % args.route))
    if not args.apply:
        print("\nDry-run: add --apply to write (backup will be created).")
        return 0
    backup = args.config + ".bak-route-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(args.config, backup)
    d = os.path.dirname(os.path.abspath(args.config))
    fd, tmp = tempfile.mkstemp(prefix=".config-route-", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
            f.write(new)
        os.chmod(tmp, stat.S_IMODE(os.stat(args.config).st_mode))
        os.replace(tmp, args.config)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    print("\nApplied route %s; backup: %s" % (args.route, backup))
    print("Restart freerdp-proxy to activate; keep gate config route=%s." % args.route)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
