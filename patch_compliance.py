#!/usr/bin/env python3
"""Build an offline patch compliance dashboard from inventory and policy exports."""
import argparse
from collections import Counter
import csv
from datetime import date
from html import escape
from io import StringIO
import json
from pathlib import Path
import re
import sys

MAX_FILE = 1024 * 1024
PATCH = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,63}")
HEADER = ["asset_id", "platform", "observed_on", "installed_patches"]


def date_value(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", raw):
        raise ValueError("dates must use YYYY-MM-DD")
    return date.fromisoformat(raw)


def label(raw):
    if not isinstance(raw, str) or not 1 <= len(raw.strip()) <= 120:
        raise ValueError("labels need 1–120 characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise ValueError("label contains a control character")
    return raw.strip()


def patch(raw):
    if not isinstance(raw, str):
        raise ValueError("patch identifier must be a string")
    key = raw.strip().upper()
    if not PATCH.fullmatch(key):
        raise ValueError("invalid patch identifier")
    return key


def read_bounded(path):
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path.name}: input exceeds 1 MiB")
    return data.decode("utf-8-sig")


def load_policy(text):
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("policy must be an object")
    platforms = data.get("platforms")
    age = data.get("max_inventory_age_days")
    if type(age) is not int or not 1 <= age <= 365:
        raise ValueError("max_inventory_age_days must be 1–365")
    if not isinstance(platforms, dict) or not platforms:
        raise ValueError("policy needs at least one platform")
    parsed = {}
    for platform, records in platforms.items():
        p = label(platform)
        if p in parsed or not isinstance(records, list) or not records:
            raise ValueError("each platform needs a unique name and at least one required patch")
        parsed[p] = {}
        for row in records:
            if not isinstance(row, dict):
                raise ValueError("patch rule must be an object")
            key = patch(row.get("patch_id"))
            if key in parsed[p]:
                raise ValueError(f"duplicate policy patch: {key}")
            parsed[p][key] = date_value(row.get("due"))
    return age, parsed


def load_inventory(text):
    reader = csv.DictReader(StringIO(text, newline=""), strict=True)
    if reader.fieldnames != HEADER:
        raise ValueError("expected CSV columns in order: " + ",".join(HEADER))
    seen = set()
    devices = []
    for row in reader:
        if any(v is None for v in row.values()) or None in row:
            raise ValueError(f"line {reader.line_num}: wrong number of columns")
        asset = label(row["asset_id"])
        if asset in seen:
            raise ValueError(f"duplicate asset ID: {asset}")
        seen.add(asset)
        raw = row["installed_patches"].strip()
        installed = {patch(p) for p in raw.split(";")} if raw else set()
        devices.append((asset, label(row["platform"]), date_value(row["observed_on"]), installed))
    if not devices:
        raise ValueError("inventory has no devices")
    return devices


def evaluate(policy, devices, as_of):
    max_age, platforms = policy
    results = []
    for asset, platform, observed, installed in sorted(devices):
        stale = (as_of - observed).days > max_age
        future = observed > as_of
        rules = platforms.get(platform)
        missing, pending = [], []
        if future or stale or rules is None:
            status = "unknown"
        else:
            for key, due in sorted(rules.items()):
                if key not in installed:
                    (missing if due <= as_of else pending).append(key)
            status = "noncompliant" if missing else "compliant"
        results.append({
            "asset_id": asset, "platform": platform, "observed_on": observed.isoformat(),
            "status": status, "missing_due": missing, "pending": pending,
            "reasons": [key for key, flag in (
                ("inventory_is_future_dated", future), ("inventory_is_stale", stale),
                ("platform_not_in_policy", rules is None)) if flag],
        })
    c = Counter(row["status"] for row in results)
    known = c["compliant"] + c["noncompliant"]
    return {
        "as_of": as_of.isoformat(), "device_count": len(results),
        "compliant": c["compliant"], "noncompliant": c["noncompliant"], "unknown": c["unknown"],
        "compliance_percent_known": round(c["compliant"] * 100 / known, 1) if known else None,
        "devices": results,
    }


def html(view):
    def e(val):
        return escape(str(val), quote=True)
    rate = view["compliance_percent_known"]
    rate_text = "not available" if rate is None else f"{rate:.1f}%"
    cols = ["asset_id", "platform", "observed_on", "status", "missing_due", "pending", "reasons"]
    body = []
    for row in view["devices"]:
        values = [", ".join(row[key]) if isinstance(row[key], list) else row[key] for key in cols]
        body.append(f'<tr class="{e(row["status"])}">' +
                    "".join(f"<td>{e(v)}</td>" for v in values) + "</tr>")
    headers = "".join(f'<th scope="col">{e(k.replace("_", " ").title())}</th>' for k in cols)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Patch Compliance Dashboard</title>
<style>
body{{font:1rem system-ui,sans-serif;max-width:75rem;margin:2rem auto;padding:0 1rem;color:#172132}}
table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #a1a9b3;text-align:left;padding:.6rem}}
th{{background:#edf2fa}} .noncompliant{{background:#ffe7e7}} .unknown{{background:#fff4d9}}
.scroll{{overflow:auto}} .summary{{display:flex;gap:1.25rem;flex-wrap:wrap}} dt{{font-weight:bold}} dd{{margin:0}}
</style></head><body><main>
<h1>Patch Compliance Dashboard</h1><p>As of {e(view["as_of"])} · Compliance among known devices: {e(rate_text)}</p>
<dl class="summary"><div><dt>Total</dt><dd>{e(view["device_count"])}</dd></div>
<div><dt>Compliant</dt><dd>{e(view["compliant"])}</dd></div>
<div><dt>Noncompliant</dt><dd>{e(view["noncompliant"])}</dd></div>
<div><dt>Unknown</dt><dd>{e(view["unknown"])}</dd></div></dl>
<p>Unknown devices are excluded from the rate. A missing patch becomes due on its policy deadline.</p>
<div class="scroll"><table><thead><tr>{headers}</tr></thead><tbody>{''.join(body)}</tbody></table></div>
</main></body></html>"""


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("policy", type=Path, help="JSON patch policy")
    cli.add_argument("inventory", type=Path, help="CSV inventory export")
    cli.add_argument("--as-of", type=date_value, default=date.today())
    cli.add_argument("--format", choices=("html", "json"), default="html")
    cli.add_argument("--fail-on", choices=("none", "noncompliant", "any-issue"), default="none")
    args = cli.parse_args(argv)
    try:
        report = evaluate(load_policy(read_bounded(args.policy)),
                          load_inventory(read_bounded(args.inventory)), args.as_of)
    except (OSError, ValueError, csv.Error, RecursionError) as exc:
        print(f"Cannot build dashboard: {exc}", file=sys.stderr)
        return 2
    print(html(report) if args.format == "html" else json.dumps(report, indent=2))
    if args.fail_on != "none" and (report["noncompliant"] or
                                  (args.fail_on == "any-issue" and report["unknown"])):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
