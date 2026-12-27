#!/usr/bin/env python3
"""Check a Jharokha Tickets (fictional) cloud network plan.

Usage (from the folder that holds network-plan.json):
    python tools/check_plan.py network-plan.json existing-networks-normalised.csv

The checker reads capacity.csv, required-flows.csv and existing-networks.csv from
the folder one level above tools/ (your repository root). It prints one PASS or
FAIL line per check and exits with code 0 only when every check passes.

It tells you WHAT is wrong, not what the right design is. Many different plans
can pass. Standard library only (Python 3.9+).
"""
from __future__ import annotations

import argparse
import csv
import fnmatch
import hashlib
import ipaddress
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GROWTH = 1.3
RESERVED = 5
SMALLEST_PREFIX = 28
INTERNET_SAMPLE = ipaddress.ip_address("198.51.100.77")
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
VPC_RULES = {
    "prod": ("in-west-1", [16]),
    "dr": ("in-south-1", [16]),
    "staging": ("in-west-1", [17, 18]),
    "shared": ("in-west-1", [20, 21, 22]),
}
EXACT_TARGETS = {"igw", "tgw", "peer-prod-dr", "pcx-payments"}

results: list[tuple[bool, str, str]] = []


def report(ok: bool, code: str, text: str) -> None:
    results.append((ok, code, text))


def net(text: str, strict: bool = True):
    return ipaddress.ip_network(str(text).strip(), strict=strict)


def usable(n) -> int:
    return n.num_addresses - RESERVED


def need_hosts(peak: int) -> int:
    return math.ceil(round(peak * GROWTH, 6))


def min_prefix(peak: int) -> int:
    need = need_hosts(peak)
    for p in range(SMALLEST_PREFIX, 15, -1):
        if 2 ** (32 - p) - RESERVED >= need:
            return p
    return 16


def first_host(n):
    # cloud reserves the first four addresses, so test the first address a VM could get
    return n.network_address + 4 if n.num_addresses > 8 else n.network_address + 1


def load_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


# --------------------------------------------------------------------------- N1
def check_normalised(norm_path: Path) -> dict:
    ids = [r["id"].strip() for r in load_csv(ROOT / "existing-networks.csv")]
    hashes = json.loads((Path(__file__).resolve().parent / "existing-hashes.json").read_text(encoding="utf-8"))["rows"]
    if not norm_path.exists():
        report(False, "N1", f"{norm_path.name} not found")
        return {}
    rows = load_csv(norm_path)
    got: dict[str, list] = {}
    problems = []
    for r in rows:
        ex = (r.get("id") or "").strip()
        raw = (r.get("cidrs") or "").replace(",", " ").split()
        try:
            nets = sorted((net(c) for c in raw), key=lambda n: (int(n.network_address), n.prefixlen))
        except ValueError as e:
            problems.append(f"{ex}: {e}")
            continue
        if ex in got:
            problems.append(f"{ex}: listed twice (put every CIDR for one id on one row, separated by spaces)")
            continue
        got[ex] = nets
    missing = [i for i in ids if i not in got and not any(p.startswith(i + ":") for p in problems)]
    extra = [i for i in got if i not in ids]
    wrong = []
    for i in ids:
        if i in got:
            text = i + "|" + " ".join(str(n) for n in got[i])
            if hashlib.sha256(text.encode("ascii")).hexdigest() != hashes.get(i):
                wrong.append(i)
    ok = not (missing or extra or wrong or problems)
    detail = f"{len(ids) - len(missing) - len(wrong) - len(problems)}/{len(ids)} rows match"
    if missing:
        detail += f"; missing: {', '.join(missing)}"
    if extra:
        detail += f"; unknown ids: {', '.join(extra)}"
    if wrong:
        detail += f"; do not match: {', '.join(wrong)}"
    if problems:
        detail += "; " + "; ".join(problems)
    report(ok, "N1", "existing networks normalised: " + detail)
    return got


# --------------------------------------------------------------------------- plan
def main() -> int:
    ap = argparse.ArgumentParser(description="Check a Jharokha cloud network plan.")
    ap.add_argument("plan", nargs="?", default="network-plan.json")
    ap.add_argument("normalised", nargs="?", default="existing-networks-normalised.csv")
    args = ap.parse_args()
    plan_path, norm_path = Path(args.plan), Path(args.normalised)

    existing = check_normalised(norm_path)
    all_existing = [(i, n) for i, ns in existing.items() for n in ns]

    try:
        plan = json.loads(plan_path.read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        print(f"FAIL  plan file not found: {plan_path}")
        return 1
    except json.JSONDecodeError as e:
        print(f"FAIL  {plan_path.name} is not valid JSON: {e}")
        return 1

    # ---- A1 aggregate
    agg = None
    try:
        agg = net(plan.get("cloud_aggregate", ""))
        msgs = []
        if agg.prefixlen != 14:
            msgs.append(f"is a /{agg.prefixlen}, must be exactly one /14")
        if not any(agg.subnet_of(p) for p in PRIVATE):
            msgs.append("is not inside private RFC 1918 space")
        hits = [i for i, n in all_existing if agg.overlaps(n)]
        if hits:
            msgs.append("overlaps existing networks " + ", ".join(sorted(set(hits))))
        report(not msgs, "A1", f"cloud_aggregate {agg} " + ("; ".join(msgs) if msgs else "is a free private /14"))
    except ValueError as e:
        report(False, "A1", f"cloud_aggregate is not a valid network address: {e}")

    # ---- A2 VPCs
    vpcs: dict[str, dict] = {}
    vpc_nets: dict[str, object] = {}
    msgs = []
    for v in plan.get("vpcs", []):
        name = v.get("name")
        if name in vpcs:
            msgs.append(f"VPC {name} defined twice")
        vpcs[name] = v
    if set(vpcs) != set(VPC_RULES):
        msgs.append(f"VPC names must be exactly {sorted(VPC_RULES)}, found {sorted(map(str, vpcs))}")
    for name, (region, prefixes) in VPC_RULES.items():
        v = vpcs.get(name)
        if not v:
            continue
        if v.get("region") != region:
            msgs.append(f"{name} must be in {region}")
        try:
            n = net(v.get("cidr", ""))
            vpc_nets[name] = n
            if n.prefixlen not in prefixes:
                msgs.append(f"{name} is /{n.prefixlen}; allowed: " + ", ".join(f"/{p}" for p in prefixes))
        except ValueError as e:
            msgs.append(f"{name} CIDR invalid: {e}")
    report(not msgs, "A2", "VPC names, regions and sizes" + (": " + "; ".join(msgs) if msgs else " are as required"))

    # ---- A3 VPCs inside aggregate, no overlap, no overlap with existing
    msgs = []
    if agg is None or set(vpc_nets) != set(VPC_RULES):
        msgs.append("cannot check yet: fix the aggregate and all four VPC CIDRs first (A1, A2)")
    names = list(vpc_nets)
    for a in names:
        if agg is not None and not vpc_nets[a].subnet_of(agg):
            msgs.append(f"{a} {vpc_nets[a]} is not inside the aggregate")
        hits = [i for i, n in all_existing if vpc_nets[a].overlaps(n)]
        if hits:
            msgs.append(f"{a} overlaps {', '.join(sorted(set(hits)))}")
        for b in names:
            if a < b and vpc_nets[a].overlaps(vpc_nets[b]):
                msgs.append(f"{a} and {b} overlap")
    report(not msgs, "A3", "VPCs sit inside the aggregate without overlaps" + (": " + "; ".join(msgs) if msgs else ""))

    # ---- capacity / required subnets
    cap = load_csv(ROOT / "capacity.csv")
    required = {}
    tiers_by_env: dict[str, set] = {}
    for c in cap:
        for z in c["zones"].split():
            required[f"{c['env']}-{c['tier']}-{z}"] = (c["env"], c["tier"], z, int(c["peak_hosts_per_zone"]))
        tiers_by_env.setdefault(c["env"], set()).add(c["tier"])

    subnets: dict[str, dict] = {}
    msgs = []
    for vname, v in vpcs.items():
        for s in v.get("subnets", []):
            sname = s.get("name")
            if sname in subnets:
                msgs.append(f"{sname} defined twice")
            s = dict(s)
            s["_vpc"] = vname
            subnets[sname] = s
    missing = sorted(set(required) - set(subnets))
    extra = sorted(set(map(str, subnets)) - set(required))
    for sname, s in subnets.items():
        if sname in required:
            env, tier, zone, _ = required[sname]
            if s["_vpc"] != env or s.get("tier") != tier or s.get("zone") != zone:
                msgs.append(f"{sname} must be in VPC {env} with tier {tier} and zone {zone}")
    if missing:
        msgs.append(f"missing {len(missing)}: " + ", ".join(missing))
    if extra:
        msgs.append("not in capacity.csv: " + ", ".join(extra))
    report(not msgs, "S1", f"all {len(required)} required subnets present" if not msgs else "; ".join(msgs))

    # ---- S2 containment and tier blocks
    sub_nets: dict[str, object] = {}
    msgs = []
    tier_blocks: dict[tuple, object] = {}
    for vname, v in vpcs.items():
        tb = {k: val for k, val in (v.get("tier_blocks") or {}).items()}
        want = tiers_by_env.get(vname, set())
        if set(tb) != want:
            msgs.append(f"{vname} tier_blocks must have exactly the tiers {sorted(want)}")
        for t, cidr in tb.items():
            try:
                n = net(cidr)
                tier_blocks[(vname, t)] = n
                if vname in vpc_nets and not n.subnet_of(vpc_nets[vname]):
                    msgs.append(f"tier block {vname}/{t} {n} is outside VPC {vname}")
            except ValueError as e:
                msgs.append(f"tier block {vname}/{t}: {e}")
        keys = [k for k in tier_blocks if k[0] == vname]
        for i, a in enumerate(keys):
            for b in keys[i + 1:]:
                if tier_blocks[a].overlaps(tier_blocks[b]):
                    msgs.append(f"tier blocks {a[1]} and {b[1]} overlap in {vname}")
    for sname, s in subnets.items():
        try:
            n = net(s.get("cidr", ""))
        except ValueError as e:
            msgs.append(f"{sname}: {e}")
            continue
        sub_nets[sname] = n
        v = s["_vpc"]
        if v in vpc_nets and not n.subnet_of(vpc_nets[v]):
            msgs.append(f"{sname} {n} is outside VPC {v}")
        blk = tier_blocks.get((v, s.get("tier")))
        if blk is not None and not n.subnet_of(blk):
            msgs.append(f"{sname} {n} is outside its tier block {blk}")
    report(not msgs, "S2", "subnets sit inside their VPC and tier block" + (": " + "; ".join(msgs) if msgs else ""))

    # ---- S3 overlaps
    msgs = []
    items = sorted(sub_nets.items())
    for i, (a, na) in enumerate(items):
        for b, nb in items[i + 1:]:
            if na.overlaps(nb):
                msgs.append(f"{a} {na} overlaps {b} {nb}")
    report(not msgs, "S3", "no two subnets overlap" + (": " + "; ".join(msgs[:6]) if msgs else ""))

    # ---- S4 sizing
    msgs = []
    for sname, n in sorted(sub_nets.items()):
        if sname not in required:
            continue
        peak = required[sname][3]
        need = need_hosts(peak)
        pmin = min_prefix(peak)
        if n.prefixlen > SMALLEST_PREFIX:
            msgs.append(f"{sname} is /{n.prefixlen}; the smallest subnet allowed is /{SMALLEST_PREFIX}")
        elif usable(n) < need:
            msgs.append(f"{sname} /{n.prefixlen} has {usable(n)} usable addresses, needs at least {need}")
        elif n.prefixlen < pmin - 1:
            msgs.append(f"{sname} /{n.prefixlen} is more than one size larger than needed")
    report(not msgs, "S4", "every subnet is big enough and not oversized" + (": " + "; ".join(msgs) if msgs else ""))

    # ---- R1 route table associations
    rts = plan.get("route_tables", [])
    assoc: dict[str, dict] = {}
    msgs = []
    seen_rt = set()
    for rt in rts:
        rname = rt.get("name")
        if rname in seen_rt:
            msgs.append(f"route table {rname} defined twice")
        seen_rt.add(rname)
        if rt.get("vpc") not in vpcs:
            msgs.append(f"{rname}: unknown vpc {rt.get('vpc')}")
        for sname in rt.get("subnets", []):
            if sname not in subnets:
                msgs.append(f"{rname}: unknown subnet {sname}")
                continue
            if subnets[sname]["_vpc"] != rt.get("vpc"):
                msgs.append(f"{rname}: {sname} is not in VPC {rt.get('vpc')}")
            if sname in assoc:
                msgs.append(f"{sname} is in two route tables ({assoc[sname]['name']}, {rname})")
            assoc[sname] = rt
    unassoc = sorted(s for s in subnets if s not in assoc)
    if unassoc:
        msgs.append("no route table for: " + ", ".join(unassoc))
    report(not msgs, "R1", "every subnet has exactly one route table" + (": " + "; ".join(msgs) if msgs else ""))

    # ---- R2 / R3 targets and destinations
    msgs2, msgs3 = [], []
    parsed_routes: dict[str, list] = {}
    for rt in rts:
        rname, vname = rt.get("name"), rt.get("vpc")
        zones_with_public = {s.get("zone") for s in subnets.values()
                             if s["_vpc"] == vname and s.get("tier") == "public"}
        pr = []
        dests = set()
        for r in rt.get("routes", []):
            tgt = str(r.get("target", ""))
            dest = r.get("destination", "")
            if tgt.startswith("nat-"):
                if tgt[4:] not in zones_with_public:
                    msgs2.append(f"{rname}: {tgt} needs a public subnet in zone {tgt[4:]} of VPC {vname}")
            elif tgt == "peer-prod-dr":
                if vname not in ("prod", "dr"):
                    msgs2.append(f"{rname}: peer-prod-dr only exists in prod and dr")
            elif tgt == "pcx-payments":
                if vname != "prod":
                    msgs2.append(f"{rname}: pcx-payments only exists in prod")
            elif tgt == "igw":
                if not zones_with_public:
                    msgs2.append(f"{rname}: igw needs a public tier")
            elif tgt != "tgw":
                msgs2.append(f"{rname}: unknown target '{tgt}'")
            try:
                n = net(dest)
            except ValueError as e:
                msgs3.append(f"{rname}: destination {dest!r}: {e}")
                continue
            if str(n) in dests:
                msgs3.append(f"{rname}: destination {n} listed twice")
            dests.add(str(n))
            if vname in vpc_nets and n.prefixlen > 0 and n.subnet_of(vpc_nets[vname]):
                msgs3.append(f"{rname}: {n} is inside its own VPC (the local route already covers it)")
            pr.append((n, tgt))
        parsed_routes[rname] = pr
    report(not msgs2, "R2", "route targets exist in their VPC" + (": " + "; ".join(msgs2) if msgs2 else ""))
    report(not msgs3, "R3", "route destinations are valid" + (": " + "; ".join(msgs3) if msgs3 else ""))

    # ---- F flows
    def lookup(sname: str, ip) -> str:
        v = subnets[sname]["_vpc"]
        if v in vpc_nets and ip in vpc_nets[v]:
            return "local"
        rt = assoc.get(sname)
        if rt is None:
            return "no-route"
        best = None
        for n, tgt in parsed_routes.get(rt.get("name"), []):
            if ip in n and (best is None or n.prefixlen > best[0].prefixlen):
                best = (n, tgt)
        return best[1] if best else "no-route"

    def destinations(to: str):
        if to == "internet":
            return [("internet", INTERNET_SAMPLE)]
        if to.startswith("EX"):
            return [(f"{to} {n}", first_host(n)) for n in existing.get(to, [])]
        if to.startswith("vpc:"):
            env = to[4:]
            return [(s, first_host(n)) for s, n in sorted(sub_nets.items()) if subnets[s]["_vpc"] == env]
        if to.startswith("tier:"):
            env, tier = to[5:].split("/")
            return [(s, first_host(n)) for s, n in sorted(sub_nets.items())
                    if subnets[s]["_vpc"] == env and subnets[s].get("tier") == tier]
        return []

    for f in load_csv(ROOT / "required-flows.csv"):
        srcs = sorted(s for s in subnets if fnmatch.fnmatch(s, f["from_subnets"]))
        dsts = destinations(f["to"])
        label = f"{f['from_subnets']} -> {f['to']} : {f['expect']}"
        if not srcs or not dsts:
            report(False, f["flow_id"], label + " (cannot test: missing subnets or normalised network)")
            continue
        bad = None
        for s in srcs:
            zone = subnets[s].get("zone")
            for dlabel, ip in dsts:
                got = lookup(s, ip)
                exp = f["expect"]
                if exp == "nat-same-zone":
                    ok = got == f"nat-{zone}"
                elif exp == "nat-any":
                    ok = got.startswith("nat-")
                elif exp == "no-private-path":
                    ok = got == "no-route" or got == "igw" or got.startswith("nat-")
                elif exp == "no-route":
                    ok = got == "no-route"
                else:
                    ok = got == exp
                if not ok and bad is None:
                    bad = f"{s} -> {ip} ({dlabel}) goes to {got}"
        report(bad is None, f["flow_id"], label + (f"   [{bad}]" if bad else ""))

    width = max(len(c) for _, c, _ in results)
    for ok, code, text in results:
        print(f"{'PASS' if ok else 'FAIL'}  {code.ljust(width)}  {text}")
    n_fail = sum(1 for ok, _, _ in results if not ok)
    print(f"RESULT: {len(results)} checks, {len(results) - n_fail} PASS, {n_fail} FAIL")
    return 0 if n_fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
