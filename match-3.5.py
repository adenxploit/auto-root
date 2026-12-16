#!/usr/bin/env python3
import json, sys, subprocess

def parse_ver(v):
    parts = v.split(".")
    return tuple(int(x) for x in parts[:3] if x.isdigit())

def in_range(ver, vmin, vmax):
    v = parse_ver(ver)
    if vmin and v < parse_ver(vmin):
        return False
    if vmax and v > parse_ver(vmax):
        return False
    return True

def check_prereq(prereq, env):
    for p in prereq:
        if p == "userns" and env["userns"] != "1":
            return False
        if p == "mmap_min_addr_zero" and env["mmap_min_addr"] not in ("0", "4096"):
            return False
        if p == "pkexec_suid" and env["pkexec_suid"] != 1:
            return False
        if p == "algif_aead" and env["algif_aead"] == 0:
            return False
        if p == "nf_tables" and env["nf_tables"] == 0:
            return False
    return True

def main():
    with open("cves.json") as f:
        cves = json.load(f)

    out = subprocess.check_output(["bash", "detect.sh"]).decode()
    env = json.loads(out)

    print("[*] Kernel: {}".format(env['kernel']))
    print("[*] userns={} mmap_min_addr={} pkexec_suid={}".format(
        env['userns'], env['mmap_min_addr'], env['pkexec_suid']))
    print()

    matches = []
    for cve in cves:
        if not in_range(env["kernel"], cve.get("kernel_min"), cve.get("kernel_max")):
            continue
        if not check_prereq(cve.get("prereq", []), env):
            continue
        matches.append(cve)

    if not matches:
        print("[!] Tidak ada kandidat CVE yang cocok.")
        return

    print("[+] Kandidat exploit:")
    for c in matches:
        panic = " [PANIC!]" if c.get("panic") else ""
        print("  - {} ({}){}".format(c['id'], c['name'], panic))
        print("      path: {}".format(c['exploit_path']))
        print("      notes: {}".format(c.get('notes','')))
        print()

if __name__ == "__main__":
    main()
