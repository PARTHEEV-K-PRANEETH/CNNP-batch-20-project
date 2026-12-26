"""Network discovery and controlled duplicate IPv4 scenarios."""
from collections import defaultdict
from ipaddress import IPv4Network, IPv4Address
import platform
import re
import subprocess
import time

SCENARIOS = {
    "Healthy network": [],
    "Single IP conflict": [("192.168.56.20", "02:00:00:00:00:99")],
    "Multiple IP conflicts": [("192.168.56.20", "02:00:00:00:00:99"), ("192.168.56.30", "02:00:00:00:00:98")],
}
BASE = [("192.168.56.1", "02:00:00:00:00:01"), ("192.168.56.10", "02:00:00:00:00:10"), ("192.168.56.20", "02:00:00:00:00:20"), ("192.168.56.30", "02:00:00:00:00:30")]
DEMO_SUBNET = "192.168.56.0/24"


def group_devices(observations):
    groups = defaultdict(set)
    for ip, mac in observations:
        groups[str(IPv4Address(ip))].add(mac.lower().replace("-", ":"))
    return {ip: sorted(groups[ip]) for ip in sorted(groups, key=IPv4Address)}


def conflicts(groups):
    return {ip: macs for ip, macs in groups.items() if len(macs) > 1}


def simulate(scenario, corrected):
    observations = BASE.copy()
    for ip, mac in SCENARIOS[scenario]:
        observations.append((corrected.get(mac, ip), mac))
    return observations


def scan_network(subnet, interface=None, rounds=2):
    network = IPv4Network(subnet, strict=False)
    if network.num_addresses > 1024:
        raise ValueError("Select a subnet of /22 or smaller (up to 1024 addresses).")
    if not 1 <= rounds <= 5:
        raise ValueError("Select one to five scan rounds.")
    from scapy.all import ARP, Ether, srp
    observations = []
    packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(network))
    for _ in range(rounds):
        answered, _ = srp(packet, timeout=2, retry=0, multi=True, iface=interface or None, verbose=False)
        for _, reply in answered:
            if reply.haslayer(ARP) and int(reply[ARP].op) == 2:
                ip = IPv4Address(reply[ARP].psrc)
                if ip in network:
                    observations.append((str(ip), reply[ARP].hwsrc))
    return observations


def interfaces():
    from scapy.all import get_if_list
    return get_if_list()


def suggest_unused(subnet, groups):
    network = IPv4Network(subnet, strict=False)
    return next((str(ip) for ip in network.hosts() if str(ip) not in groups), None)


def ping_host(ip):
    ip = str(IPv4Address(ip))
    args = ["ping", "-n", "3", "-w", "1000", ip] if platform.system() == "Windows" else ["ping", "-c", "3", "-W", "1", ip]
    try:
        result = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=12)
        output = result.stdout + result.stderr
        match = re.search(r"([\d.]+)%\s*(?:packet loss|loss)", output, re.IGNORECASE)
        loss = float(match.group(1)) if match else None
        received_reply = bool(re.search(r"\bttl[=\s:]", output, re.IGNORECASE))
        return result.returncode == 0 and received_reply and (loss is None or loss < 100), output
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)


def evaluate():
    rows = []
    for scenario, expected_pairs in SCENARIOS.items():
        start = time.perf_counter()
        observed = conflicts(group_devices(simulate(scenario, {})))
        elapsed_ms = (time.perf_counter() - start) * 1000
        expected = {ip for ip, _ in expected_pairs}
        detected = set(observed)
        corrections = {mac: f"192.168.56.{100 + index}" for index, (_, mac) in enumerate(expected_pairs)}
        after = group_devices(simulate(scenario, corrections))
        rows.append({"Scenario": scenario, "Expected": len(expected), "Detected": len(detected), "True positives": len(expected & detected), "False alerts": len(detected - expected), "Missed": len(expected - detected), "Detection time (ms)": round(elapsed_ms, 3), "Post-correction": "Pass" if not conflicts(after) and all(ip in after for ip in corrections.values()) else "Fail"})
    return rows
