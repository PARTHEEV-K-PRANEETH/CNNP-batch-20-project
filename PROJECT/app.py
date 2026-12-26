import csv
import io
import json
import time
from ipaddress import IPv4Address, IPv4Network
import streamlit as st
from network import (SCENARIOS, DEMO_SUBNET, group_devices, conflicts, simulate,
                     scan_network, suggest_unused, ping_host, evaluate, interfaces)
from storage import save_scan, event_history, verify_event, recent_scans

st.set_page_config(page_title="IP Conflict Monitor", page_icon="🌐", layout="wide")
st.markdown("""<style>
[data-testid="stAppViewContainer"] {background: #f3f6fb;}
[data-testid="stSidebar"] {background: #11253e;}
[data-testid="stSidebar"] * {color: #e8f0fa;}
[data-testid="stSidebar"] input, [data-testid="stSidebar"] [role="combobox"] * {color: #152c46;}
[data-testid="stMetric"] {background: white; padding: 18px; border: 1px solid #dce5f2; border-radius: 12px;}
.block-container {padding-top: 2rem;}
</style>""", unsafe_allow_html=True)

st.sidebar.title("Network Monitor")
st.sidebar.caption("CNNP · IPv4 / ARP")
mode = st.sidebar.radio("Operating mode", ["Simulation", "Live ARP"])
if mode == "Simulation":
    scenario = st.sidebar.selectbox("Demonstration scenario", list(SCENARIOS), index=1)
    segment = DEMO_SUBNET
    key = (mode, scenario)
else:
    scenario = None
    subnet = st.sidebar.text_input("Authorized IPv4 subnet", "192.168.1.0/24")
    authorized = st.sidebar.checkbox("I have permission to scan this subnet")
    try:
        segment = str(IPv4Network(subnet, strict=False))
    except ValueError:
        segment = subnet
    iface = st.sidebar.text_input("Interface (optional)", help="Leave blank to use Scapy's default network interface.")
    if st.sidebar.button("List interfaces"):
        try:
            st.sidebar.write(interfaces())
        except Exception as exc:
            st.sidebar.error(str(exc))
    rounds = st.sidebar.slider("ARP scan rounds", 1, 5, 2)
    key = (mode, segment, iface)

if st.session_state.get("configuration") != key:
    st.session_state.update(configuration=key, groups=None, corrected={}, duration=0.0, error=None)


def perform_scan():
    if mode == "Live ARP" and not authorized:
        raise ValueError("Confirm authorization before scanning.")
    start = time.perf_counter()
    observations = simulate(scenario, st.session_state.corrected) if mode == "Simulation" else scan_network(segment, iface, rounds)
    groups = group_devices(observations)
    elapsed = time.perf_counter() - start
    save_scan(mode, segment, groups, elapsed)
    st.session_state.update(groups=groups, duration=elapsed, error=None)
    return groups


def run_scan():
    try:
        with st.spinner("Collecting IPv4 / MAC observations..."):
            return perform_scan()
    except Exception as exc:
        st.session_state.error = str(exc)
        return None


st.title("IP Address Conflict Detection & Resolution")
st.caption("Discover local devices, identify overlapping IPv4 assignments and verify corrective actions.")
if mode == "Simulation":
    st.info("Simulation mode · controlled virtual devices. No traffic is sent to your network.")
else:
    st.warning("Live ARP requires Scapy, administrator privileges and an authorized local IPv4 subnet. Windows also requires Npcap.")
left, right = st.columns([1, 1])
if left.button("Run network scan", type="primary", use_container_width=True):
    run_scan()
if right.button("Reset demonstration", disabled=mode != "Simulation", use_container_width=True):
    st.session_state.update(groups=None, corrected={}, duration=0.0, error=None)
    run_scan()
if st.session_state.error:
    st.error(st.session_state.error)

groups = st.session_state.groups
current = conflicts(groups or {})
metrics = st.columns(4)
metrics[0].metric("Discovered devices", sum(map(len, (groups or {}).values())))
metrics[1].metric("IPv4 addresses", len(groups or {}))
metrics[2].metric("Active conflicts", len(current))
metrics[3].metric("Scan / detection time", f"{st.session_state.duration * 1000:.2f} ms")
monitor, resolution, history, evaluation = st.tabs(["Device inventory", "Resolution", "Scan & alert history", "Evaluation"])

with monitor:
    if groups is None:
        st.info("Run a scan to discover devices and inspect address mappings.")
    elif not groups:
        st.warning("No ARP replies were received. The network state is unknown.")
    else:
        if current:
            st.error(f"Conflict alert: {len(current)} duplicate IPv4 address(es) detected on {segment}.")
        else:
            st.success("No duplicate IPv4 address was observed in this scan.")
        st.dataframe([{"IPv4 address": ip, "MAC address": mac, "Status": "CONFLICT" if ip in current else "Unique"} for ip, macs in groups.items() for mac in macs], use_container_width=True, hide_index=True)
        st.subheader("Conflict evidence")
        for ip, macs in current.items():
            st.error(f"{ip} · {len(macs)} responding MAC addresses")
            st.code("\n".join(macs))

with resolution:
    st.subheader("Guided conflict resolution")
    if not current:
        st.info("Scan for duplicate IP addresses to display actionable evidence.")
    for ip, macs in current.items():
        with st.expander(f"Resolve {ip}", expanded=True):
            st.write("Observed MAC addresses", ", ".join(macs))
            st.markdown("1. Identify both devices using their MAC addresses.\n2. Check router DHCP leases and static address settings.\n3. Renew the DHCP lease or assign an administrator-approved unused address.\n4. Re-scan, then verify connectivity to both devices.")
            candidate = suggest_unused(segment, groups)
            if candidate:
                st.caption(f"Unobserved candidate: {candidate}. Confirm against DHCP reservations and actual device settings before assigning it.")
            if mode == "Simulation":
                movable = [mac for mac in macs if mac in {m for _, m in SCENARIOS[scenario]}]
                if movable:
                    with st.form(f"fix-{ip}"):
                        mac = st.selectbox("Virtual device to move", movable)
                        new_ip = st.text_input("New IPv4 address", candidate or "")
                        confirm = st.checkbox("Approve virtual address change")
                        submitted = st.form_submit_button("Apply simulated correction and re-scan")
                        if submitted:
                            try:
                                new_address = IPv4Address(new_ip)
                                network = IPv4Network(segment)
                                if not confirm or new_address not in network.hosts() or str(new_address) in groups:
                                    raise ValueError("Approve the change and select an unused host address in the subnet.")
                                st.session_state.corrected[mac] = str(new_address)
                                run_scan()
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))
            else:
                st.caption("Make the approved change on the affected device or DHCP server, then verify below.")
    st.subheader("Verification")
    if st.session_state.get("verification_notice"):
        st.success(st.session_state.pop("verification_notice"))
    open_events = [event for event in event_history(mode, segment) if event["status"] == "Open"]
    if not open_events:
        st.info("No open alerts are awaiting verification.")
    for event in open_events:
        with st.expander(f"Verify alert #{event['id']} · {event['ip']}"):
            affected_macs = json.loads(event["macs"])
            st.write("Previously observed:", ", ".join(affected_macs))
            if st.button("Fresh scan and connectivity check", key=f"verify-{event['id']}"):
                fresh = run_scan()
                if fresh is not None:
                    locations = {mac: [ip for ip, macs in fresh.items() if mac in macs] for mac in affected_macs}
                    unique = all(len(ips) == 1 and len(fresh[ips[0]]) == 1 for ips in locations.values())
                    if unique:
                        if mode == "Simulation":
                            success = True
                            note = "Simulated connectivity passed for all affected devices: " + str(locations)
                        else:
                            results = [(ips[0], *ping_host(ips[0])) for ips in locations.values()]
                            success = all(item[1] for item in results)
                            note = "\n".join(f"{ip}: {'Reachable' if ok else 'No reply'}\n{output}" for ip, ok, output in results)
                        if success:
                            verify_event(event["id"], note)
                            st.session_state.verification_notice = "Conflict corrected and connectivity verified."
                            st.rerun()
                        else:
                            st.warning("Address mapping is unique, but connectivity could not be confirmed.")
                        st.code(note)
                    else:
                        st.warning("Verification inconclusive. The conflict persists or an affected device was not observed.")

with history:
    st.subheader("Administrator alert history")
    events = event_history()
    if events:
        display = [{**event, "macs": ", ".join(json.loads(event["macs"]))} for event in events]
        st.dataframe(display, hide_index=True, use_container_width=True)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(display[0]))
        writer.writeheader()
        writer.writerows(display)
        st.download_button("Download alert history CSV", buffer.getvalue(), "conflict-history.csv", "text/csv")
    else:
        st.info("Detected conflicts will appear here.")
    st.subheader("Recent scan snapshots")
    st.dataframe([{"Scan ID": scan["id"], "Mode": scan["mode"], "Segment": scan["segment"], "Time (UTC)": scan["scanned_at"], "Duration (ms)": round(scan["duration"] * 1000, 3), "Addresses": len(json.loads(scan["observations"]))} for scan in recent_scans()], hide_index=True, use_container_width=True)

with evaluation:
    st.subheader("Controlled scenario evaluation")
    st.caption("Measures simulated detection, false alerts and recovery. Live ARP timing depends on the network.")
    if st.button("Run all controlled scenarios", type="primary"):
        st.session_state.evaluation = evaluate()
    if "evaluation" in st.session_state:
        rows = st.session_state.evaluation
        st.dataframe(rows, hide_index=True, use_container_width=True)
        expected = sum(row["Expected"] for row in rows)
        st.metric("Detection success", f"{100 * sum(row['True positives'] for row in rows) / expected:.0f}%")
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        st.download_button("Download evaluation results", buffer.getvalue(), "evaluation.csv", "text/csv")
    st.markdown("**Manual baseline** — use `arp -a` or `ip neigh`, inspect DHCP leases and compare MAC addresses in Wireshark. Record the time to identify each duplicate, then compare against the automated scan using the same controlled live test cases.")
