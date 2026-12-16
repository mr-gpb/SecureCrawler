#!/usr/bin/env python3
"""SecureCrawler 1.1: organization-wide, scope-confirmed discovery and topology.

Only discovers explicitly authorized private IPv4 networks and collects fixed
read-only SSH evidence from user-selected management addresses. No port scan,
credential harvesting, exploitation, or external data transfer is performed.
"""
import argparse
import csv
import datetime as dt
import getpass
import html
import ipaddress
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
import shutil
import subprocess
import sys
import warnings
import webbrowser
import xml.etree.ElementTree as ET


ALLOWED = tuple(ipaddress.ip_network(x) for x in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))

SSH_COMMANDS = {
    "cdp": "show cdp neighbors detail",
    "lldp": "show lldp neighbors detail",
    "vlan": "show vlan brief",
    "mac": "show mac address-table dynamic",
    "trunk": "show interfaces trunk",
    "arp": "show ip arp",
    "routes": "show ip route connected",
    "route_table": "show ip route",
}

MAX_GUIDED_ADDRESSES = 16384


def parse_ssh_target(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Specify one exact private IPv4 management address.") from exc
    if not any(address in network for network in ALLOWED):
        raise argparse.ArgumentTypeError("SSH collection is limited to explicit private IPv4 addresses.")
    return str(address)


def collect_switch_ssh(source, known_hosts, out_dir):
    """Collect only predefined show commands; no credential guessing or configuration changes."""
    from netmiko import ConnectHandler
    from paramiko import HostKeys
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    states = []
    outputs = {}
    def state(command, status, evidence=""):
        states.append({"source_ip": source, "command": command, "status": status,
                       "timestamp_utc": timestamp, "evidence_file": evidence})
    try:
        keys = HostKeys(str(known_hosts))
        if not keys.lookup(source):
            state("SSH connection", "Skipped: host key not found in trusted known_hosts")
            print(f"Skipping {source}: its SSH identity has not been verified in your trusted host-key file.")
            print("Ask the network administrator to independently verify and register the device's SSH host fingerprint. SecureCrawler will not trust unknown keys automatically.")
            return outputs, states
    except Exception as exc:
        state("SSH connection", "Skipped: known_hosts could not be loaded")
        print(f"Could not load trusted host keys ({type(exc).__name__}).", file=sys.stderr)
        return outputs, states
    print(f"\nSTEP: Optional infrastructure login — {source}")
    print("Enter the EXISTING, authorized read-only SSH account for this router or switch.")
    print("This is not your Windows password, email password, or Wi-Fi password.")
    print("Do not create or guess a credential here. If you do not have a permitted device account, press Enter to skip.")
    print("The program runs only fixed read-only show commands. The username and password are not required for ordinary endpoint discovery.")
    username = input(f"Device SSH username (Enter to skip {source}): ").strip()
    if not username:
        state("SSH connection", "Skipped: no username entered")
        return outputs, states
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            print("Type the password belonging to that switch account. Nothing will appear as you type, which is normal.")
            password = getpass.getpass(f"Device SSH password for {source} (Enter without typing skips): ")
    except getpass.GetPassWarning:
        state("SSH connection", "Skipped: secure password prompt unavailable")
        return outputs, states
    if not password:
        state("SSH connection", "Skipped: no password entered")
        return outputs, states
    conn = None
    try:
        conn = ConnectHandler(device_type="cisco_ios", host=source, port=22,
                              username=username, password=password, use_keys=False,
                              allow_agent=False, ssh_strict=True, system_host_keys=False,
                              alt_host_keys=True, alt_key_file=str(known_hosts),
                              conn_timeout=12, auth_timeout=15, banner_timeout=15)
        state("SSH connection", "Connected with trusted host key")
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        evidence_dir = out_dir / "ssh_evidence" / f"{source}_{stamp}"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        for key, command in SSH_COMMANDS.items():
            print(f"  {command}", flush=True)
            try:
                output = conn.send_command(command, read_timeout=45,
                                           strip_prompt=True, strip_command=True)
                if not isinstance(output, str):
                    state(command, "Not collected: unexpected response format")
                    continue
                if re.search(r"(?mi)(?:^\s*%\s*(?:Invalid input|Ambiguous command|Incomplete command|Authorization failed|Command authorization failed)|command authorization failed|permission denied)", output):
                    state(command, "Not collected: command rejected or unauthorized")
                    continue
                if not output.strip():
                    state(command, "Not collected: empty response; previous evidence retained")
                    continue
                if re.search(r"(?i)--More--", output):
                    state(command, "Not collected: pagination remained active")
                    continue
                transcript = evidence_dir / f"{key}.txt"
                transcript.write_text(output, encoding="utf-8")
                outputs[key] = output
                state(command, "Collected", str(transcript.relative_to(out_dir)))
            except Exception as exc:
                state(command, f"Not collected: {type(exc).__name__}")
                print(f"    Command could not complete ({type(exc).__name__}).", file=sys.stderr)
                # Stop this session on a transport/read/storage error to avoid
                # misattributing delayed output to a subsequent command.
                break
    except Exception as exc:
        state("SSH session", f"Collection incomplete: {type(exc).__name__}")
        print(f"  SSH session did not complete ({type(exc).__name__}); no retry attempted.", file=sys.stderr)
    finally:
        password = None
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass
    return outputs, states


def parse_scope(value):
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if not any(net.subnet_of(parent) for parent in ALLOWED):
        raise argparse.ArgumentTypeError("Use an authorized RFC1918 IPv4 subnet.")
    if net.num_addresses > 512:
        raise argparse.ArgumentTypeError("Each scope must be /23 or smaller.")
    return net


def choose_windows_scope():
    """Read configured local IPv4 interfaces, then ask which private subnet to scan."""
    if sys.platform != "win32":
        raise ValueError("Automatic interface selection is supported on Windows in this version; use --scope elsewhere.")
    command = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
               "Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | "
               "Select-Object IPAddress,PrefixLength,InterfaceAlias | ConvertTo-Json -Compress")
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=20, check=True)
    records = json.loads(result.stdout.lstrip('\ufeff') or '[]')
    if isinstance(records, dict):
        records = [records]
    choices = {}
    excluded = []
    for item in records:
        try:
            interface = ipaddress.IPv4Interface(f'{item["IPAddress"]}/{item["PrefixLength"]}')
        except (KeyError, ValueError):
            continue
        network = interface.network
        if not any(network.subnet_of(parent) for parent in ALLOWED):
            continue
        alias = str(item.get("InterfaceAlias", "Unknown adapter"))
        if network.num_addresses > 512:
            excluded.append(f"{alias}: {network} (too broad for automatic discovery)")
            continue
        choices.setdefault(network, []).append(f"{alias}: {interface.ip}")
    if excluded:
        print("Larger local networks skipped; use an explicitly approved smaller scope if needed:")
        for item in excluded:
            print("  " + item)
    options = sorted(choices, key=lambda x: (int(x.network_address), x.prefixlen))
    if not options:
        raise ValueError("No eligible local private IPv4 subnet was found; use --scope with an authorized subnet.")
    print("\nLocal IPv4 interfaces (no scan has started):")
    for index, network in enumerate(options, start=1):
        print(f"  {index}. {network} | {'; '.join(choices[network])}")
    try:
        choice = int(input("Choose the authorized network number: ").strip())
    except (ValueError, EOFError) as exc:
        raise ValueError("No valid network was selected.") from exc
    if not 1 <= choice <= len(options):
        raise ValueError("Invalid network selection.")
    selected = options[choice-1]
    if input(f"Confirm you are authorized to discover {selected} [yes/no]: ").strip().lower() != "yes":
        raise ValueError("Discovery cancelled; authorization was not confirmed.")
    return [selected]


def parse_nmap(xml, net):
    root = ET.fromstring(xml)
    rows = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        addr = next((x for x in host.findall("address")
                     if x.get("addrtype") == "ipv4"), None)
        if addr is None or ipaddress.IPv4Address(addr.get("addr")) not in net:
            continue
        mac = next((x for x in host.findall("address")
                    if x.get("addrtype") == "mac"), None)
        rows.append({"ip": addr.get("addr"),
                     "mac": mac.get("addr", "Unknown") if mac is not None else "Unknown",
                     "vendor": mac.get("vendor", "Unknown") if mac is not None else "Unknown",
                     "evidence": status.get("reason", "Host discovery")})
    return sorted(rows, key=lambda h: ipaddress.IPv4Address(h["ip"]))


def discover(net, nmap_path):
    print(f"Discovering explicitly authorized subnet: {net}", flush=True)
    result = subprocess.run(
        [nmap_path, "-sn", "-n", "--max-retries", "1", "--max-rate", "60",
         "-oX", "-", str(net)],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=300, check=True)
    return parse_nmap(result.stdout, net)


def load_inventory(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("project") != "SecureCrawler" or not isinstance(data.get("networks"), list):
        raise ValueError("Not a SecureCrawler inventory JSON file.")
    for network in data["networks"]:
        net = ipaddress.IPv4Network(network["scope"])
        if not isinstance(network["hosts"], list):
            raise ValueError("Invalid host list in inventory.")
        for host in network["hosts"]:
            if ipaddress.IPv4Address(host["ip"]) not in net:
                raise ValueError("An inventory IP is outside its recorded subnet.")
            for key in ("mac", "vendor", "evidence"):
                host[key] = str(host.get(key, "Unknown"))
    return data


def read_transcript(path):
    payload = Path(path).read_bytes()
    if payload.startswith((b'\xff\xfe', b'\xfe\xff')):
        return payload.decode("utf-16", errors="replace")
    return payload.decode("utf-8-sig", errors="replace")


def parse_cdp(raw, source):
    """Import a user-provided Cisco show cdp neighbors detail transcript.

    A record without both port fields is not treated as a verified adjacency.
    A neighbor without an IPv4 address is retained by its advertised name.
    """
    source = str(ipaddress.IPv4Address(source))
    links = []
    for block in re.split(r"(?mi)^[ \t]*Device ID:[ \t]*", raw)[1:]:
        name = block.splitlines()[0].strip()
        ports = re.search(r"(?mi)^[ \t]*Interface:[ \t]*([^,\r\n]+),[ \t]*Port ID \(outgoing port\):[ \t]*([^\r\n]+)", block)
        if not name or not ports:
            continue
        address = re.search(r"(?mi)^[ \t]*(?:IP|IPv4) address:[ \t]*([0-9.]+)", block)
        remote_ip = ""
        if address:
            try:
                remote_ip = str(ipaddress.IPv4Address(address.group(1)))
            except ValueError:
                pass
        platform = re.search(r"(?mi)^[ \t]*Platform:[ \t]*([^,\r\n]+)", block)
        capabilities = re.search(r"(?mi)Capabilities:[ \t]*([^\r\n]+)", block)
        links.append({"source_ip": source, "neighbor_ip": remote_ip, "protocol":"CDP",
                      "neighbor_name": name, "local_port": ports.group(1).strip(),
                      "remote_port": ports.group(2).strip(),
                      "platform": platform.group(1).strip() if platform else "Unknown",
                      "capabilities": capabilities.group(1).strip() if capabilities else "Unknown",
                      "evidence": "CDP neighbor advertisement (imported transcript)"})
    return links


def parse_lldp(raw, source):
    """Parse Cisco-format LLDP detail exports; other vendors can provide inventory CSV."""
    source = str(ipaddress.IPv4Address(source))
    links = []
    for block in re.split(r"(?mi)^[ \t]*Local Intf:[ \t]*", raw)[1:]:
        port = block.splitlines()[0].strip()
        remote = re.search(r"(?mi)^[ \t]*Port id:[ \t]*([^\r\n]+)", block)
        chassis = re.search(r"(?mi)^[ \t]*Chassis id:[ \t]*([^\r\n]+)", block)
        name = re.search(r"(?mi)^[ \t]*System Name:[ \t]*([^\r\n]+)", block)
        address = re.search(r"(?mi)^[ \t]*(?:IP|IPv4)(?: address)?:[ \t]*([0-9.]+)", block)
        capability = re.search(r"(?mi)^[ \t]*Enabled Capabilities:[ \t]*([^\r\n]+)", block)
        description = re.search(r"(?mi)^[ \t]*System Description:[ \t]*\r?\n([^\r\n]+)", block)
        if not port or not remote:
            continue
        remote_ip = ""
        if address:
            try:
                remote_ip = str(ipaddress.IPv4Address(address.group(1)))
            except ValueError:
                pass
        label = name.group(1).strip() if name else (chassis.group(1).strip() if chassis else "Unidentified LLDP neighbor")
        links.append({"source_ip":source,"neighbor_ip":remote_ip,"neighbor_name":label,"protocol":"LLDP",
                      "local_port":port,"remote_port":remote.group(1).strip(),
                      "platform":description.group(1).strip() if description else "Unknown",
                      "capabilities":capability.group(1).strip() if capability else "Unknown",
                      "evidence":"LLDP neighbor advertisement (collected transcript)"})
    return links


def unique_links(links):
    found = {}
    for link in links:
        key = (link.get("protocol","CDP"),) + tuple(link[k] for k in ("source_ip", "local_port", "neighbor_name", "remote_port"))
        found[key] = link
    return list(found.values())


def normalize_mac(value):
    compact = re.sub(r"[:.\-]", "", str(value).strip()).lower()
    if re.fullmatch(r"[0-9a-f]{12}", compact):
        return ':'.join(compact[i:i+2] for i in range(0, 12, 2))
    return ""


def port_key(value):
    name = str(value).strip().lower().replace(" ", "")
    for original, short in (("twentyfivegige", "twe"), ("fortygigabitethernet", "fo"),
                            ("hundredgige", "hu"), ("tengigabitethernet", "te"),
                            ("gigabitethernet", "gi"), ("fastethernet", "fa"),
                            ("port-channel", "po"), ("ethernet", "eth")):
        if name.startswith(original):
            return short + name[len(original):]
    return name


def port_list(value):
    return re.findall(r"(?<!\w)(?:[A-Za-z][A-Za-z-]*\d+(?:[/.:]\d+)*|\d+/\d+)(?!\w)", value)


def parse_vlan(raw):
    """Parse standard Catalyst 'show vlan brief', including wrapped port rows."""
    rows = []
    for line in raw.splitlines():
        match = re.match(r"^\s*(\d{1,4})\s+(\S+)\s+(active|suspended|shutdown|act/\S+|sus/\S+)(?:\s+(.*))?$", line, re.I)
        if match:
            vlan = int(match.group(1))
            if 1 <= vlan <= 4094:
                rows.append({"vlan": vlan, "name": match.group(2), "status": match.group(3),
                             "listed_ports": port_list(match.group(4) or "")})
        elif rows and line.startswith((' ', '\t')) and re.fullmatch(r"[\s,A-Za-z0-9/.:\-]+", line):
            candidate = port_list(line)
            if candidate and all(re.match(r"[A-Za-z]+\d|[A-Za-z]+-\d|\d+/", p) for p in candidate):
                rows[-1]["listed_ports"].extend(candidate)
    for row in rows:
        row["listed_ports"] = list(dict.fromkeys(row["listed_ports"]))
    return rows


def parse_fdb(raw):
    """Parse dynamic MAC learning records from a Catalyst transcript."""
    rows = []
    seen = set()
    for line in raw.splitlines():
        match = re.match(r"^\s*\*?\s*(\d{1,4})\s+([0-9a-f.:-]+)\s+DYNAMIC\s+(.+?)\s*$", line, re.I)
        if not match:
            continue
        vlan = int(match.group(1))
        mac = normalize_mac(match.group(2))
        if not mac or not 1 <= vlan <= 4094:
            continue
        for port in port_list(match.group(3)):
            key = (vlan, mac, port_key(port))
            if key not in seen:
                seen.add(key)
                rows.append({"vlan": vlan, "mac": mac, "port": port, "type": "DYNAMIC"})
    return rows


def parse_trunks(raw):
    rows = {}
    allowed_section = False
    for line in raw.splitlines():
        stripped = line.strip()
        match = re.match(r"^(\S+)\s+(\S+)\s+(\S+)\s+(trunking|not-trunking)\s+(\d+)$", stripped, re.I)
        if match:
            port = match.group(1)
            rows[port_key(port)] = {"port": port, "mode": match.group(2), "encapsulation": match.group(3),
                                   "status": match.group(4), "native_vlan": int(match.group(5)), "allowed_vlans": "Not recorded"}
            continue
        if re.match(r"^Port\s+Vlans allowed on trunk\s*$", stripped, re.I):
            allowed_section = True
            continue
        if re.match(r"^Port\s+Vlans", stripped, re.I):
            allowed_section = False
        if allowed_section:
            match = re.match(r"^(\S+)\s+([\d,\-]+|all|none)$", stripped, re.I)
            if match and port_key(match.group(1)) in rows:
                rows[port_key(match.group(1))]["allowed_vlans"] = match.group(2)
    return list(rows.values())


def parse_arp(raw, source):
    rows = []
    source = str(ipaddress.IPv4Address(source))
    for line in raw.splitlines():
        match = re.match(r"^\s*Internet\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+|-)\s+([A-Fa-f0-9.:-]+)\s+ARPA(?:\s+(\S+))?\s*$", line, re.I)
        if not match:
            continue
        mac = normalize_mac(match.group(3))
        if not mac:
            continue
        try:
            ip = str(ipaddress.IPv4Address(match.group(1)))
        except ValueError:
            continue
        interface = match.group(4) or "Unknown"
        vlan_match = re.fullmatch(r"Vlan(\d+)", interface, re.I)
        rows.append({"source_ip": source, "ip": ip, "mac": mac, "age_minutes": match.group(2),
                     "interface": interface, "vlan": int(vlan_match.group(1)) if vlan_match else None})
    return rows


def parse_connected_routes(raw, source):
    """Collect Cisco C (connected) routes only. Never use them as scan permission."""
    source = str(ipaddress.IPv4Address(source))
    records = {}
    for line in raw.splitlines():
        match = re.match(r"^\s*C\s+(\d+\.\d+\.\d+\.\d+/\d{1,2})\s+is directly connected,\s*(\S+)\s*$", line, re.I)
        if not match:
            continue
        try:
            network = str(ipaddress.IPv4Network(match.group(1), strict=False))
        except ValueError:
            continue
        interface = match.group(2)
        records[(network, interface)] = {"source_ip": source, "scope": network, "interface": interface,
                                        "evidence": "Reported directly connected route"}
    return list(records.values())


def parse_routing_table(raw, source):
    """Read explicit Cisco IPv4 prefixes and reported next hops, not classful guesses."""
    source = str(ipaddress.IPv4Address(source))
    records = {}
    for line in raw.splitlines():
        match = re.match(r"^\s*([A-Za-z][A-Za-z0-9*+ ]{0,14}?)\s+(\d+\.\d+\.\d+\.\d+/\d{1,2})\s+(.+)$", line)
        if not match:
            continue
        code, prefix, remainder = match.group(1).strip(), match.group(2), match.group(3)
        if code == "L" or not re.match(r"^(?:C|S|R|B|D|O|i|E|H|M|N|U|o|P|A|L|V|a)", code):
            continue
        try:
            net = ipaddress.IPv4Network(prefix, strict=False)
        except ValueError:
            continue
        via = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", remainder)
        directly = re.search(r"\bis directly connected,\s*(\S+)", remainder, re.I)
        if not via and not directly:
            continue
        next_hop = via.group(1) if via else ""
        interface = directly.group(1) if directly else (re.search(r",\s*((?:Vlan|Gi|Te|Fa|Eth|GigabitEthernet|TenGigabitEthernet|Port-channel|Po)\S+)\s*$", remainder, re.I) or [None,""])[1]
        kind = "Connected" if code == "C" else "Reported routed prefix"
        records[(str(net),code,next_hop,interface)] = {"source_ip":source,"scope":str(net),"route_code":code,
             "next_hop":next_hop,"interface":interface,"evidence":kind+" (routing table)"}
    return list(records.values())


def correlate_switch(switch, inventory, links, arp):
    """Record learned egress ports and matching IP evidence, never assert cable attachment."""
    by_mac = defaultdict(list)
    for network in inventory:
        for host in network["hosts"]:
            mac = normalize_mac(host["mac"])
            if mac:
                by_mac[mac].append({"ip": host["ip"], "evidence": "Discovery inventory", "vendor": host["vendor"]})
    arp_by_mac = defaultdict(list)
    for item in arp:
        arp_by_mac[item["mac"]].append(item)
    trunk_ports = {port_key(t["port"]) for t in switch["trunks"] if t["status"].lower() == "trunking"}
    neighbor_ports = {port_key(link["local_port"]) for link in links if link["source_ip"] == switch["source_ip"]}
    vlan_ports = {v["vlan"]: {port_key(p) for p in v["listed_ports"]} for v in switch["vlans"]}
    learned_by_port = defaultdict(set)
    for row in switch["mac_entries"]:
        learned_by_port[port_key(row["port"])].add(row["mac"])
    for row in switch["mac_entries"]:
        port = port_key(row["port"])
        candidates = list(by_mac[row["mac"]])
        for item in arp_by_mac[row["mac"]]:
            if item["vlan"] is None or item["vlan"] == row["vlan"]:
                candidates.append({"ip": item["ip"], "evidence": f"ARP cache from {item['source_ip']} ({item['interface']}, age {item['age_minutes']})", "vendor": "Unknown"})
        unique = {(x["ip"], x["evidence"]): x for x in candidates}
        row["ip_evidence"] = list(unique.values())
        row["role_hint"] = ("Observed trunk; downstream path" if port in trunk_ports else
                            "CDP neighbor port; downstream path" if port in neighbor_ports else
                            "Multiple learned MACs; possible downstream path" if len(learned_by_port[port]) > 1 else
                            "Listed VLAN port; direct attachment unverified" if port in vlan_ports.get(row["vlan"], set()) else
                            "Learned egress; role unknown")
    return switch


def merge_ssh_evidence(source, outputs, states, links, arp, switches):
    """Replace only evidence successfully collected and parsed for the specified device."""
    parsed = {}
    if "cdp" in outputs:
        parsed["cdp"] = parse_cdp(outputs["cdp"], source)
    if "lldp" in outputs:
        parsed["lldp"] = parse_lldp(outputs["lldp"], source)
    if "vlan" in outputs:
        parsed["vlan"] = parse_vlan(outputs["vlan"])
    if "mac" in outputs:
        parsed["mac"] = parse_fdb(outputs["mac"])
    if "trunk" in outputs:
        parsed["trunk"] = parse_trunks(outputs["trunk"])
    if "arp" in outputs:
        parsed["arp"] = parse_arp(outputs["arp"], source)
    if "routes" in outputs:
        parsed["routes"] = parse_connected_routes(outputs["routes"], source)
    if "route_table" in outputs:
        parsed["route_table"] = parse_routing_table(outputs["route_table"], source)
    # A zero-row response can be legitimate or indicate an unsupported output
    # format. Retain earlier observations rather than silently replacing them.
    for key, rows in parsed.items():
        for record in states:
            if record["command"] == SSH_COMMANDS[key] and record["status"] == "Collected":
                record["parsed_rows"] = len(rows)
                if not rows:
                    record["status"] = "Collected; zero recognizable rows, prior evidence retained"
    if parsed.get("cdp"):
        links = [link for link in links if link["source_ip"] != source or link.get("protocol","CDP") != "CDP"] + parsed["cdp"]
    if parsed.get("lldp"):
        links = [link for link in links if link["source_ip"] != source or link.get("protocol","CDP") != "LLDP"] + parsed["lldp"]
    if parsed.get("arp"):
        arp = [item for item in arp if item["source_ip"] != source] + parsed["arp"]
    if any(parsed.get(key) for key in ("vlan", "mac", "trunk", "routes", "route_table")):
        switch = switches.setdefault(source, {"source_ip": source, "vlans": [], "mac_entries": [], "trunks": []})
        for raw_key, struct_key in (("vlan", "vlans"), ("mac", "mac_entries"), ("trunk", "trunks"), ("routes", "connected_routes"), ("route_table","routing_table")):
            if parsed.get(raw_key):
                switch[struct_key] = parsed[raw_key]
    return links, arp, switches


def make_adjacency(source, links):
    esc = lambda x: html.escape(str(x), quote=True)
    height = max(160, len(links) * 108 + 20)
    center = height / 2
    trunk_top = min(59, center)
    trunk_end = max(20 + (len(links)-1)*108 + 39, center)
    parts = [f'<svg viewBox="0 0 980 {height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="CDP-reported neighbor links">',
             f'<path d="M 244 {center} L 300 {center} M 300 {trunk_top} L 300 {trunk_end}" fill="none" stroke="#57c7b8" stroke-width="2.5"/>',
             f'<rect x="24" y="{center-35}" width="220" height="70" rx="9" fill="#0a6478" stroke="#50cad1"/>',
             f'<text x="134" y="{center-5}" text-anchor="middle" fill="#fff" font-size="16" font-weight="600">{esc(source)}</text>',
             f'<text x="134" y="{center+18}" text-anchor="middle" fill="#bed4e6" font-size="12">Reporting device (user provided)</text>']
    for i, link in enumerate(links):
        y = 20 + i * 108
        mid = y + 39
        parts.extend([f'<path d="M 300 {mid} L 360 {mid}" fill="none" stroke="#57c7b8" stroke-width="2.5"/>',
                      f'<rect x="360" y="{y}" width="600" height="86" rx="8" fill="#16354e" stroke="#4f8ab3"/>',
                      f'<text x="376" y="{y+20}" fill="#f1f6fa" font-size="15" font-weight="600">{esc(link["neighbor_name"][:70])}</text>',
                      f'<text x="376" y="{y+40}" fill="#bed4e6" font-size="12">IPv4: {esc(link["neighbor_ip"] or "not advertised")} | {esc(link["platform"][:44])}</text>',
                      f'<text x="376" y="{y+59}" fill="#87e5db" font-size="12">Local: {esc(link["local_port"])} | Remote: {esc(link["remote_port"])}</text>',
                      f'<text x="376" y="{y+77}" fill="#bed4e6" font-size="11">Capabilities: {esc(link["capabilities"][:65])} · {esc(link.get("protocol","CDP"))} advertisement</text>'])
    parts.append('</svg>')
    return ''.join(parts)


def make_vlan_diagram(switch):
    esc = lambda x: html.escape(str(x), quote=True)
    counts = Counter(row["vlan"] for row in switch["mac_entries"])
    rows = {row["vlan"]: row for row in switch["vlans"]}
    for vlan in counts:
        rows.setdefault(vlan, {"vlan": vlan, "name": "Not listed in VLAN export", "status": "Unknown", "listed_ports": []})
    all_vlans = sorted(rows)
    displayed = all_vlans[:40]
    if not displayed:
        return '<p class="muted">No VLAN evidence parsed for this reporting device.</p>'
    height = max(180, 86 * len(displayed) + 20)
    center = height / 2
    first, last = 55, 55 + (len(displayed)-1)*86
    parts = [f'<svg viewBox="0 0 980 {height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Reporting switch to VLAN membership">',
             f'<path d="M 244 {center} L 300 {center} M 300 {min(first,center)} L 300 {max(last,center)}" fill="none" stroke="#8fadc6" stroke-width="2" stroke-dasharray="5 4"/>',
             f'<rect x="24" y="{center-35}" width="220" height="70" rx="9" fill="#0a6478" stroke="#50cad1"/>',
             f'<text x="134" y="{center-5}" text-anchor="middle" fill="#fff" font-size="16" font-weight="600">{esc(switch["source_ip"])}</text>',
             f'<text x="134" y="{center+18}" text-anchor="middle" fill="#bed4e6" font-size="12">VLAN reporting device</text>']
    for i, vlan in enumerate(displayed):
        row = rows[vlan]
        y = 20 + i * 86
        mid = y + 35
        parts.extend([f'<path d="M 300 {mid} L 360 {mid}" fill="none" stroke="#8fadc6" stroke-width="2" stroke-dasharray="5 4"/>',
                      f'<rect x="360" y="{y}" width="600" height="70" rx="8" fill="#16354e" stroke="#4f8ab3"/>',
                      f'<text x="376" y="{y+22}" fill="#f1f6fa" font-size="16" font-weight="600">VLAN {vlan} · {esc(row["name"][:60])}</text>',
                      f'<text x="376" y="{y+43}" fill="#bed4e6" font-size="12">Status: {esc(row["status"])} | Listed ports: {len(row["listed_ports"])} | Dynamic MAC rows: {counts[vlan]}</text>'])
    parts.append('</svg>')
    if len(all_vlans) > len(displayed):
        parts.append(f'<p class="muted">Diagram shows {len(displayed)} of {len(all_vlans)} VLAN IDs; all parsed VLANs are shown in the tables below.</p>')
    return ''.join(parts)


def make_switch_section(switch):
    esc = lambda x: html.escape(str(x), quote=True)
    def row(values):
        return '<tr>' + ''.join(f'<td>{esc(value)}</td>' for value in values) + '</tr>'
    counts = Counter(item["vlan"] for item in switch["mac_entries"])
    vlan_rows = ''.join(row((v["vlan"], v["name"], v["status"], ', '.join(v["listed_ports"]) or "None listed", counts[v["vlan"]])) for v in switch["vlans"])
    trunk_rows = ''.join(row((t["port"], t["status"], t["native_vlan"], t["allowed_vlans"], t["encapsulation"])) for t in switch["trunks"])
    route_rows = ''.join(row((r["scope"], r["interface"], r["evidence"])) for r in switch.get("connected_routes", []))
    routing_rows = ''.join(row((r["scope"],r.get("route_code",""),r.get("next_hop","") or "On link",r.get("interface","") or "Unknown",r.get("evidence",""))) for r in switch.get("routing_table",[]))
    mac_rows = ''.join(row((m["vlan"], m["mac"], m["port"],
                           '; '.join(f'{x["ip"]} [{x["evidence"]}]' for x in m["ip_evidence"]) or "No matching IP evidence",
                           m["role_hint"])) for m in switch["mac_entries"])
    matched = sum(bool(m["ip_evidence"]) for m in switch["mac_entries"])
    return f'''<section><h2>VLAN and port evidence · {esc(switch["source_ip"])}</h2>
<p><b>{len(switch['vlans'])}</b> parsed VLANs · <b>{len(switch['trunks'])}</b> trunk records · <b>{len(switch['mac_entries'])}</b> dynamic MAC/port observations · <b>{matched}</b> with matching IP evidence</p>
{make_vlan_diagram(switch)}
<h3>VLAN configuration evidence</h3><table><thead><tr><th>VLAN</th><th>Name</th><th>Status</th><th>Listed ports</th><th>MAC rows</th></tr></thead><tbody>{vlan_rows}</tbody></table>
<h3>Trunk evidence</h3><table><thead><tr><th>Port</th><th>Status</th><th>Native VLAN</th><th>Allowed VLANs</th><th>Encapsulation</th></tr></thead><tbody>{trunk_rows}</tbody></table>
<h3>Reported directly connected subnets</h3><table><thead><tr><th>Network</th><th>Interface</th><th>Evidence</th></tr></thead><tbody>{route_rows}</tbody></table><p class="muted">A route establishes reported network reachability, not authorization to probe it or proof that every host responds.</p>
<h3>Reported known routes</h3><table><thead><tr><th>Prefix</th><th>Route code</th><th>Next hop</th><th>Interface</th><th>Evidence</th></tr></thead><tbody>{routing_rows}</tbody></table><p class="muted">Static and dynamic routes are candidates only. The default route is never scanned or expanded.</p>
<h3>Dynamic MAC-to-port and IP correlation</h3><p class="muted">A learned egress port can be an uplink. A matching IP is supporting evidence, not proof of a direct cable connection. ARP cache entries may be stale or represent other observations.</p>
<table class="inventory"><thead><tr><th>VLAN</th><th>MAC</th><th>Learned port</th><th>Matching IP evidence</th><th>Port role hint</th></tr></thead><tbody>{mac_rows}</tbody></table></section>'''


def make_collection_section(records):
    if not records:
        return '<section><h2>Automated SSH collection</h2><p class="muted">No SSH collection recorded. Existing inventory or manual imports are used.</p></section>'
    esc = lambda x: html.escape(str(x), quote=True)
    rows = ''.join('<tr>' + ''.join(f'<td>{esc(record.get(key, ""))}</td>' for key in
                                  ("source_ip", "command", "status", "parsed_rows", "timestamp_utc", "evidence_file")) + '</tr>' for record in records)
    return f'''<section><h2>Automated SSH collection evidence</h2><p class="muted">Only explicitly selected management addresses and fixed read-only show commands are used. If a command fails or is rejected, its earlier imported evidence is retained when available; check each status and collection timestamp before relying on it.</p>
<table><thead><tr><th>Switch</th><th>Command</th><th>Status</th><th>Parsed rows</th><th>UTC timestamp</th><th>Local transcript</th></tr></thead><tbody>{rows}</tbody></table></section>'''


def build_unified_topology(data, requested_root=None):
    """Merge address identities, logical memberships, and reported neighbor evidence."""
    nodes = {}
    edges = {}
    reporting = set()
    switch_strength = {}
    priorities = {"asset": 1, "unresolved": 1, "infrastructure": 2, "subnet": 1, "vlan": 1}

    def add_node(identifier, label, kind, subtitle="", details=()):
        if identifier not in nodes:
            nodes[identifier] = {"id": identifier, "label": str(label), "kind": kind,
                                 "subtitle": str(subtitle), "details": []}
        node = nodes[identifier]
        if priorities[kind] > priorities[node["kind"]]:
            node["kind"] = kind
        if subtitle and (not node["subtitle"] or node["subtitle"] == "Unknown"):
            node["subtitle"] = str(subtitle)
        for detail in details:
            if str(detail) not in node["details"]:
                node["details"].append(str(detail))
        return identifier

    def ip_node(value, kind="asset", subtitle="", details=()):
        try:
            address = str(ipaddress.ip_address(str(value)))
        except ValueError:
            return None
        return add_node("ip:" + address, address, kind, subtitle, details)

    def add_edge(source, target, kind, label, detail):
        if not source or not target or source == target:
            return
        if kind == "cdp":
            source, target = sorted((source, target))
        ident = (source, target, kind)
        if ident not in edges:
            edges[ident] = {"id": str(len(edges)+1), "source": source, "target": target,
                            "kind": kind, "label": str(label), "details": []}
        record = edges[ident]
        if str(detail) not in record["details"]:
            record["details"].append(str(detail))

    def vlan_node(source, vlan, name="", details=()):
        try:
            vlan = int(vlan)
            if not 1 <= vlan <= 4094:
                return None
        except (TypeError, ValueError):
            return None
        switch = ip_node(source, "infrastructure", "Reporting device", ("VLAN or forwarding evidence from this reporting address",))
        if not switch:
            return None
        reporting.add(switch)
        ident = add_node(f"vlan:{source}:{vlan}", f"VLAN {vlan}", "vlan", name or f"On {source}",
                         (f"Reported by {source}", *details))
        add_edge(switch, ident, "vlan-membership", "VLAN evidence", f"VLAN {vlan} observed in records reported by {source}; logical association, not a physical link.")
        return ident

    for network in data.get("networks", []):
        scope = str(network["scope"])
        subnet = add_node("subnet:" + scope, scope, "subnet", "Discovery scope",
                          (f"{len(network['hosts'])} response records", "Logical subnet membership, not confirmed physical connection."))
        for host in network["hosts"]:
            member = ip_node(host["ip"], "asset", host.get("vendor", "Unknown"),
                             (f"MAC: {host.get('mac', 'Unknown')}", f"Vendor: {host.get('vendor', 'Unknown')}", f"Discovery evidence: {host.get('evidence', 'Unknown')}"))
            add_edge(subnet, member, "subnet-membership", "Responding in scope", f"Observed response in {scope} during discovery.")

    scope_nodes = {}
    for entry in data.get("scope_evidence", []):
        try:
            net = ipaddress.ip_network(entry["scope"])
        except (KeyError,ValueError):
            continue
        scope = str(net)
        status = entry.get("status","Inventory candidate; not necessarily scanned")
        scope_nodes[net] = add_node("subnet:"+scope,scope,"subnet",status,(*entry.get("sources",[]),f"Coverage: {status}"))
    for network in data.get("networks",[]):
        net = ipaddress.ip_network(network["scope"])
        scope_nodes[net] = "subnet:"+str(net)

    for asset in data.get("imported_assets", []):
        details=(f"Inventory source: {asset.get('source','Unknown')}",f"Hostname: {asset.get('hostname','') or 'Unknown'}",
                 f"MAC: {asset.get('mac','') or 'Unknown'}",f"Vendor/type: {asset.get('vendor','')} {asset.get('type','')}",
                 f"Site: {asset.get('site','') or 'Unspecified'}",f"Reported VLAN: {asset.get('vlan','') or 'Unknown'}",
                 f"Notes: {asset.get('notes','')}","Imported inventory record; not a verified live response.")
        member = ip_node(asset.get("ip",""),"asset",asset.get("hostname","") or asset.get("type","") or "Imported inventory",details)
        if not member and asset.get('mac'):
            member = add_node('imported-mac:'+asset['mac'],asset['mac'],"unresolved","Imported asset; IP unknown",details)
        if member and asset.get("ip"):
            address = ipaddress.ip_address(asset['ip'])
            matches=[net for net in scope_nodes if net.version==address.version and net.prefixlen>0 and address in net]
            if matches:
                longest=max(net.prefixlen for net in matches)
                for net in matches:
                    if net.prefixlen==longest: add_edge(scope_nodes[net],member,"subnet-membership","Imported address membership",f"Address from offline inventory falls within {net}; no active response inferred.")

    for link in data.get("topology_links", []):
        source_ip = link["source_ip"]
        protocol=link.get('protocol','CDP')
        source = ip_node(source_ip, "infrastructure", f"{protocol} reporting device", (f"Source of a {protocol} observation",))
        if source:
            reporting.add(source)
        neighbor_name = link.get("neighbor_name", "Unknown neighbor")
        platform = link.get("platform", "Unknown")
        neighbor = ip_node(link.get("neighbor_ip", ""), "infrastructure", neighbor_name,
                           (f"{protocol} advertised name: {neighbor_name}", f"Reported platform: {platform}", f"Capabilities: {link.get('capabilities', 'Unknown')}"))
        if not neighbor:
            # Do not merge unrelated devices merely because they share an advertised name.
            key = f"neighbor:{source_ip}:{protocol}:{link.get('local_port', '')}:{neighbor_name}"
            neighbor = add_node(key, neighbor_name, "infrastructure", "IP not advertised",
                                (f"Reported platform: {platform}", f"Neighbor identity is scoped to this {protocol} observation."))
        add_edge(source, neighbor, "cdp", "CDP / LLDP adjacency", f"{protocol}: {source_ip} {link.get('local_port','?')} → {neighbor_name} {link.get('remote_port','?')}; {link.get('evidence', 'Neighbor observation')}")

    for switch in data.get("switch_evidence", []):
        source_ip = switch["source_ip"]
        source = ip_node(source_ip, "infrastructure", "Switch evidence source",
                         (f"Parsed VLAN rows: {len(switch.get('vlans', []))}", f"Trunk records: {len(switch.get('trunks', []))}",
                          f"MAC-learning records: {len(switch.get('mac_entries', []))}"))
        if source:
            reporting.add(source)
            switch_strength[source] = (len(switch.get("vlans", [])), len(switch.get("trunks", [])), len(switch.get("mac_entries", [])))
        else:
            continue
        for trunk in switch.get("trunks", []):
            add_node(source, source_ip, "infrastructure", details=(f"Trunk evidence: {trunk.get('port','?')}; {trunk.get('status','?')}; native VLAN {trunk.get('native_vlan','?')}; allowed {trunk.get('allowed_vlans','Unknown')}",))
        for vlan in switch.get("vlans", []):
            vlan_node(source_ip, vlan["vlan"], vlan.get("name", ""),
                      (f"Status: {vlan.get('status','Unknown')}", f"Listed ports: {', '.join(vlan.get('listed_ports', [])) or 'None listed'}"))
        for route in switch.get("connected_routes", []):
            scope = route.get("scope", "")
            try:
                scope = str(ipaddress.IPv4Network(scope))
            except ValueError:
                continue
            interface = str(route.get("interface", "Unknown"))
            detail = f"{scope} reported directly connected via {source_ip} {interface}; collected route evidence, not device discovery."
            subnet = add_node("subnet:"+scope, scope, "subnet", "Reported connected route", (detail,))
            vlan_match = re.fullmatch(r"Vlan(\d+)", interface, re.I)
            origin = vlan_node(source_ip, int(vlan_match.group(1))) if vlan_match else source
            add_edge(origin, subnet, "connected-route", "Reported connected route", detail)
        for route in switch.get("routing_table", []):
            try:
                net=ipaddress.IPv4Network(route["scope"])
            except (KeyError,ValueError):
                continue
            if net.prefixlen==0: continue
            scope=str(net); interface=str(route.get('interface',''))
            detail=f"{source_ip}: {route.get('route_code','?')} route to {scope}; next hop {route.get('next_hop','') or 'on link'}; interface {interface or 'Unknown'}. Reported route, not a physical link or verified live host."
            subnet=add_node('subnet:'+scope,scope,'subnet','Reported route',(detail,))
            vlan_match=re.fullmatch(r'Vlan(\d+)',interface,re.I) if route.get('route_code')=='C' else None
            origin=vlan_node(source_ip,int(vlan_match.group(1))) if vlan_match else source
            add_edge(origin,subnet,'connected-route' if route.get('route_code')=='C' else 'reported-route','Reported routing relationship',detail)
        for observation in switch.get("mac_entries", []):
            vlan = observation["vlan"]
            logical_vlan = vlan_node(source_ip, vlan)
            mac = normalize_mac(observation.get("mac", "")) or str(observation.get("mac", "Unknown"))
            port = observation.get("port", "Unknown")
            detail = f"MAC {mac}; learned egress {source_ip} {port}; {observation.get('role_hint','Direct attachment unverified')}."
            matched = False
            for match in observation.get("ip_evidence", []):
                asset = ip_node(match.get("ip", ""), "asset", match.get("vendor", "Unknown"),
                                (f"MAC {mac}", f"IP evidence: {match.get('evidence','Unknown')}", detail))
                if asset:
                    matched = True
                    add_edge(logical_vlan, asset, "learned", "Learned MAC / IP", detail + " IP evidence: " + str(match.get("evidence", "Unknown")))
            if not matched:
                unresolved = add_node(f"mac:{source_ip}:{vlan}:{mac}", mac, "unresolved", f"IP unknown · VLAN {vlan}", (detail, "Observed MAC entry only; not a confirmed physical endpoint."))
                add_edge(logical_vlan, unresolved, "learned", "MAC observation", detail)

    for item in data.get("arp_evidence", []):
        source_ip = item["source_ip"]
        detail = f"ARP cache at {source_ip}; MAC {item.get('mac','Unknown')}; interface {item.get('interface','Unknown')}; age {item.get('age_minutes','Unknown')}."
        asset = ip_node(item.get("ip", ""), "asset", "ARP cache observation", (detail, "ARP evidence alone does not prove a responding device."))
        if item.get("vlan") is not None:
            logical_vlan = vlan_node(source_ip, item["vlan"])
            add_edge(logical_vlan, asset, "arp", "ARP cache association", detail)

    degree = Counter()
    for edge in edges.values():
        if edge["kind"] == "cdp":
            degree[edge["source"]] += 1
            degree[edge["target"]] += 1
    root_candidates = sorted((identifier for identifier in nodes if nodes[identifier]["kind"] == "infrastructure"),
                             key=lambda identifier: (identifier not in switch_strength, identifier not in reporting,
                                                     -switch_strength.get(identifier, (0,0,0))[0],
                                                     -degree[identifier], nodes[identifier]["label"]))
    root = None
    if requested_root:
        requested_id = "ip:" + str(ipaddress.IPv4Address(requested_root))
        if requested_id not in root_candidates:
            raise ValueError("The requested root is not present as a reporting device or CDP neighbor in the collected evidence.")
        root = requested_id
    elif root_candidates:
        root = root_candidates[0]
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "root_candidates": root_candidates,
            "default_root": root, "demo": bool(data.get("demo")), "inventory_timestamp_utc": data.get("generated_utc", "Unknown"),
            "coverage": data.get("coverage", {}),"site_label":data.get('site_label','Local observation'),
            "layout_note": "The root only controls layout. CDP/LLDP edges show reported adjacency; VLAN, subnet, route, ARP and learned-MAC edges are evidence associations, not proven cables or complete routing paths. Imported inventory is not a live response."}


GRAPH_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SecureCrawler | Unified Topology</title>
<style>
:root{color-scheme:dark;--bg:#091521;--panel:#102334;--border:#2b4a60;--text:#e7f2f8;--muted:#a8bfce;--teal:#52daca;--blue:#81abf2;--gold:#e9bd72}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px system-ui,Segoe UI,sans-serif}header{padding:24px 28px 14px;border-bottom:1px solid var(--border)}h1{font-size:29px;margin:0 0 5px;letter-spacing:-.6px}header p{color:var(--muted);margin:5px 0}a{color:var(--teal)}.badge{display:inline-block;border:1px solid #3e7b82;border-radius:20px;padding:5px 11px;color:var(--teal);font-size:12px}.stats{display:flex;flex-wrap:wrap;gap:10px;padding:14px 28px}.stat{min-width:136px;flex:1;background:var(--panel);border:1px solid var(--border);border-radius:9px;padding:12px 14px}.stat b{display:block;font-size:25px;color:#fcffff}.stat span{color:var(--muted);font-size:12px}.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:14px 20px;background:#102334;border-top:1px solid var(--border);border-bottom:1px solid var(--border)}input,select,button{background:#122c40;color:var(--text);border:1px solid #4a6a81;border-radius:6px;font:inherit;padding:8px}input[type=checkbox]{accent-color:var(--teal);padding:0}label{display:inline-flex;align-items:center;gap:5px}button{cursor:pointer}button:hover,button:focus-visible{border-color:var(--teal);outline:1px solid var(--teal)}#search{width:min(260px,90vw)}.legend{display:flex;gap:14px;flex-wrap:wrap;color:var(--muted);padding:9px 20px;font-size:12px}.swatch{display:inline-block;width:24px;margin-right:5px;vertical-align:middle;border-top:2px solid}.swatch.cdp{border-color:var(--teal)}.swatch.logical{border-color:var(--blue);border-top-style:dashed}.swatch.observed{border-color:var(--gold);border-top-style:dashed}.layout{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:12px;padding:0 20px 18px}.graph-shell{height:70vh;min-height:360px;overflow:auto;border:1px solid var(--border);border-radius:9px;background:radial-gradient(ellipse at top,#142b40 0,#0a1826 75%);cursor:grab}.graph-shell.dragging{cursor:grabbing;user-select:none}svg{display:block;overflow:visible}g.node{cursor:pointer;outline:none}g.node rect{stroke-width:1.4}.node.infrastructure rect{fill:#125361;stroke:#4bd4c8}.node.vlan rect{fill:#173e65;stroke:#7ea9ef}.node.subnet rect{fill:#333d62;stroke:#af9ee7}.node.asset rect{fill:#193548;stroke:#7099b3}.node.unresolved rect{fill:#403624;stroke:#d2a65c}.node text{pointer-events:none;font-size:12px;fill:#f0f8ff}.node .subtitle{font-size:10px;fill:#b7c9d7}.node .kind{font-size:9px;fill:#d2e3eb;letter-spacing:.3px;text-transform:uppercase}.node:focus-visible rect,.node.selected rect{stroke:#f5d88a;stroke-width:3}.node.highlight rect{stroke:#ffdc86;stroke-width:3}.node.faded,.edge.faded{opacity:.20}.edge{fill:none;stroke-width:1.8;opacity:.78;pointer-events:none}.edge.cdp{stroke:var(--teal);stroke-width:2.4}.edge.vlan-membership,.edge.subnet-membership{stroke:var(--blue);stroke-dasharray:5 5}.edge.learned,.edge.arp{stroke:var(--gold);stroke-dasharray:3 5}.edge-hit{fill:none;stroke:transparent;stroke-width:12;cursor:pointer}.edge.selected{stroke:#fff2af;stroke-width:3;opacity:1}.detail{border:1px solid var(--border);background:var(--panel);border-radius:9px;padding:15px;overflow:auto;height:70vh;min-height:360px}.detail h2{font-size:18px;margin:0 0 7px;overflow-wrap:anywhere}.detail h3{font-size:13px;margin:20px 0 7px;color:var(--teal)}.detail p,.detail li{color:var(--muted);line-height:1.55;overflow-wrap:anywhere}.detail ul{padding-left:18px}.detail button{display:block;width:100%;text-align:left;margin:5px 0;overflow-wrap:anywhere;font-size:12px}.note{color:var(--muted);padding:2px 20px 20px;font-size:12px}#status{font-size:12px;color:var(--muted);padding:0 20px 8px}@media(max-width:900px){.layout{grid-template-columns:1fr}.detail{height:auto;max-height:390px}.graph-shell{height:64vh}}
.edge.connected-route,.edge.reported-route{stroke:#b1a4ef;stroke-dasharray:7 4}.coverage{margin:0 20px 12px;background:#112536;border:1px solid var(--border);border-radius:9px;padding:12px 16px}.coverage summary{cursor:pointer;font-weight:600}.coverage p,.coverage li{color:var(--muted);line-height:1.5}.coverage table{border-collapse:collapse;width:100%}.coverage th,.coverage td{text-align:left;padding:8px;border-bottom:1px solid var(--border);overflow-wrap:anywhere}.coverage th{color:var(--teal)}
</style></head><body>
<header><span id="mode" class="badge"></span><h1>SecureCrawler · Network Map</h1><p>Evidence-driven, interactive, top-to-bottom visualization · v1.1</p><p id="timestamp"></p><p><a href="network_map.html">Detailed asset report</a> · <a href="RUN_SUMMARY.txt">Quick summary</a> · <a href="network_changes.html">Snapshot changes</a></p></header>
<div class="stats" id="stats"></div>
<details class="coverage" id="coverage"><summary id="coverageTitle">Discovery coverage</summary><div id="coverageBody"></div></details>
<div class="toolbar"><label>Layout root <select id="root"></select></label><label><input id="showVlan" type="checkbox" checked> VLANs</label><label><input id="showSubnet" type="checkbox" checked> Subnets</label><label><input id="showAssets" type="checkbox" checked> IP assets</label><label><input id="showUnresolved" type="checkbox"> MAC-only</label><label><input id="showLearned" type="checkbox" checked> MAC/ARP links</label><input id="search" type="search" placeholder="Search IP, VLAN, MAC, port…" aria-label="Search topology"><button id="zoomOut">−</button><button id="zoomIn">+</button><button id="fit">Fit width</button><button id="clear">Clear selection</button></div>
<div class="legend"><span><i class="swatch cdp"></i>CDP / LLDP-reported adjacency</span><span><i class="swatch logical"></i>Logical subnet, VLAN or reported connected route</span><span><i class="swatch observed"></i>MAC/ARP observation (not direct attachment)</span><span>Teal nodes: infrastructure · blue: VLAN · violet: subnet · gray: IP asset · gold: MAC-only</span></div>
<div id="status" aria-live="polite"></div><main class="layout"><div id="shell" class="graph-shell"><svg id="graph" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Unified network topology"></svg></div><aside id="detail" class="detail" aria-live="polite"></aside></main><div id="note" class="note"></div>
<script id="topologyData" type="application/json">__GRAPH_DATA__</script>
<script>
"use strict";
const graph=JSON.parse(document.getElementById('topologyData').textContent);
const $=id=>document.getElementById(id), byId=new Map(graph.nodes.map(n=>[n.id,n]));
const S='http://www.w3.org/2000/svg', svg=$('graph'), shell=$('shell'), detail=$('detail');
const allIncident=new Map(graph.nodes.map(n=>[n.id,[]]));
for(const e of graph.edges){allIncident.get(e.source)?.push(e);allIncident.get(e.target)?.push(e);}
let scale=1, graphWidth=1000, graphHeight=700, selected=null, selectedEdge=null, visibleNodes=[], visibleEdges=[], positions=new Map();
const nodeEls=new Map(), edgeEls=new Map();
const typeName={infrastructure:'Infrastructure',vlan:'VLAN',subnet:'Subnet',asset:'IP asset',unresolved:'MAC-only'};
const text=(tag,value,parent)=>{const el=document.createElement(tag);el.textContent=String(value);parent.appendChild(el);return el;};
const el=(tag,attrs,parent)=>{const e=document.createElementNS(S,tag);for(const [k,v] of Object.entries(attrs||{}))e.setAttribute(k,String(v));if(parent)parent.appendChild(e);return e;};
const truncate=(s,n)=>String(s||'').length>n?String(s).slice(0,n-1)+'…':String(s||'');
function init(){
 $('mode').textContent=graph.demo?'SYNTHETIC DEMONSTRATION — no network activity':'COLLECTED EVIDENCE — local only';
 $('timestamp').textContent='Site / observation realm: '+(graph.site_label||'Local observation')+' · Inventory timestamp: '+graph.inventory_timestamp_utc;
 $('note').textContent=graph.layout_note+' Drag blank space to pan, scroll to explore, or select a node or line to examine its observations. Components without evidence connecting them are not assumed to be connected.';
 for(const [kind,label] of Object.entries(typeName)){const card=document.createElement('div');card.className='stat';text('b',graph.nodes.filter(n=>n.kind===kind).length,card);text('span',label,card);$('stats').appendChild(card);}
 const card=document.createElement('div');card.className='stat';text('b',graph.edges.length,card);text('span','Evidence relationships',card);$('stats').appendChild(card);
 renderCoverage();
 for(const id of graph.root_candidates){const n=byId.get(id);if(n){const o=document.createElement('option');o.value=id;o.textContent=n.label+(n.subtitle?' · '+n.subtitle:'');$('root').appendChild(o);}}
 if(graph.default_root){$('root').value=graph.default_root;}else{const o=document.createElement('option');o.textContent='No infrastructure root';$('root').appendChild(o);$('root').disabled=true;}
 for(const id of ['root','showVlan','showSubnet','showAssets','showUnresolved','showLearned'])$(id).addEventListener('change',render);
 $('search').addEventListener('input',applyFocus);$('clear').addEventListener('click',()=>{selected=null;selectedEdge=null;$('search').value='';intro();applyFocus();});
 $('zoomIn').addEventListener('click',()=>setScale(Math.min(2.5,scale*1.2)));$('zoomOut').addEventListener('click',()=>setScale(Math.max(.25,scale/1.2)));$('fit').addEventListener('click',()=>setScale(Math.min(1,Math.max(.25,(shell.clientWidth-8)/graphWidth))));
 let drag=null; shell.addEventListener('pointerdown',ev=>{if(ev.button!==0||ev.target.closest('g.node,.edge-hit'))return;drag={x:ev.clientX,y:ev.clientY,left:shell.scrollLeft,top:shell.scrollTop};shell.classList.add('dragging');shell.setPointerCapture(ev.pointerId);});
 shell.addEventListener('pointermove',ev=>{if(drag){shell.scrollLeft=drag.left-(ev.clientX-drag.x);shell.scrollTop=drag.top-(ev.clientY-drag.y);}});
 for(const name of ['pointerup','pointercancel'])shell.addEventListener(name,()=>{drag=null;shell.classList.remove('dragging');});
 intro();render();$('fit').click();
}
function renderCoverage(){const c=graph.coverage||{}, body=$('coverageBody'), rows=c.scan_results||[], routes=c.reported_networks||[];let good=rows.filter(x=>x.status==='Completed').length;
 if(!rows.length&&!routes.length){text('p','No guided discovery coverage record is present. This map reflects its imported or synthetic evidence only.',body);return;}
 $('coverageTitle').textContent=`Coverage: ${good}/${rows.length} scan scopes completed · ${routes.filter(r=>r.eligible_for_discovery!==false&&r.status!=='Completed scan scope').length} eligible network candidates not fully covered · ${routes.filter(r=>r.eligible_for_discovery===false).length} inventory-only networks`;
 text('p','A completed host-discovery scan means the requested range was attempted. Silent, offline, isolated or filtered devices can remain invisible.',body);
 const tbl=text('table','',body), head=text('thead','',tbl), hr=text('tr','',head);for(const name of ['Network / scope','Status','Responding addresses or evidence'])text('th',name,hr);const tb=text('tbody','',tbl);
 for(const r of rows){const tr=text('tr','',tb);text('td',r.scope,tr);text('td',r.status,tr);text('td',r.responding_hosts===undefined?r.note||'Unknown':String(r.responding_hosts)+(r.note?' · '+r.note:''),tr);}
 for(const r of routes){const tr=text('tr','',tb);text('td',r.scope,tr);text('td',r.status,tr);text('td',r.evidence||'Reported connected route',tr);}
 if(c.notes?.length){const ul=text('ul','',body);for(const n of c.notes)text('li',n,ul);}if(rows.some(x=>x.status!=='Completed')||routes.some(r=>r.status!=='Completed scan scope'))$('coverage').open=true;
}
function intro(){detail.replaceChildren();text('h2','Topology evidence',detail);text('p','Select a node or a connecting line to inspect the collected information. A root is only a visual starting point, and the graph never assumes a physical connection from a shared subnet.',detail);text('h3','What the graph combines',detail);const ul=text('ul','',detail);for(const x of ['CDP neighbor observations','Reported VLAN memberships','Responding IP addresses and ARP cache observations','MAC learning and possible downstream paths'])text('li',x,ul);}
function setScale(value){scale=value;svg.style.width=Math.round(graphWidth*scale)+'px';svg.style.height=Math.round(graphHeight*scale)+'px';}
function isShown(n){return n.kind==='infrastructure'||(n.kind==='vlan'&&$('showVlan').checked)||(n.kind==='subnet'&&$('showSubnet').checked)||(n.kind==='asset'&&$('showAssets').checked)||(n.kind==='unresolved'&&$('showUnresolved').checked);}
function render(){
 visibleNodes=graph.nodes.filter(isShown);const ids=new Set(visibleNodes.map(n=>n.id));
 visibleEdges=graph.edges.filter(e=>ids.has(e.source)&&ids.has(e.target)&&($('showLearned').checked||!['learned','arp'].includes(e.kind)));
 const infra=visibleNodes.filter(n=>n.kind==='infrastructure'), level=new Map(), parent=new Map(), neighbors=new Map(infra.map(n=>[n.id,[]]));
 for(const e of visibleEdges)if(e.kind==='cdp'&&neighbors.has(e.source)&&neighbors.has(e.target)){neighbors.get(e.source).push(e.target);neighbors.get(e.target).push(e.source);}
 function bfs(start){if(!start||level.has(start))return;level.set(start,0);const q=[start];for(let i=0;i<q.length;i++){const u=q[i];for(const v of neighbors.get(u)||[]){if(!level.has(v)){level.set(v,level.get(u)+1);parent.set(v,u);q.push(v);}}}}
 const root=$('root').value;if(ids.has(root)&&neighbors.has(root))bfs(root);for(const n of infra)bfs(n.id);
 for(const n of visibleNodes)if(n.kind==='subnet')level.set(n.id,infra.length?1:0);
 for(const e of visibleEdges)if(e.kind==='vlan-membership'&&!level.has(e.target)){level.set(e.target,(level.get(e.source)||0)+1);parent.set(e.target,e.source);}
 for(const n of visibleNodes)if(n.kind==='vlan'&&!level.has(n.id))level.set(n.id,infra.length?1:0);
 const routeLevels=new Map();for(const e of visibleEdges)if(['connected-route','reported-route'].includes(e.kind)&&level.has(e.source)){const depth=level.get(e.source)+1;if(!routeLevels.has(e.target)||depth<routeLevels.get(e.target)){routeLevels.set(e.target,depth);parent.set(e.target,e.source);}}for(const [id,depth] of routeLevels)level.set(id,depth);
 const assetParents=new Map();for(const e of visibleEdges)if(['subnet-membership','learned','arp'].includes(e.kind)&&level.has(e.source)){if(!assetParents.has(e.target))assetParents.set(e.target,[]);assetParents.get(e.target).push({id:e.source,level:level.get(e.source),kind:e.kind});}
 for(const n of visibleNodes)if(n.kind==='asset'||n.kind==='unresolved'){
  const parents=assetParents.get(n.id)||[];
  parents.sort((a,b)=>(a.kind==='subnet-membership'?1:0)-(b.kind==='subnet-membership'?1:0)||a.level-b.level||a.id.localeCompare(b.id));
  level.set(n.id,parents.length?parents[0].level+1:(infra.length?1:0));if(parents.length)parent.set(n.id,parents[0].id);
 }
 const rows=new Map(), order={infrastructure:0,subnet:1,vlan:2,asset:3,unresolved:4};
 for(const n of visibleNodes){const l=level.get(n.id)||0;if(!rows.has(l))rows.set(l,[]);rows.get(l).push(n);}
 const sortedLevels=[...rows.keys()].sort((a,b)=>a-b), columns=7, w=174,h=70,gap=28,rowGap=55;
 graphWidth=Math.max(850,Math.min(columns,Math.max(1,...[...rows.values()].map(r=>r.length)))*(w+gap)+48);
 positions=new Map();let y=30;
 for(const l of sortedLevels){const group=rows.get(l);group.sort((a,b)=>(a.id===root?-1:b.id===root?1:0)||order[a.kind]-order[b.kind]||String(parent.get(a.id)||'').localeCompare(String(parent.get(b.id)||''))||a.label.localeCompare(b.label,undefined,{numeric:true}));
  for(let i=0;i<group.length;i+=columns){const chunk=group.slice(i,i+columns), start=(graphWidth-(chunk.length*w+(chunk.length-1)*gap))/2;chunk.forEach((n,j)=>positions.set(n.id,{x:start+j*(w+gap),y,w,h}));y+=h+rowGap;}y+=18;
 }
 graphHeight=Math.max(420,y+26);svg.replaceChildren();svg.setAttribute('viewBox',`0 0 ${graphWidth} ${graphHeight}`);nodeEls.clear();edgeEls.clear();
 for(const e of visibleEdges){const a=positions.get(e.source),b=positions.get(e.target);if(!a||!b)continue;let d;
  if(a.y===b.y){const left=a.x<b.x?a:b,right=a.x<b.x?b:a;d=`M ${left.x+w/2} ${left.y} C ${left.x+w/2} ${left.y-23}, ${right.x+w/2} ${right.y-23}, ${right.x+w/2} ${right.y}`;}
  else{const top=a.y<b.y?a:b,bottom=a.y<b.y?b:a;const mid=(top.y+h+bottom.y)/2;d=`M ${top.x+w/2} ${top.y+h} C ${top.x+w/2} ${mid}, ${bottom.x+w/2} ${mid}, ${bottom.x+w/2} ${bottom.y}`;}
  const path=el('path',{d,class:'edge '+e.kind},svg);edgeEls.set(e.id,path);const hit=el('path',{d,class:'edge-hit'},svg);el('title',{},hit).textContent=e.label;hit.addEventListener('click',ev=>{ev.stopPropagation();selectEdge(e);});
 }
 for(const n of visibleNodes){const p=positions.get(n.id);const g=el('g',{class:'node '+n.kind,transform:`translate(${p.x},${p.y})`,tabindex:0,role:'button','aria-label':n.label+' '+typeName[n.kind]},svg);nodeEls.set(n.id,g);el('title',{},g).textContent=n.label+' — '+n.subtitle;el('rect',{x:0,y:0,width:w,height:h,rx:8},g);el('text',{x:w/2,y:15,'text-anchor':'middle',class:'kind'},g).textContent=n.id===root?'LAYOUT ROOT':typeName[n.kind];el('text',{x:w/2,y:37,'text-anchor':'middle','font-weight':700},g).textContent=truncate(n.label,26);el('text',{x:w/2,y:55,'text-anchor':'middle',class:'subtitle'},g).textContent=truncate(n.subtitle,28);g.addEventListener('click',()=>selectNode(n.id));g.addEventListener('keydown',ev=>{if(ev.key==='Enter'||ev.key===' '){ev.preventDefault();selectNode(n.id);}});}
 if(!visibleNodes.length)el('text',{x:graphWidth/2,y:80,'text-anchor':'middle',fill:'#b7c9d7'},svg).textContent='No nodes visible — adjust the filters.';
 if(selected&&!ids.has(selected)){selected=null;intro();}if(selectedEdge&&!visibleEdges.some(e=>e.id===selectedEdge)){selectedEdge=null;intro();}setScale(scale);applyFocus();
}
function selectNode(id){const n=byId.get(id);if(!n)return;selected=id;selectedEdge=null;detail.replaceChildren();text('h2',n.label,detail);text('p',typeName[n.kind]+' · '+(n.subtitle||'No additional label'),detail);text('h3','Evidence',detail);const ul=text('ul','',detail);for(const d of n.details)text('li',d,ul);const related=allIncident.get(id)||[];text('h3',`Relationships (${related.length})`,detail);for(const edge of related){const other=byId.get(edge.source===id?edge.target:edge.source);const button=text('button',edge.label+' → '+(other?.label||'?'),detail);button.addEventListener('click',()=>selectEdge(edge));}applyFocus();}
function selectEdge(e){selected=null;selectedEdge=e.id;detail.replaceChildren();text('h2',e.label,detail);text('p',(byId.get(e.source)?.label||'?')+' ↔ '+(byId.get(e.target)?.label||'?'),detail);text('h3','Collected observations',detail);const list=text('ul','',detail);for(const d of e.details)text('li',d,list);for(const id of [e.source,e.target]){const n=byId.get(id);if(n){const b=text('button','Inspect '+n.label,detail);b.addEventListener('click',()=>selectNode(id));}}applyFocus();}
function applyFocus(){const q=$('search').value.trim().toLowerCase(), matched=new Set(), context=new Set();if(q){for(const n of visibleNodes){let s=[n.label,n.subtitle,...n.details,...(allIncident.get(n.id)||[]).flatMap(e=>[e.label,...e.details])].join(' ').toLowerCase();if(s.includes(q))matched.add(n.id);}for(const e of visibleEdges){if(matched.has(e.source))context.add(e.target);if(matched.has(e.target))context.add(e.source);}}
 for(const [id,g] of nodeEls){g.classList.toggle('highlight',q.length>0&&matched.has(id));g.classList.toggle('faded',q.length>0&&!matched.has(id)&&!context.has(id));g.classList.toggle('selected',id===selected);}
 for(const e of visibleEdges){const p=edgeEls.get(e.id);if(p){p.classList.toggle('faded',q.length>0&&!matched.has(e.source)&&!matched.has(e.target));p.classList.toggle('selected',e.id===selectedEdge);}}
 $('status').textContent=`Showing ${visibleNodes.length} of ${graph.nodes.length} nodes and ${visibleEdges.length} of ${graph.edges.length} relationships${q?' · '+matched.size+' search matches':''}. MAC-only observations are initially hidden; use filters to include them.`;
}
init();
</script></body></html>'''


def write_unified_topology(graph, out_dir):
    # Prevent untrusted device names or evidence from closing the script element.
    encoded = json.dumps(graph, ensure_ascii=True).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    path = out_dir / "unified_topology.html"
    path.write_text(GRAPH_HTML.replace("__GRAPH_DATA__", encoded, 1), encoding="utf-8")
    (out_dir / "unified_topology.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")
    print(f"Interactive topology: {path.resolve()}")


def combine_organization_inventories(paths, out_dir):
    """Offline organization view: namespace every observation to avoid overlapping-IP conflation."""
    if not 2 <= len(paths) <= 20:
        raise ValueError("Provide between two and twenty inventory JSON files.")
    resolved=[Path(path).resolve() for path in paths]
    if len(set(resolved))!=len(resolved):
        raise ValueError("The same inventory file was provided more than once.")
    inventories=[load_inventory(path) for path in resolved]
    if len({bool(item.get('demo')) for item in inventories})!=1:
        raise ValueError("Do not mix synthetic demo inventories with real organization observations.")
    out_dir.mkdir(parents=True,exist_ok=True)
    graph={"nodes":[],"edges":[],"root_candidates":[],"default_root":None,"demo":bool(inventories[0].get('demo')),
           "inventory_timestamp_utc":dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),"site_label":"Combined organization observations",
           "coverage":{"scan_results":[],"reported_networks":[],"notes":["Each observation is namespaced independently; overlapping IP addresses across sites or VRFs are not merged. No cross-site physical or routing links are inferred."]},
           "layout_note":"Independent site/VRF/collector observations are combined in one visual map without inventing inter-site connectivity or assuming that equal IP or MAC addresses identify the same endpoint."}
    source_records=[]; summaries=[]
    for index,item in enumerate(inventories,1):
        label=f"{item.get('site_label','Observation')} [{index}]"
        prefix=f"observation-{index}:"
        observed=build_unified_topology(item)
        clone=lambda n: dict(n,id=prefix+n['id'],subtitle=f"{label} · {n.get('subtitle','')}",details=[f"Observation realm: {label}",*n.get('details',[])])
        graph['nodes'].extend(clone(n) for n in observed['nodes'])
        graph['edges'].extend(dict(e,id=prefix+e['id'],source=prefix+e['source'],target=prefix+e['target']) for e in observed['edges'])
        graph['root_candidates'].extend(prefix+identifier for identifier in observed['root_candidates'])
        for key in ('scan_results','reported_networks'):
            graph['coverage'][key].extend(dict(row,scope=f"{label} — {row['scope']}") for row in observed.get('coverage',{}).get(key,[]))
        summaries.append({'observation':label,'nodes':len(observed['nodes']),'relationships':len(observed['edges']),
                          'responding_addresses':sum(len(net['hosts']) for net in item['networks'])})
        source_records.append({'observation':label,'inventory':item})
    if graph['root_candidates']:
        graph['default_root']=graph['root_candidates'][0]
    esc=lambda x: html.escape(str(x),quote=True)
    table=''.join('<tr>'+''.join(f'<td>{esc(row[k])}</td>' for k in ('observation','responding_addresses','nodes','relationships'))+'</tr>' for row in summaries)
    (out_dir/'organization_inventory.json').write_text(json.dumps({'project':'SecureCrawler Organization Observations','version':'1.1','observations':source_records},indent=2),encoding='utf-8')
    write_csv_rows(out_dir/'organization_site_summary.csv',['observation','responding_addresses','nodes','relationships'],summaries)
    (out_dir/'network_map.html').write_text(f'''<!doctype html><html lang="en"><meta charset="utf-8"><title>Organization observation summary</title><style>body{{background:#0b1926;color:#e4edf4;font:15px system-ui;padding:30px}}a{{color:#52daca}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:10px;border-bottom:1px solid #395060}}th{{color:#52daca}}</style><h1>Organization observation summary</h1><p><a href="unified_topology.html">Open combined topology</a></p><p>Each source is shown separately. Counts may include overlapping addresses and are not unique organization-wide endpoint totals.</p><table><thead><tr><th>Observation</th><th>Responding addresses</th><th>Nodes</th><th>Relationships</th></tr></thead><tbody>{table}</tbody></table></html>''',encoding='utf-8')
    (out_dir/'RUN_SUMMARY.txt').write_text('SECURECRAWLER 1.1 | COMBINED ORGANIZATION OBSERVATIONS\nOpen unified_topology.html to view the combined map.\n'+ '\n'.join(f"{r['observation']}: {r['responding_addresses']} response records, {r['nodes']} nodes, {r['relationships']} relationship records" for r in summaries)+'\nObservations remain distinct; repeated IP addresses are not deduplicated across sites. No network probes were sent.\n',encoding='utf-8')
    write_unified_topology(graph,out_dir)
    write_change_report({'baseline':'None','comparable_scopes':[],'changes':[],'note':'Compare individual matching site/addressing-realm snapshots separately; combined views do not infer cross-site changes.'},out_dir)
    print(f"Combined {len(summaries)} observation(s), with {len(graph['nodes'])} namespaced nodes and {len(graph['edges'])} relationship records.")


def detect_local_candidates():
    """Read local interface configuration without network probes (Windows/Linux)."""
    interfaces = []
    if sys.platform == "win32":
        command = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                   "Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred | "
                   "Select-Object IPAddress,PrefixLength,InterfaceAlias | ConvertTo-Json -Compress")
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20, check=True)
        records = json.loads(result.stdout.lstrip('\ufeff') or '[]')
        if isinstance(records, dict):
            records = [records]
        interfaces = [(row.get("IPAddress", ""), row.get("PrefixLength", ""), row.get("InterfaceAlias", "Unknown adapter")) for row in records]
    elif sys.platform.startswith("linux"):
        result = subprocess.run(["ip", "-j", "-4", "address", "show", "up"], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=20, check=True)
        for row in json.loads(result.stdout or '[]'):
            for addr in row.get("addr_info", []):
                if addr.get("family") == "inet" and addr.get("scope") != "host":
                    interfaces.append((addr.get("local", ""), addr.get("prefixlen", ""), row.get("ifname", "Unknown adapter")))
    else:
        print("Automatic adapter selection is supported on Windows and Linux. You can enter an authorized IPv4 CIDR manually.")
    candidates = defaultdict(list)
    for address, prefix, alias in interfaces:
        try:
            iface = ipaddress.IPv4Interface(f"{address}/{prefix}")
            if any(iface.network.subnet_of(parent) for parent in ALLOWED):
                candidates[iface.network].append(f"{alias} ({iface.ip})")
        except ValueError:
            continue
    return dict(candidates)


def detect_gateway_candidates():
    """Read local default routes; these are candidates, never proof of switch identity."""
    rows = []
    if sys.platform == "win32":
        code = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | "
                "Select-Object NextHop,InterfaceAlias | ConvertTo-Json -Compress")
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", code], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=20, check=True)
        values = json.loads(result.stdout.lstrip('\ufeff') or '[]')
        if isinstance(values, dict):
            values = [values]
        rows = [(x.get("NextHop", ""), x.get("InterfaceAlias", "Unknown interface")) for x in values]
    elif sys.platform.startswith("linux"):
        result = subprocess.run(["ip", "-j", "-4", "route", "show", "default"], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=20, check=True)
        rows = [(x.get("gateway", ""), x.get("dev", "Unknown interface")) for x in json.loads(result.stdout or '[]')]
    candidates = defaultdict(list)
    for address, interface in rows:
        try:
            ip = parse_ssh_target(address)
        except argparse.ArgumentTypeError:
            continue
        candidates[ip].append(str(interface))
    return list(candidates.items())


def detect_host_route_candidates():
    """Read explicit non-default OS IPv4 routes; discovery still requires selection."""
    rows = []
    if sys.platform == "win32":
        code = ("[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                "Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceAlias | ConvertTo-Json -Compress")
        result = subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",code], capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=20, check=True)
        values = json.loads(result.stdout.lstrip('\ufeff') or '[]')
        if isinstance(values,dict): values = [values]
        rows = [(r.get("DestinationPrefix",""),r.get("NextHop",""),r.get("InterfaceAlias","")) for r in values]
    elif sys.platform.startswith("linux"):
        result = subprocess.run(["ip","-j","-4","route","show","table","main"],capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=20,check=True)
        rows = [(r.get("dst",""),r.get("gateway",""),r.get("dev","")) for r in json.loads(result.stdout or '[]') if r.get("type","unicast") == "unicast"]
    candidates = defaultdict(list)
    for prefix,via,interface in rows:
        try:
            net = ipaddress.IPv4Network(prefix,strict=True)
        except ValueError:
            continue
        if net.prefixlen == 0 or not any(net.subnet_of(parent) for parent in ALLOWED):
            continue
        if net.prefixlen == 32 and str(via) in ("", "0.0.0.0", "None"):
            continue
        candidates[net].append(f"Local route: {interface or 'interface unknown'}; next hop {via or 'on link'}")
    return dict(candidates)


def load_scope_manifest(path):
    """Import inventory/administrator-supplied CIDRs (CSV or one CIDR per text line)."""
    path = Path(path)
    rows = []
    if path.suffix.lower() == '.csv':
        with path.open('r',encoding='utf-8-sig',newline='') as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                normalized = {re.sub(r'[^a-z0-9]+','_',str(k).strip().lower()).strip('_'):str(v or '').strip() for k,v in row.items() if k}
                prefix=next((normalized.get(key) for key in ('network','cidr','prefix','destination_prefix','destination','subnet','network_prefix') if normalized.get(key)), '')
                rows.append((prefix, normalized.get('label',normalized.get('name','')), normalized.get('site',''), normalized.get('source','')))
    else:
        for line in read_transcript(path).splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                fields = line.split(',',1)
                prefix=fields[0].strip()
                try:
                    ipaddress.ip_network(prefix,strict=True)
                    rows.append((prefix,fields[1].strip() if len(fields)>1 else "","",""))
                except ValueError:
                    # Route exports may contain protocol codes, next hops and interfaces.
                    # Only explicit address/prefix notation is accepted; never infer a netmask.
                    for candidate in re.findall(r'(?<![0-9A-Fa-f:.])(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:]+)/\d{1,3}(?!\d)', line):
                        rows.append((candidate,'Prefix extracted from text; review required','','Route or inventory export'))
    output = []
    for prefix,label,site,source in rows:
        try:
            net = ipaddress.ip_network(prefix,strict=True)
        except ValueError:
            if prefix: print(f"Skipped invalid network prefix in scope import: {prefix}")
            continue
        eligible = isinstance(net,ipaddress.IPv4Network) and net.prefixlen>0 and any(net.subnet_of(parent) for parent in ALLOWED)
        evidence = f"Imported network inventory: {label or 'Unlabelled'}; site {site or 'unspecified'}; source {source or 'operator-provided file'}"
        output.append({"scope":str(net),"evidence":evidence,"eligible":eligible})
    return output


def load_asset_manifest(path):
    """Import normalized DHCP/IPAM/CMDB/firewall/Wi-Fi asset evidence, not live responses."""
    assets = []
    with Path(path).open('r',encoding='utf-8-sig',newline='') as handle:
        for row in csv.DictReader(handle):
            row = {re.sub(r'[^a-z0-9]+','_',str(k).strip().lower()).strip('_'):str(v or '').strip() for k,v in row.items() if k}
            address = row.get('ip') or row.get('ip_address') or row.get('client_ip','')
            try:
                address = str(ipaddress.ip_address(address)) if address else ""
            except ValueError:
                print(f"Skipped invalid asset IP: {address}")
                continue
            mac = normalize_mac(row.get('mac') or row.get('mac_address') or row.get('client_mac',''))
            if not address and not mac:
                continue
            # Only recognized inventory fields are retained; authentication or other columns are ignored.
            assets.append({"ip":address,"mac":mac,"hostname":row.get('hostname') or row.get('host_name') or row.get('device_name') or row.get('name',''),
                           "vendor":row.get('vendor',''),"type":row.get('type',''),"site":row.get('site',''),
                           "vlan":row.get('vlan',''),"source":row.get('source','Imported asset inventory'),
                           "notes":row.get('notes','')})
    return assets


def collect_scope_candidates(local, host_routes, switches, imported_scopes):
    """Merge route and inventory evidence without creating scanning authority."""
    records = defaultdict(list)
    for group in (local, host_routes):
        for net, labels in group.items():
            records[str(net)].extend(str(label) for label in labels)
    for switch in switches.values():
        for route in [*switch.get('connected_routes',[]), *switch.get('routing_table',[])]:
            try:
                net = ipaddress.IPv4Network(route['scope'])
            except (ValueError,KeyError):
                continue
            if net.prefixlen==0:
                continue # A default route never implies a target range.
            records[str(net)].append(f"{route.get('source_ip',switch['source_ip'])}: {route.get('route_code','C')} {route.get('interface','')} via {route.get('next_hop','') or 'on link'}")
    for entry in imported_scopes:
        records[entry['scope']].append(entry['evidence'])
    eligible = {}
    evidence = []
    for scope,labels in sorted(records.items(),key=lambda pair:(ipaddress.ip_network(pair[0]).version,int(ipaddress.ip_network(pair[0]).network_address),ipaddress.ip_network(pair[0]).prefixlen)):
        network = ipaddress.ip_network(scope)
        approved_type = isinstance(network,ipaddress.IPv4Network) and network.prefixlen>0 and any(network.subnet_of(parent) for parent in ALLOWED)
        labels = list(dict.fromkeys(labels))
        evidence.append({'scope':str(network),'sources':labels,'eligible_for_discovery':approved_type})
        if approved_type:
            eligible[network] = labels
    return eligible,evidence


def choose_candidates(title, candidates):
    if not candidates:
        print(f"\n{title}: none available.")
        return []
    options = sorted(candidates, key=lambda n: (int(n.network_address), n.prefixlen))
    print(f"\n{title} (no probes have started for these networks):")
    for i, net in enumerate(options, 1):
        print(f"  {i:2}. {str(net):19} {net.num_addresses:5} addresses | {'; '.join(candidates[net])}")
    while True:
        selection = input("Choose numbers (e.g., 1,3), 'all' authorized ranges, 'small' for listed /23-or-smaller ranges, or Enter to skip: ").strip().lower()
        if not selection:
            return []
        if selection == "all":
            return options
        if selection == "small":
            return [network for network in options if network.num_addresses<=512]
        try:
            indices = list(dict.fromkeys(int(x.strip()) for x in selection.split(',')))
            if all(1 <= i <= len(options) for i in indices):
                return [options[i-1] for i in indices]
        except ValueError:
            pass
        print("Please enter listed numbers, 'all', 'small', or press Enter.")


def normalize_approved_scopes(selected):
    """No duplicate probes; split approved ranges into bounded discovery batches."""
    keep = []
    for net in sorted(set(selected), key=lambda n: (n.prefixlen, int(n.network_address))):
        if not any(net.subnet_of(parent) for parent in ALLOWED):
            raise ValueError(f"Only private IPv4 networks can be discovered: {net}")
        if not any(net.subnet_of(existing) for existing in keep):
            keep.append(net)
    count = sum(net.num_addresses for net in keep)
    if count > MAX_GUIDED_ADDRESSES:
        raise ValueError(f"Selected ranges cover {count:,} addresses; the per-run safety limit is {MAX_GUIDED_ADDRESSES:,}. Choose fewer ranges and use additional approved runs.")
    batches = []
    for net in keep:
        if net.num_addresses > 512:
            batches.extend(net.subnets(new_prefix=23))
        else:
            batches.append(net)
    return keep, sorted(batches, key=lambda net: (int(net.network_address), net.prefixlen))


def build_coverage(approved, scan_results, switches, scope_evidence=None):
    complete = list(ipaddress.collapse_addresses(ipaddress.IPv4Network(row["scope"]) for row in scan_results if row["status"] == "Completed"))
    incomplete = [ipaddress.IPv4Network(row["scope"]) for row in scan_results if row["status"] in ("Failed", "Cancelled")]
    if scope_evidence is None:
        _,scope_evidence=collect_scope_candidates({}, {}, switches, [])
    reported = defaultdict(list)
    for record in scope_evidence:
        try: net=ipaddress.ip_network(record['scope'])
        except (KeyError,ValueError): continue
        reported[net].extend(record.get('sources',[]))
    for row in scan_results:
        reported[ipaddress.IPv4Network(row['scope'])].append('Host-discovery batch')
    known = []
    for net, sources in sorted(reported.items(), key=lambda pair: (pair[0].version,int(pair[0].network_address), pair[0].prefixlen)):
        eligible=isinstance(net,ipaddress.IPv4Network) and net.prefixlen>0 and any(net.subnet_of(parent) for parent in ALLOWED)
        status = ("Inventory only (not an active discovery scope)" if not eligible else
                  "Completed scan scope" if any(net.subnet_of(done) for done in complete) else
                  "Partially covered" if any(net.overlaps(done) for done in complete) else
                  "Failed or incomplete scan" if any(net.overlaps(attempt) for attempt in incomplete) else "Not scanned")
        known.append({"scope": str(net), "status": status, "evidence": "; ".join(sorted(set(sources))),"eligible_for_discovery":eligible})
    notes = ["A /24 describes only one subnet. The map includes discovered scopes plus known local, static, dynamic, connected and imported network candidates.",
             "Host discovery covers only explicitly approved private IPv4 ranges. Completed means attempted, not that every possible host responded.",
             "Routing entries and imported inventory are evidence, not authorization to probe or proof of reachability. Default routes are excluded from discovery.",
             "ACLs, routing policy, isolated VLANs, VRFs, sleeping devices, IPv6-only networks and management access restrictions may limit visibility. For separated sites or address realms, run authorized collectors separately and combine exported maps."]
    return {"approved_networks": [str(n) for n in approved], "scan_results": scan_results,
            "reported_networks": known, "notes": notes}


def compare_previous_snapshot(data, out_dir):
    """Compare like-for-like completed IPv4 discovery scopes, never label a silent IP down."""
    result = {"baseline": "None", "comparable_scopes": [], "changes": [],
              "note": "Changes describe observations, not proof a device joined, left, or changed ownership."}
    if data.get("demo") or out_dir.parent.name != "SecureCrawler_Results":
        result["note"] = "No historical comparison for a synthetic or manually located result. Guided timestamped runs support comparison."
        return result
    candidates = sorted((p for p in out_dir.parent.glob("*/network_inventory.json") if p.parent.resolve()!=out_dir.resolve()),
                        key=lambda p: p.parent.name, reverse=True)
    previous = None
    for path in candidates:
        try:
            candidate = load_inventory(path)
            if not candidate.get("demo") and candidate.get("site_label","Local observation").casefold()==data.get("site_label","Local observation").casefold():
                previous = candidate
                result["baseline"] = path.parent.name
                break
        except (OSError, ValueError, KeyError, TypeError):
            continue
    if previous is None:
        result["note"] = "No earlier non-demo guided inventory was found; this run establishes a baseline."
        return result
    def completed_inventory(record):
        scopes = {n["scope"]: {h["ip"]: h for h in n["hosts"]} for n in record["networks"]}
        status = record.get("coverage", {}).get("scan_results", [])
        if status:
            good = {r["scope"] for r in status if r["status"] == "Completed"}
            return {scope:hosts for scope,hosts in scopes.items() if scope in good}
        return scopes
    before, after = completed_inventory(previous), completed_inventory(data)
    result["comparable_scopes"] = sorted(set(before)&set(after))
    if not result["comparable_scopes"]:
        result["note"] = "No matching completed subnet scope was present in both snapshots; no address-level changes inferred."
    for scope in result["comparable_scopes"]:
        old, new = before[scope], after[scope]
        for ip in sorted(set(new)-set(old), key=ipaddress.IPv4Address):
            result["changes"].append({"scope":scope,"address":ip,"observation":"New response in current sample"})
        for ip in sorted(set(old)-set(new), key=ipaddress.IPv4Address):
            result["changes"].append({"scope":scope,"address":ip,"observation":"No response recorded in current sample"})
        for ip in sorted(set(old)&set(new), key=ipaddress.IPv4Address):
            a,b = normalize_mac(old[ip].get("mac","")), normalize_mac(new[ip].get("mac",""))
            if a and b and a != b:
                result["changes"].append({"scope":scope,"address":ip,"observation":f"Different MAC observations: {a} → {b}"})
    return result


def write_change_report(changes, out_dir):
    esc = lambda x: html.escape(str(x), quote=True)
    rows = ''.join(f'<tr><td>{esc(r["scope"])}</td><td>{esc(r["address"])}</td><td>{esc(r["observation"])}</td></tr>' for r in changes["changes"])
    page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>SecureCrawler | Snapshot changes</title><style>body{{background:#0b1926;color:#e4edf4;font:15px system-ui;padding:30px;max-width:1100px;margin:auto}}a{{color:#52daca}}table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;border-bottom:1px solid #395060;padding:10px}}th{{color:#52daca}}</style></head><body><h1>SecureCrawler · Snapshot changes</h1><p><a href="unified_topology.html">Back to the network map</a></p><p>Baseline: {esc(changes['baseline'])} · Comparable scopes: {len(changes['comparable_scopes'])} · Changed observations: {len(changes['changes'])}</p><p>{esc(changes['note'])}</p><table><thead><tr><th>Scope</th><th>IP address</th><th>Observation</th></tr></thead><tbody>{rows}</tbody></table></body></html>'''
    (out_dir/"network_changes.html").write_text(page,encoding="utf-8")
    (out_dir/"network_changes.json").write_text(json.dumps(changes,indent=2),encoding="utf-8")


def write_run_summary(data, out_dir):
    graph_summary = data.get("unified_topology_summary", {})
    coverage = data.get("coverage", {})
    changes = data.get("change_summary", {})
    rows = coverage.get("scan_results", [])
    connected = coverage.get("reported_networks", [])
    responding = sum(len(n.get("hosts", [])) for n in data.get("networks", []))
    body = ["SECURECRAWLER | QUICK RESULTS", "Open unified_topology.html for the interactive map.",
            "Open network_map.html for detailed evidence; network_changes.html for snapshot comparison.", "", f"Scope/realm: {data.get('site_label','Local observation')}",f"Responding IPv4 addresses (host discovery only): {responding}",f"Imported endpoint observations: {len(data.get('imported_assets',[]))}",
            f"Unified nodes: {graph_summary.get('nodes', 0)}", f"Evidence relationships: {graph_summary.get('relationships', 0)}",
            f"Reporting switch sources: {len(data.get('switch_evidence', []))}",
            f"Discovery scopes completed: {sum(r.get('status')=='Completed' for r in rows)} of {len(rows)}",
            f"Changed observations vs. previous comparable run: {changes.get('observations', 0)}", "",
            "DISCOVERY SCOPE STATUS"]
    body.extend(f"- {r.get('scope')}: {r.get('status')} | replies: {r.get('responding_hosts', 'n/a')} | {r.get('note', '')}" for r in rows)
    if not rows:
        body.append("No guided scan coverage was recorded (import or demonstration mode may be in use).")
    body += ["", "KNOWN NETWORK CANDIDATES AND COVERAGE"]
    body.extend(f"- {r.get('scope')}: {r.get('status')} | {r.get('evidence')}" for r in connected)
    if not connected:
        body.append("No additional route or network inventory evidence collected.")
    body += ["", "LIMITATIONS"] + list(coverage.get("notes", ["The map represents collected evidence only; it is not proof of every network device."]))
    body += ["", "All output files are local; protect them because network topology may be sensitive."]
    (out_dir / "RUN_SUMMARY.txt").write_text("\n".join(body)+"\n", encoding="utf-8")


def write_csv_rows(path, columns, rows):
    """Spreadsheet-friendly UTF-8 CSV. Escape spreadsheet formula prefixes from device/inventory data."""
    def clean(value):
        if value is None: return ''
        if isinstance(value,(int,float,bool)):return value
        value=str(value)
        if value.lstrip().startswith(('=','+','-','@')) or value.startswith(('\t','\r','\n')):
            return "'"+value
        return value
    with Path(path).open('w',encoding='utf-8-sig',newline='') as handle:
        writer=csv.DictWriter(handle,fieldnames=columns)
        writer.writeheader()
        for row in rows:writer.writerow({key:clean(row.get(key,'')) for key in columns})


def write_catalogs(data,out_dir):
    site=data.get('site_label','Local observation')
    rows=[]
    for record in data.get('coverage',{}).get('reported_networks',[]):
        rows.append({'site':site,**record})
    if not rows:
        rows=[{'site':site,'scope':n['scope'],'status':'Inventory response scope','eligible_for_discovery':True,'evidence':'Existing discovery inventory'} for n in data.get('networks',[])]
    write_csv_rows(out_dir/'network_catalog.csv',['site','scope','status','eligible_for_discovery','evidence'],rows)
    records=[]
    for network in data.get('networks',[]):
        for h in network['hosts']:
            records.append({'site':site,'observation':'Responding IPv4 address','ip':h['ip'],'mac':h.get('mac',''),'vendor':h.get('vendor',''),'scope':network['scope'],'evidence':h.get('evidence','')})
    for h in data.get('imported_assets',[]):
        records.append({**h,'site':h.get('site') or site,'observation':'Imported inventory record (not a live response)','evidence':h.get('source','')})
    for a in data.get('arp_evidence',[]):
        records.append({'site':site,'observation':'ARP cache observation','ip':a.get('ip',''),'mac':a.get('mac',''),'vlan':a.get('vlan',''),'reporting_device':a.get('source_ip',''),'evidence':f"Interface {a.get('interface','')}; cached observation"})
    for s in data.get('switch_evidence',[]):
        for h in s.get('mac_entries',[]):
            matches=h.get('ip_evidence',[]) or [{}]
            for match in matches:
                records.append({'site':site,'observation':'Learned MAC / egress observation','ip':match.get('ip',''),'mac':h.get('mac',''),'vendor':match.get('vendor',''),'vlan':h.get('vlan',''),'reporting_device':s['source_ip'],'learned_port':h.get('port',''),'evidence':h.get('role_hint','')+'; '+match.get('evidence','')})
    for e in data.get('topology_links',[]):
        records.append({'site':site,'observation':e.get('protocol','CDP')+' reported neighbor','ip':e.get('neighbor_ip',''),'hostname':e.get('neighbor_name',''),'type':e.get('capabilities',''),'reporting_device':e.get('source_ip',''),'learned_port':e.get('local_port',''),'evidence':e.get('evidence','')})
    write_csv_rows(out_dir/'endpoint_catalog.csv',['site','observation','ip','mac','hostname','vendor','type','vlan','scope','reporting_device','learned_port','source','evidence'],records)


def guided_workflow(args):
    """Friendly, explicit-scope workflow for the launcher. No hardcoded network IPs."""
    if not sys.stdin.isatty():
        print("Run the guided launcher in an interactive terminal.", file=sys.stderr)
        return 2
    out_dir = args.out or (Path("SecureCrawler_Results") / dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    out_dir.mkdir(parents=True, exist_ok=True)
    print("\nSECURECRAWLER 1.1 | ORGANIZATION NETWORK DISCOVERY")
    print("Select networks you own or have permission to discover. No port scanning or automatic credential guessing is used.")
    print(f"Results will be saved locally in: {out_dir.resolve()}")
    print("\nSTEP 1: Identify the observation location. Use a distinct label for each branch, site or overlapping IP address realm.")
    site=input("Site / addressing-realm label (Enter = Local observation): ").strip() or "Local observation"
    print("\nSTEP 2: Read the computer's existing network information. A /24 contains only one subnet; other VLANs and routed networks need their own evidence and approval.")
    try:
        local = detect_local_candidates()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Automatic adapter detection unavailable ({type(exc).__name__}); manual approved range entry is available.")
        local = {}
    try:
        host_routes=detect_host_route_candidates()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print(f"Local route inventory unavailable ({type(exc).__name__}); other evidence sources remain available.")
        host_routes={}
    print(f"Detected {len(local)} local subnet(s) and {len(host_routes)} explicit private host route candidate(s). A default gateway is not an organization-wide network range.")
    print("\nSTEP 3 (optional): Import an organization's authoritative subnet inventory and known endpoints from IPAM, DHCP, firewall exports, wireless controller, CMDB, cloud or VPN records.")
    print("Use the included CSV templates. These files are read offline and their contents do not grant scanning permission.")
    imported_scopes=[]; imported_assets=[]
    scope_file=input("Subnet manifest CSV/TXT path (Enter to skip): ").strip().strip('"')
    if scope_file:
        try:
            imported_scopes=load_scope_manifest(scope_file);print(f"Imported {len(imported_scopes)} network inventory entries.")
        except (OSError,ValueError,csv.Error) as exc:
            print(f"Scope import skipped ({type(exc).__name__}).")
    asset_file=input("Endpoint inventory CSV path (Enter to skip): ").strip().strip('"')
    if asset_file:
        try:
            imported_assets=load_asset_manifest(asset_file);print(f"Imported {len(imported_assets)} asset observations; these are not live responses.")
        except (OSError,ValueError,csv.Error) as exc:
            print(f"Asset import skipped ({type(exc).__name__}).")
    data = {"project": "SecureCrawler", "version": "1.1", "demo": False,"site_label":site,
            "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "networks": [],"imported_assets":imported_assets}
    links, arp, switches, collection = [], [], {}, []
    if not args.discovery_only:
        print("\nSTEP 4 (optional): Infrastructure collection. For Cisco IOS/IOS XE routers or switches, obtain reported VLANs, CDP/LLDP neighbors, MAC/ARP observations and connected/static/dynamic routes.")
        print("A management IP is the address used by your IT team to administer a switch or router, NOT an endpoint range like 172.16.0.0/24. It must be approved and have an independently verified SSH host key.")
        print("Non-Cisco routers/firewalls/controllers can be represented using the manifest and endpoint import instead of unsupported SSH commands.")
        try:
            gateways = detect_gateway_candidates()
        except (OSError, ValueError, subprocess.SubprocessError):
            gateways = []
        if gateways:
            print("Default gateway candidates (not confirmed as Cisco switches):")
            for index, (address, aliases) in enumerate(gateways, 1):
                print(f"  G{index}. {address} | {', '.join(aliases)}")
        raw = input("Enter authorized device management IP(s) or administrator-verified gateway G-number(s), comma-separated; press Enter if you do not know/have permission: ").strip()
        if raw:
            try:
                tokens = []
                for item in raw.split(','):
                    value = item.strip()
                    if re.fullmatch(r"G\d+", value, re.I):
                        index = int(value[1:])
                        if not 1 <= index <= len(gateways):
                            raise ValueError("Invalid default gateway selection.")
                        value = gateways[index-1][0]
                    tokens.append(parse_ssh_target(value))
                targets = list(dict.fromkeys(tokens))
                if len(targets) > 10:
                    raise ValueError("Use at most ten management devices per guided run.")
            except (argparse.ArgumentTypeError, ValueError) as exc:
                print(f"Infrastructure collection skipped: {exc}")
                targets = []
            if targets and input(f"Confirm authorized read-only SSH access to {', '.join(targets)} [yes/no]: ").strip().lower()=="yes":
                if not args.known_hosts.is_file():
                    print("No trusted SSH known_hosts file. Infrastructure collection skipped; ask your administrator to register verified host keys first.")
                    collection.extend({"source_ip": source, "command": "SSH connection", "status": "Skipped: trusted host-key file missing", "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")} for source in targets)
                else:
                    try:
                        import netmiko, paramiko
                    except ImportError:
                        print("SSH libraries are not installed. Use the infrastructure mode in the launcher.")
                        collection.extend({"source_ip": source, "command": "SSH connection", "status": "Skipped: SSH libraries unavailable", "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")} for source in targets)
                    else:
                        for source in targets:
                            try:
                                outputs, states = collect_switch_ssh(source, args.known_hosts, out_dir)
                                links, arp, switches = merge_ssh_evidence(source, outputs, states, links, arp, switches)
                                collection.extend(states)
                            except KeyboardInterrupt:
                                print("\nSSH collection stopped. Earlier collected evidence retained.")
                                break
            elif targets:
                collection.extend({"source_ip": source, "command": "SSH connection", "status": "Skipped: authorization confirmation declined", "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")} for source in targets)
    else:
        print("\nSTEP 4 skipped: Quick map mode does not log in to infrastructure. Unknown routed VLANs may require infrastructure mode or a subnet manifest.")
    combined_candidates,scope_evidence=collect_scope_candidates(local,host_routes,switches,imported_scopes)
    print("\nSTEP 5: Select the organization's actual authorized discovery scopes. To discover other subnets, select their own prefixes from the list. Selecting only one /24 will scan only that /24.")
    print("Routes can include transit, VPN, backup or aggregate prefixes; select only networks your organization has approved. IPv6/public inventory entries are represented but never actively scanned by this release.")
    selected=choose_candidates("Combined scope candidates: local adapters, host routes, authorized infrastructure and imported network inventory",combined_candidates)
    extra = input("Additional authorized private IPv4 network prefixes, if your administrator supplied any (comma-separated CIDRs; Enter to skip): ").strip()
    if extra:
        try:
            additional = [ipaddress.IPv4Network(value.strip(), strict=True) for value in extra.split(',')]
            if not all(any(net.subnet_of(parent) for parent in ALLOWED) for net in additional):
                raise ValueError("Only explicitly authorized private IPv4 ranges are accepted.")
            selected.extend(additional)
            for net in additional:
                scope_evidence.append({'scope':str(net),'sources':['Operator-supplied approved scope candidate'],'eligible_for_discovery':True})
        except ValueError:
            print("One additional range was invalid. Discarding the additional selection; other selected networks are retained.")
    while True:
        try:
            approved, batches = normalize_approved_scopes(selected)
            break
        except ValueError as exc:
            print(f"Discovery not started: {exc}")
            selected = choose_candidates("Choose a smaller subset of your selected ranges", {net:["Previously selected range"] for net in selected})
            if not selected:
                smaller = input("Enter a smaller explicitly approved private IPv4 CIDR, or press Enter to skip host discovery: ").strip()
                if not smaller:
                    approved, batches = [], []
                    break
                try:
                    selected = [ipaddress.IPv4Network(smaller, strict=True)]
                    if not any(selected[0].subnet_of(parent) for parent in ALLOWED):
                        raise ValueError("Not a private IPv4 network")
                    scope_evidence.append({'scope':str(selected[0]),'sources':['Operator-supplied narrower range candidate'],'eligible_for_discovery':True})
                except ValueError:
                    print("Invalid private IPv4 CIDR; host discovery skipped.")
                    approved, batches = [], []
                    break
    scan_results = []
    proceed = False
    if batches:
        print(f"\nSelected {len(approved)} authorized range(s), {sum(n.num_addresses for n in approved):,} addresses, {len(batches)} bounded scan batch(es):")
        for net in approved:
            print("  " + str(net))
        proceed = input("Confirm authorization to perform host discovery on ALL listed ranges [yes/no]: ").strip().lower()=="yes"
    nmap_path = shutil.which("nmap")
    if batches and not proceed:
        scan_results = [{"scope": str(net), "status": "Not attempted", "note": "Authorization confirmation declined."} for net in batches]
        approved = []
    elif batches and not nmap_path:
        scan_results = [{"scope": str(net), "status": "Not attempted", "note": "Nmap unavailable."} for net in batches]
    elif proceed:
        for i, net in enumerate(batches):
            print(f"\nDiscovery batch {i+1}/{len(batches)}")
            try:
                hosts = discover(net, nmap_path)
                data["networks"].append({"scope": str(net), "hosts": hosts})
                scan_results.append({"scope": str(net), "status": "Completed", "responding_hosts": len(hosts), "note": "Scoped host discovery only."})
                print(f"  {len(hosts)} responding IPv4 addresses recorded.")
            except KeyboardInterrupt:
                print("\nDiscovery stopped; saving the completed evidence.")
                scan_results.extend({"scope": str(rest), "status": "Cancelled", "note": "Discovery stopped by user."} for rest in batches[i:])
                break
            except (subprocess.SubprocessError, ET.ParseError, OSError, ValueError) as exc:
                scan_results.append({"scope": str(net), "status": "Failed", "note": type(exc).__name__})
                print(f"  Scope could not complete ({type(exc).__name__}); moving to next approved scope.")
    else:
        print("No host discovery scopes selected. Reporting collected infrastructure evidence, if present.")
    data["topology_links"] = unique_links(links)
    data["arp_evidence"] = arp
    data["switch_evidence"] = [correlate_switch(s, data["networks"], data["topology_links"], arp) for s in switches.values()]
    data["ssh_collection"] = collection
    data["coverage"] = build_coverage(approved, scan_results, switches, scope_evidence)
    data['scope_evidence']=[{'scope':r['scope'],'sources':[r['evidence']], 'eligible_for_discovery':r['eligible_for_discovery'],'status':r['status']} for r in data['coverage']['reported_networks']]
    data["report_generated_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    graph = build_unified_topology(data)
    data["unified_topology_summary"] = {"nodes": len(graph["nodes"]), "relationships": len(graph["edges"]), "default_layout_root": graph["default_root"]}
    changes = compare_previous_snapshot(data,out_dir)
    data["change_summary"] = {"baseline":changes["baseline"], "comparable_scopes":len(changes["comparable_scopes"]), "observations":len(changes["changes"])}
    write_report(data, out_dir)
    write_unified_topology(graph, out_dir)
    write_run_summary(data, out_dir)
    write_change_report(changes,out_dir)
    write_catalogs(data,out_dir)
    print("\nDiscovery report complete. Review the Coverage section for unscanned or failed ranges.")
    try:
        webbrowser.open((out_dir / "unified_topology.html").resolve().as_uri())
    except Exception:
        print("Open unified_topology.html from the results folder to view the map.")
    return 0


def make_graph(network):
    """Render a subnet membership diagram, not claimed physical links."""
    esc = lambda x: html.escape(str(x), quote=True)
    rows = network["hosts"]
    cols = 4
    host_w, host_h, gap = 210, 74, 20
    width = cols * (host_w + gap) + gap
    if not rows:
        return '<p class="muted">No responding devices were recorded.</p>'
    height = 130 + ((len(rows) + cols - 1) // cols) * (host_h + 35)
    elements = [f'<svg viewBox="0 0 {width} {height}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Subnet membership diagram">',
                '<defs><style>.device{fill:#16354e;stroke:#4f8ab3;stroke-width:1.4}.name{font:600 15px system-ui;fill:#f1f6fa}.meta{font:12px system-ui;fill:#bed4e6}.link{stroke:#718fa6;stroke-dasharray:5 4;fill:none;stroke-width:1.2}</style></defs>']
    center = width / 2
    elements.append(f'<rect x="{center-123}" y="12" width="246" height="62" rx="8" fill="#0a6478" stroke="#50cad1"/>')
    elements.append(f'<text class="name" x="{center}" y="35" text-anchor="middle">{esc(network["scope"])}</text>')
    elements.append(f'<text class="meta" x="{center}" y="55" text-anchor="middle">{len(rows)} responding devices</text>')
    for i, host in enumerate(rows):
        x = gap + (i % cols) * (host_w + gap)
        y = 108 + (i // cols) * (host_h + 35)
        mid = x + host_w / 2
        elements.append(f'<path class="link" d="M {center} 74 L {center} 91 L {mid} 91 L {mid} {y}"/>')
    for i, host in enumerate(rows):
        x = gap + (i % cols) * (host_w + gap)
        y = 108 + (i // cols) * (host_h + 35)
        mid = x + host_w / 2
        elements.append(f'<rect class="device" x="{x}" y="{y}" width="{host_w}" height="{host_h}" rx="7"/>')
        elements.append(f'<text class="name" x="{mid}" y="{y+21}" text-anchor="middle">{esc(host["ip"])}</text>')
        elements.append(f'<text class="meta" x="{mid}" y="{y+41}" text-anchor="middle">MAC: {esc(host["mac"])}</text>')
        elements.append(f'<text class="meta" x="{mid}" y="{y+58}" text-anchor="middle">{esc(host["vendor"][:28])}</text>')
    elements.append('</svg>')
    return ''.join(elements)


def write_report(data, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    esc = lambda x: html.escape(str(x), quote=True)
    total = sum(len(n["hosts"]) for n in data["networks"])
    vendors = Counter(h["vendor"] for n in data["networks"] for h in n["hosts"])
    links = data.get("topology_links", [])
    groups = defaultdict(list)
    for link in links:
        groups[link["source_ip"]].append(link)
    vendor_rows = ''.join(f'<tr><td>{esc(v)}</td><td>{count}</td></tr>' for v, count in sorted(vendors.items(), key=lambda item: (-item[1], item[0])))
    topology = ''.join(f'<section><h2>CDP / LLDP neighbor observations from {esc(source)}</h2>{make_adjacency(source, observed)}</section>' for source, observed in groups.items())
    if not topology:
        topology = '<section><h2>Topology evidence</h2><p class="muted">No CDP/LLDP evidence imported. Subnet membership is known, but inter-device links remain unverified.</p></section>'
    switches = data.get("switch_evidence", [])
    switch_sections = ''.join(make_switch_section(switch) for switch in switches)
    if not switch_sections:
        switch_sections = '<section><h2>VLAN and MAC-to-port evidence</h2><p class="muted">No VLAN, trunk or MAC table transcripts imported.</p></section>'
    collection_section = make_collection_section(data.get("ssh_collection", []))
    assets=data.get('imported_assets',[])
    asset_rows=''.join('<tr>'+''.join(f'<td>{esc(asset.get(key,""))}</td>' for key in ('ip','mac','hostname','vendor','type','site','vlan','source'))+'</tr>' for asset in assets)
    imported_section=f'<section><h2>Imported endpoint inventory ({len(assets)})</h2><p class="muted">DHCP, firewall, Wi-Fi, CMDB, cloud or controller records are offline evidence, not verified live responses. IPv6 addresses can be represented from imported data.</p><table class="inventory"><thead><tr><th>IP address</th><th>MAC</th><th>Hostname</th><th>Vendor</th><th>Type</th><th>Site</th><th>VLAN</th><th>Source</th></tr></thead><tbody>{asset_rows}</tbody></table></section>' if assets else ''
    title = "SecureCrawler | Discovery Report"
    banner = "DEMONSTRATION ONLY - synthetic results" if data["demo"] else "AUTHORIZED DISCOVERY - observed responses"
    sections = []
    for network in data["networks"]:
        table = ''.join('<tr>' + ''.join(f'<td>{esc(h[k])}</td>' for k in ("ip", "mac", "vendor", "evidence")) + '</tr>' for h in network["hosts"])
        sections.append(f'<section><h2>{esc(network["scope"])}</h2>{make_graph(network)}<table class="inventory"><thead><tr><th>IPv4 address</th><th>MAC address</th><th>Vendor</th><th>Discovery evidence</th></tr></thead><tbody>{table}</tbody></table></section>')
    page = f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>
<style>body{{margin:0;background:#0b1926;color:#e4edf4;font:15px system-ui;padding:30px}}main{{max-width:1150px;margin:auto}}h1{{font-size:32px;margin-bottom:5px}}h2{{font-size:22px}}.muted{{color:#b7c6d1}}.badge{{display:inline-block;background:#11495b;color:#bdeeff;border:1px solid #368093;padding:7px 12px;border-radius:20px}}section{{margin-top:20px;background:#112536;border:1px solid #2e4c60;padding:18px;border-radius:10px;overflow:auto}}svg{{display:block;width:100%;min-width:680px}}table{{border-collapse:collapse;width:100%;margin-top:15px;text-align:left}}td,th{{padding:8px;border-bottom:1px solid #395060}}th{{color:#7ce2e8}}footer{{margin:20px 0;color:#b7c6d1}}</style></head>
<body><main><h1>SecureCrawler</h1><p class="muted">Organization network discovery and topology &middot; v1.1</p><p><a href="unified_topology.html" style="color:#7ce2e8">Open the interactive unified topology</a></p><p class="badge">{banner}</p><p><b>{total}</b> responding devices in <b>{len(data['networks'])}</b> configured subnet(s) &middot; <b>{len(links)}</b> CDP/LLDP-reported directed neighbor link(s) &middot; <b>{len(switches)}</b> switch evidence source(s) &middot; Inventory timestamp: {esc(data['generated_utc'])}</p><p class="muted">Dashed links show logical membership only. Solid teal links show CDP/LLDP advertisements from imported transcripts; they do not prove every physical link. Dynamic MAC records show learned egress, not necessarily direct attachment.</p><section><h2>Asset vendor summary</h2><table><thead><tr><th>Vendor</th><th>Responding addresses</th></tr></thead><tbody>{vendor_rows}</tbody></table></section><section><h2>Search inventory and MAC observations</h2><label for="query">Filter by IP, MAC, vendor, VLAN, port or evidence: </label><input id="query" type="search" placeholder="Example: Gi1/0/1" style="background:#0b1926;color:#e4edf4;border:1px solid #4f8ab3;border-radius:6px;padding:9px;width:240px"><p class="muted">The filter applies to asset inventory and MAC-to-port rows.</p></section>{collection_section}{topology}{switch_sections}{imported_section}{''.join(sections)}<footer>Local-only report. No port scan or vulnerability test was performed.</footer></main><script>document.getElementById('query').addEventListener('input', function() {{ const q=this.value.toLowerCase(); document.querySelectorAll('table.inventory tbody tr').forEach(row=>{{row.hidden=!row.textContent.toLowerCase().includes(q);}}); }});</script></body></html>'''
    (out_dir / "network_map.html").write_text(page, encoding="utf-8")
    (out_dir / "network_inventory.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"HTML report: {(out_dir / 'network_map.html').resolve()}")
    print(f"JSON inventory: {(out_dir / 'network_inventory.json').resolve()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guided", action="store_true", help="Interactive setup: select authorized networks, optionally collect switch data, discover devices and open a timestamped report.")
    parser.add_argument("--combine", action="append", type=Path, metavar="INVENTORY", help="Offline combination of two or more site/vantage inventories; repeat once per inventory. Distinct observation identities are preserved.")
    parser.add_argument("--discovery-only", action="store_true", help="With --guided, skip SSH credentials and infrastructure collection.")
    parser.add_argument("--demo", action="store_true", help="Generate a synthetic map; no network activity.")
    parser.add_argument("--inventory", type=Path, help="Reuse an existing SecureCrawler JSON inventory without network activity.")
    parser.add_argument("--auto-scope", action="store_true", help="Windows: list eligible locally configured private IPv4 networks, ask you to choose one and confirm authorization before discovery.")
    parser.add_argument("--root", type=ipaddress.IPv4Address, help="Optional collected reporting device IPv4 address for the initial visual layout; otherwise automatically choose from collected infrastructure evidence.")
    parser.add_argument("--cdp", action="append", nargs=2, metavar=("SOURCE_IP", "FILE"), help="Import a read-only Cisco 'show cdp neighbors detail' transcript; repeat for additional reporting switches.")
    parser.add_argument("--lldp", action="append", nargs=2, metavar=("SOURCE_IP", "FILE"), help="Import Cisco-format show lldp neighbors detail transcript.")
    parser.add_argument("--route-table", action="append", nargs=2, metavar=("SOURCE_IP", "FILE"), help="Import a Cisco show ip route transcript for offline topology evidence; never grants scan authority.")
    parser.add_argument("--switch", action="append", nargs=4, metavar=("SOURCE_IP", "VLAN_FILE", "MAC_FILE", "TRUNK_FILE"), help="Import show vlan brief, show mac address-table dynamic and show interfaces trunk exports from one authorized switch; repeat for additional switches.")
    parser.add_argument("--arp", action="append", nargs=2, metavar=("SOURCE_IP", "ARP_FILE"), help="Optional show ip arp transcript for matching IP addresses; repeat for additional reporting devices.")
    parser.add_argument("--ssh-switch", action="append", type=parse_ssh_target, metavar="MANAGEMENT_IP", help="Collect fixed read-only Cisco IOS show commands via SSH from one explicitly authorized management IP; repeat for up to ten distinct switches.")
    parser.add_argument("--known-hosts", type=Path, default=Path.home() / ".ssh" / "known_hosts", help="OpenSSH-format trusted SSH host-key file, default: ~/.ssh/known_hosts.")
    parser.add_argument("--scope", action="append", type=parse_scope, help="Explicit authorized private IPv4 CIDR; repeat for additional subnets.")
    parser.add_argument("--authorized", action="store_true", help="Confirm authority for all explicitly listed discovery scopes and SSH targets.")
    parser.add_argument("--out", type=Path, help="Local report directory; guided mode defaults to a unique timestamped results folder.")
    args = parser.parse_args()
    if sum(bool(x) for x in (args.guided, args.demo, args.scope, args.inventory, args.auto_scope,args.combine)) != 1:
        parser.error("Choose exactly one of --guided, --demo, --scope, --auto-scope, --inventory or --combine.")
    if args.combine:
        if args.ssh_switch or args.cdp or args.lldp or args.switch or args.arp or args.route_table or args.root:
            parser.error("Combine mode is offline; provide only inventory files and the output folder.")
        try:
            combine_organization_inventories(args.combine,args.out or (Path('SecureCrawler_Results')/dt.datetime.now().strftime('%Y%m%d_%H%M%S_%f')))
            return 0
        except (ValueError,OSError,KeyError,TypeError) as exc:
            parser.error(f"Invalid organization combination: {exc}")
    if args.guided:
        if args.cdp or args.lldp or args.route_table or args.switch or args.arp or args.ssh_switch or args.root:
            parser.error("Guided mode prompts for switch management addresses; do not combine it with manually supplied evidence options.")
        try:
            return guided_workflow(args)
        except (KeyboardInterrupt, EOFError):
            print("\nGuided operation cancelled.")
            return 2
    if args.discovery_only:
        parser.error("--discovery-only is used with --guided.")
    if args.out is None:
        args.out = Path("securecrawler_v1_1_output")
    if args.demo and (args.cdp or args.lldp or args.route_table or args.switch or args.arp or args.ssh_switch):
        parser.error("Do not mix live transcripts with synthetic demo data.")
    if args.ssh_switch:
        if not args.authorized:
            parser.error("SSH collection requires --authorized.")
        if len(args.ssh_switch) > 10 or len(set(args.ssh_switch)) != len(args.ssh_switch):
            parser.error("Specify at most ten unique, explicit switch management addresses per run.")
        if not args.known_hosts.is_file():
            parser.error(f"Trusted known_hosts file does not exist: {args.known_hosts}. Verify and register switch SSH host keys first.")
        if not sys.stdin.isatty():
            parser.error("Run SSH collection in an interactive CMD or terminal for secure credential prompts.")
        try:
            import netmiko
            import paramiko
        except ImportError:
            parser.error("SSH collection requires Netmiko. Install it with: python -m pip install netmiko")
    if args.auto_scope:
        if not args.authorized:
            parser.error("Automatic scope selection requires --authorized plus interactive confirmation of the selected network.")
        if not sys.stdin.isatty():
            parser.error("Use an interactive CMD for automatic network selection.")
        try:
            args.scope = choose_windows_scope()
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            parser.error(f"Automatic scope selection stopped: {exc}")
    data = None
    if args.demo:
        networks = [{"scope": "192.168.56.0/24", "hosts": [
            {"ip": f"192.168.56.{i}", "mac": f"02:00:00:00:00:{i:02x}", "vendor": "Synthetic device", "evidence": "Demo fixture"}
            for i in (1, 10, 11, 12, 15)]}]
    elif args.inventory:
        try:
            data = load_inventory(args.inventory)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(f"Invalid inventory: {exc}")
    else:
        if not args.scope or not args.authorized:
            parser.error("Live discovery requires --scope <CIDR> and --authorized.")
        if sum(n.num_addresses for n in args.scope) > 1024:
            parser.error("Total discovery scope cannot exceed 1024 addresses per run.")
        if len(set(args.scope)) != len(args.scope) or any(a.overlaps(b) for i,a in enumerate(args.scope) for b in args.scope[i+1:]):
            parser.error("Scopes must be unique and non-overlapping.")
        nmap_path = shutil.which("nmap")
        if not nmap_path:
            parser.error("Nmap is required for live discovery; install it and ensure it is on PATH.")
        try:
            networks = [{"scope": str(net), "hosts": discover(net, nmap_path)} for net in args.scope]
        except (subprocess.SubprocessError, ET.ParseError, OSError, ValueError) as exc:
            print(f"Discovery failed: {exc}", file=sys.stderr)
            return 1
    if data is None:
        data = {"project": "SecureCrawler", "version": "1.1", "demo": args.demo,
                "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "networks": networks}
    data["version"] = "1.1"
    if data.get("demo") and (args.cdp or args.lldp or args.route_table or args.switch or args.arp or args.ssh_switch):
        parser.error("Cannot attach live transcripts to synthetic inventory.")
    links = list(data.get("topology_links", []))
    arp = list(data.get("arp_evidence", []))
    switches = {s["source_ip"]: s for s in data.get("switch_evidence", [])}
    collection = list(data.get("ssh_collection", []))
    if args.demo:
        links = parse_cdp("Device ID: DEMO-ACCESS-SWITCH\nIP address: 192.168.56.11\nPlatform: Synthetic switch, Capabilities: Switch\nInterface: GigabitEthernet1/0/1, Port ID (outgoing port): GigabitEthernet0/1\n", "192.168.56.10")
        links.extend(parse_cdp("Device ID: DEMO-EDGE-SWITCH\nIP address: 192.168.56.20\nPlatform: Synthetic switch, Capabilities: Switch\nInterface: GigabitEthernet0/2, Port ID (outgoing port): GigabitEthernet0/1\n", "192.168.56.11"))
        links.extend(parse_lldp("Local Intf: Gi0/3\nChassis id: synthetic-edge\nPort id: Eth0\nSystem Name: DEMO-WIFI-AP\nSystem Description:\nSynthetic access point\nEnabled Capabilities: W\nManagement Addresses:\nIP: 192.168.57.40\n", "192.168.56.11"))
        for link in links:
            link["evidence"] = "Synthetic demonstration only"
        source = "192.168.56.10"
        switches[source] = {"source_ip": source,
                            "vlans": parse_vlan("61 Staff active Gi1/0/2\n66 Lab active Gi1/0/3\n"),
                            "mac_entries": parse_fdb("61 0200.0000.000b DYNAMIC Gi1/0/1\n61 0200.0000.000c DYNAMIC Gi1/0/2\n66 0200.0000.000f DYNAMIC Gi1/0/3\n66 0200.0000.0042 DYNAMIC Gi1/0/3\n66 0200.0000.0015 DYNAMIC Gi1/0/1\n"),
                            "trunks": parse_trunks("Gi1/0/1 on 802.1q trunking 1\nPort Vlans allowed on trunk\nGi1/0/1 61,66\n"),
                            "connected_routes": parse_connected_routes("C 192.168.56.0/24 is directly connected, Vlan61\nC 192.168.57.0/24 is directly connected, Vlan66\n", source),
                            "routing_table":parse_routing_table("C 192.168.56.0/24 is directly connected, Vlan61\nO IA 192.168.70.0/24 [110/2] via 192.168.56.11, 00:02:30, Vlan61\nS* 0.0.0.0/0 [1/0] via 192.168.56.1\n",source)}
        arp = parse_arp("Internet 192.168.56.12 2 0200.0000.000c ARPA Vlan61\nInternet 192.168.57.21 4 0200.0000.0015 ARPA Vlan66\n", source)
        data['site_label']='Synthetic demo organization'
        data['imported_assets']=[{'ip':'192.168.70.15','mac':'02:00:00:00:00:45','hostname':'DEMO-BRANCH-PRINTER','vendor':'Synthetic','type':'Printer','site':'Demo branch','vlan':'70','source':'Synthetic IPAM record','notes':'Inventory-only endpoint'}]
    else:
        try:
            for source, file in args.cdp or []:
                observed = parse_cdp(read_transcript(file), source)
                if not observed:
                    print(f"Warning: no usable CDP neighbor records found in {file}.", file=sys.stderr)
                links.extend(observed)
            for source,file in args.lldp or []:
                observed=parse_lldp(read_transcript(file),source)
                links.extend(observed)
            for source, file in args.arp or []:
                source = str(ipaddress.IPv4Address(source))
                observed = parse_arp(read_transcript(file), source)
                if not observed:
                    print(f"Warning: no usable IPv4 ARP records found in {file}.", file=sys.stderr)
                arp = [item for item in arp if item["source_ip"] != source] + observed
            for source, vlan_file, mac_file, trunk_file in args.switch or []:
                source = str(ipaddress.IPv4Address(source))
                vlans = parse_vlan(read_transcript(vlan_file))
                mac_entries = parse_fdb(read_transcript(mac_file))
                trunks = parse_trunks(read_transcript(trunk_file))
                for records, file in ((vlans, vlan_file), (mac_entries, mac_file), (trunks, trunk_file)):
                    if not records:
                        print(f"Warning: no usable rows parsed from {file}; verify the transcript (empty tables are possible).", file=sys.stderr)
                switches[source] = {"source_ip": source, "vlans": vlans, "mac_entries": mac_entries, "trunks": trunks}
            for source,file in args.route_table or []:
                source=str(ipaddress.IPv4Address(source))
                switch=switches.setdefault(source,{'source_ip':source,'vlans':[],'mac_entries':[],'trunks':[]})
                switch['routing_table']=parse_routing_table(read_transcript(file),source)
        except (ValueError, OSError) as exc:
            parser.error(f"Switch transcript import failed: {exc}")
    collected_any = False
    if args.ssh_switch:
        collection = []
        for source in args.ssh_switch:
            outputs, states = collect_switch_ssh(source, args.known_hosts, args.out)
            collected_any = collected_any or bool(outputs)
            links, arp, switches = merge_ssh_evidence(source, outputs, states, links, arp, switches)
            collection.extend(states)
    data["topology_links"] = unique_links(links)
    data["arp_evidence"] = arp
    data["switch_evidence"] = [correlate_switch(s, data["networks"], data["topology_links"], arp) for s in switches.values()]
    data["ssh_collection"] = collection
    if args.demo or args.scope:
        result_rows = [{"scope": n["scope"], "status": "Completed", "responding_hosts": len(n["hosts"]), "note": "Synthetic demonstration only" if args.demo else "Scoped host discovery only."} for n in data["networks"]]
        data["coverage"] = build_coverage([ipaddress.IPv4Network(n["scope"]) for n in data["networks"]], result_rows, switches)
    elif switches:
        previous = data.get("coverage", {})
        _,current_evidence=collect_scope_candidates({}, {}, switches, [])
        combined_evidence=[*data.get('scope_evidence',[]),*current_evidence]
        data["coverage"] = build_coverage(previous.get("approved_networks", []), previous.get("scan_results", []), switches,combined_evidence)
    if data.get('coverage'):
        data['scope_evidence']=[{'scope':r['scope'],'sources':[r['evidence']], 'eligible_for_discovery':r['eligible_for_discovery'],'status':r['status']} for r in data['coverage']['reported_networks']]
    data["report_generated_utc"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    try:
        topology = build_unified_topology(data, args.root)
    except (ValueError, KeyError, TypeError) as exc:
        parser.error(f"Unified topology could not be constructed: {exc}")
    data["unified_topology_summary"] = {"nodes": len(topology["nodes"]), "relationships": len(topology["edges"]), "default_layout_root": topology["default_root"]}
    write_report(data, args.out)
    write_unified_topology(topology, args.out)
    write_run_summary(data, args.out)
    write_change_report({"baseline":"None", "comparable_scopes":[], "changes":[], "note":"Historical comparison is generated by guided timestamped discovery runs; this report used a technical, offline import or demo mode."}, args.out)
    write_catalogs(data,args.out)
    if args.ssh_switch and not collected_any:
        print("No new SSH command output was collected. Review the report's collection status; previous evidence is not a new observation.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
