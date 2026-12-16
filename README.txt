SECURECRAWLER 1.1 — ORGANIZATION NETWORK DISCOVERY
=================================================

START HERE — WINDOWS (NO PYTHON COMMANDS REQUIRED)
1. Extract the whole ZIP into a writable folder. Keep all files together.
2. Double-click Start_SecureCrawler.bat and read the welcome screen.
3. If Python or Nmap is missing, the launcher offers trusted operating-system
   package installation when supported. Approve only on your authorized computer;
   the system installer may require administrator permission.
4. Select a discovery mode. A private Python virtual environment is configured
   automatically; the main Python installation and its packages are not downgraded.
5. Follow the numbered prompts. The final interactive topology opens automatically.
   Demo_Sample/unified_topology.html can be opened without running any discovery.

LINUX / BASH
Extract the ZIP, open its directory in a terminal, and run:
  bash start_securecrawler.sh
If the extractor preserves executable permissions: ./start_securecrawler.sh
Linux needs Python 3.10+, Nmap and iproute2. Where supported the launcher offers
installation using the trusted distribution package manager with permission.
Windows users should prefer the double-click BAT. The engine will use locally
available interfaces/routes rather than requiring a predefined management IP.

CHOOSE THE CORRECT MODE
1. Quick / routed map: detects the computer's local IPv4 interfaces and explicit
   private route prefixes. Can import subnet lists and endpoint CSVs. No switch
   credentials required. It cannot learn every remote VLAN from a default route.
2. Enterprise infrastructure map: same discovery plus authenticated read-only
   Cisco IOS/IOS XE CDP, LLDP, VLAN, MAC, trunk, ARP and route-table collection.
3. Legacy Cisco infrastructure map: for trusted older IOS devices that require
   legacy SSH algorithm compatibility. A separate environment uses Paramiko 4;
   no global security policies or dependencies are weakened. Prefer supported
   modern device software whenever possible.
4. Demo: synthetic data only, no network traffic.
5. Open latest report: reopen the most recent result.
6. Import previous inventory: offline visualization of one earlier JSON file.
7. Combine organization observations: choose 2–20 previous inventory JSON files
   collected from authorized VLANs, sites, or VRFs. Each observation stays
   namespaced to prevent merging overlapping private IP addresses. No probes.
0. Exit.

WHY ONE /24 DOES NOT DISPLAY THE ORGANIZATION
A network prefix such as 172.16.0.0/24 describes a single 256-address range, not
all addresses beginning with 172.16. Different VLANs may use /23, /24, /25, or
other non-contiguous ranges. The tool cannot safely infer those masks or approved
networks from the current computer's IP, or from a default gateway alone. It now
collects the following scope evidence before asking you to authorize discovery:
  - Local interface prefixes using their actual configured prefix lengths.
  - Explicit private IPv4 routes in the running computer's routing table.
  - Reported IPv4 prefixes from authorized Cisco device connected and full routing
    tables, including static and dynamic routing entries with explicit masks.
  - Your subnet inventory, IPAM export, firewall/controller route list or approved
    scope manifest. Public and IPv6 inventory is represented but not probed.
  - Additional explicit private CIDRs supplied by the network administrator.
The default route is never turned into a scan target. Selecting 'all' includes
all eligible listed candidates only after reviewing and confirming the actual
scope. Selecting 'small' includes only listed /23-or-smaller candidates (not
larger aggregate prefixes); those are still subject to authorization.

STEP-BY-STEP FOR AN AUTHORIZED ORGANIZATION (MODES 2 AND 3)
STEP 1: Name the observation realm (campus, site, branch, or separate VRF).
Use the same site label for comparable repeat snapshots; use different labels
for separate or overlapping IPv4 address domains.
STEP 2: The tool reads local network interfaces and explicit routes without probes.
STEP 3: Optionally provide approved subnet manifest CSV/TXT and known endpoint
inventory CSV. Press Enter to skip either file if it is not available.
STEP 4: Enter authorized Cisco management IP(s) or choose a listed G-number only
if an administrator confirms the local default gateway is the Cisco device you
are allowed to manage. A management IP is one exact device address, NOT a CIDR.
With no approved device account, press Enter to skip; endpoint discovery and
inventory imports still work. Up to ten explicitly selected switches per run.
STEP 5: Select the organization ranges from the combined candidate list. Enter
'all' only if every eligible route is approved; use 'small' for specific smaller
prefixes, or choose individual numbers. Additional approved CIDRs may be entered.
Review any public/IPv6 inventory-only entries. Finally type yes to confirm the
actual selected ranges. No discovery occurs without this last confirmation.
STEP 6: Wait for bounded discovery batches; the map opens when evidence is saved.
Every completed, failed, cancelled, not-attempted or unselected network is shown
in the Coverage panel. Silence is not proof of an empty network.

SSH USERNAME AND PASSWORD EXPLAINED
The SSH username belongs to the switch or router's existing management account;
it is not a Windows, email, Wi-Fi, or personal account. The SSH password is the
password of that same device account. It is normal for no characters to appear
when typing. Press Enter on the username or password to skip. The administrator
must grant permission for the fixed read-only 'show' commands. No account
creation, enable-password collection, credential sharing, guessing, automatic
neighbor login, or configuration change is performed. Passwords are not saved.
Existing OpenSSH trusted host keys must be independently verified and registered
in ~/.ssh/known_hosts. If a host is unknown or the key has changed, stop and ask
the network administrator to verify the host; never bypass host-key checks.
The script queries supported Cisco-style read-only commands for CDP, LLDP, VLAN,
MAC table, trunks, ARP, connected routes, and the full IPv4 routing table.
Older Cisco switches can use mode 3 in its isolated compatibility environment.
Unsupported commands or inaccessible devices are reported and not silently fixed
by changing security settings or permissions.

ORGANIZATION SCENARIO GUIDE
- Flat LAN / management network: mode 1, select the actual local interface prefix.
- Inter-VLAN L3 core: mode 2/3; authorized routing table reveals VLAN subnet scopes;
  select every applicable approved endpoint prefix, not only the management /24.
- Static/OSPF/EIGRP/BGP routes, WAN, campus distribution: routing evidence supplies
  candidate prefixes. Route advertisements do not prove end-to-end reachability.
- Firewall-separated segments, DMZ, ACLs, VLAN isolation, VPN: import the approved
  scope manifest and run collectors in the permitted vantage points. Combine the
  inventories via mode 7 instead of circumventing segmentation restrictions.
- Non-Cisco devices, firewall, wireless controller/AP, DHCP/IPAM/CMDB/cloud asset
  systems: export authoritative scope and endpoint data into the provided CSVs;
  these are offline evidence inputs, not claims of supported vendor-specific APIs.
- Branches, multiple offices, separate VRFs/overlapping addresses: run at each
  authorized site with a unique label and combine the resulting inventories via
  mode 7. Equal IP addresses in independent realms remain separate graph nodes.
- IPv6/public networks: use inventory imports for representation. Active discovery
  in this release is deliberately limited to authorized private IPv4 networks.
- Unmanaged switches, filtered/sleeping/offline endpoints: MAC/ARP/LLDP or exported
  inventory may show records, but the graph cannot prove direct physical cabling.
- Virtualization, guest networks, NAT, overlays and cloud-only workloads: select
  relevant authorized vantage points or import the authoritative inventory rather
  than assuming a physical host address covers virtual or hidden networks.

IMPORT TEMPLATES (blank — no network range is preselected)
network_scope_template.csv: network,label,site,source
  Each row is an actual CIDR with the prefix length supplied by your network team.
  Accepts CSV prefixes and TXT route/inventory exports containing explicit CIDRs.
  Arbitrary route advertisements and imported networks are only candidates.
endpoint_inventory_template.csv: ip,mac,hostname,vendor,type,site,vlan,source,notes
  Copy/export normalized records from authorized IPAM, DHCP, CMDB, firewall,
  wireless controller, asset management or cloud inventory. Either IP or MAC
  must be present. IPv4 and IPv6 records are accepted. Do not include credentials.
  Imported endpoint records are clearly distinguished from responding devices.

OUTPUTS — ONE TIMESTAMPED LOCAL FOLDER PER RUN
SecureCrawler_Results/<timestamp>/
  unified_topology.html       START HERE: interactive map, search and coverage
  RUN_SUMMARY.txt             simplified results and limitations
  network_map.html            detailed asset, routing, VLAN and neighbor evidence
  network_inventory.json      complete observations and scan/SSH status
  network_catalog.csv         spreadsheet of known networks and coverage status
  endpoint_catalog.csv        spreadsheet of responding and imported observations
  unified_topology.json       graph nodes, evidence relationships, coverage
  network_changes.html/json   previous comparable snapshot changes (guided runs)
  ssh_evidence/              successful read-only device transcripts, if applicable
Combined organization reports instead produce organization_inventory.json and
organization_site_summary.csv with separate observation realms, along with the
unified HTML/JSON graph, summary and a site-level detailed report.

WHAT THE TOOL CAN AND CANNOT GUARANTEE
Host discovery probes are limited to explicitly authorized private IPv4 ranges,
using Nmap host discovery (-sn), with sequential bounded batches and a maximum
of 16,384 selected addresses per guided run. Larger estates can be covered by
separate approved site runs. Not all reported routes are reachable from a single
collector; a VPN, segmentation policy, permissions, sleeping endpoints or lack
of authenticated infrastructure access may prevent visibility. The Coverage table
makes those distinctions explicit. Route/ARP/MAC records are supporting evidence,
not proof of device response or physical cable attachment. The tool never scans
an internet default route, guesses credentials, or bypasses routing/security
policies. Output files are local and may be sensitive; protect them accordingly.

TECHNICAL OPTIONAL ENTRY POINT
  python SecureCrawler_v1_1.py --help
Existing SecureCrawler Phase 1–5 and 1.0 network_inventory.json files can be
imported or combined. The double-click and Bash launchers are recommended for
non-technical users.
