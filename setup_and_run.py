"""SecureCrawler launcher: create isolated environments and run guided discovery.

No packages are installed outside a project virtual environment. System
prerequisites are offered through the platform package manager only after the
operator confirms. A known, verified SSH host key is required for switch data.
"""
import datetime as dt
import os
from pathlib import Path
import shutil
import subprocess
import sys
import webbrowser

ROOT = Path(__file__).resolve().parent
ENGINE = ROOT / "SecureCrawler_v1_1.py"


def confirm(question):
    return input(question + " [yes/no]: ").strip().lower() == "yes"


def run(args):
    return subprocess.run([str(arg) for arg in args], cwd=ROOT, check=False).returncode


def add_nmap_path_if_present():
    if shutil.which("nmap"):
        return True
    if os.name == "nt":
        bases = [os.environ.get("ProgramFiles", ""), os.environ.get("ProgramFiles(x86)", ""),
                 str(Path.home() / "AppData" / "Local" / "Programs")]
        for base in bases:
            if base:
                folder = Path(base) / "Nmap"
                if (folder / "nmap.exe").is_file():
                    os.environ["PATH"] = str(folder) + os.pathsep + os.environ.get("PATH", "")
                    return True
    return False


def ensure_nmap():
    if add_nmap_path_if_present():
        print("Nmap found.")
        return True
    print("Nmap is missing. It is needed only for active, approved host discovery.")
    if os.name == "nt" and shutil.which("winget"):
        if confirm("Install Nmap from its registered Windows package (may prompt for Npcap and administrator permission)?"):
            run(["winget", "install", "--id", "Insecure.Nmap", "--exact", "--source", "winget"])
    elif sys.platform.startswith("linux") and shutil.which("apt-get"):
        if confirm("Install Nmap and iproute2 through your distribution package manager?"):
            prefix = [] if os.geteuid() == 0 else ["sudo"]
            if run(prefix + ["apt-get", "update"]) == 0:
                run(prefix + ["apt-get", "install", "-y", "nmap", "iproute2"])
    elif sys.platform.startswith("linux") and shutil.which("dnf"):
        if confirm("Install Nmap and iproute through your distribution package manager?"):
            prefix = [] if os.geteuid() == 0 else ["sudo"]
            run(prefix + ["dnf", "install", "-y", "nmap", "iproute"])
    if add_nmap_path_if_present():
        print("Nmap found.")
        return True
    print("Nmap not available. Install it from https://nmap.org/download.html or your trusted OS repository and run again. The guided map can still record available SSH evidence and explain that the host scan was not attempted.")
    return False


def env_python(folder):
    return folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def make_environment(mode):
    name = {"basic": ".venv-discovery", "modern": ".venv-ssh-modern", "legacy": ".venv-ssh-c3850"}[mode]
    folder = ROOT / name
    executable = env_python(folder)
    if not executable.is_file():
        print(f"Creating private Python environment {name} ...")
        result = run([sys.executable, "-m", "venv", folder])
        if result and sys.platform.startswith("linux") and shutil.which("apt-get"):
            if confirm("The Python environment could not be created. Install python3-venv from your distribution repository and retry?"):
                prefix = [] if os.geteuid() == 0 else ["sudo"]
                if run(prefix + ["apt-get", "install", "-y", "python3-venv"]) == 0:
                    result = run([sys.executable, "-m", "venv", folder])
        if result or not executable.is_file():
            raise RuntimeError("Environment setup failed. Install a complete supported Python runtime and rerun the launcher.")
    if mode != "basic":
        expected = "assert paramiko.__version__.split('.')[0]=='4'" if mode == "legacy" else "assert int(paramiko.__version__.split('.')[0])>=5"
        check = "import netmiko,paramiko; assert netmiko.__version__=='4.8.0'; " + expected
        probe = subprocess.run([str(executable), "-c", check], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if probe.returncode:
            print(f"Installing SSH dependencies into {name} only ...")
            packages = ["netmiko[par4]==4.8.0"] if mode == "legacy" else ["netmiko==4.8.0", "paramiko>=5,<6"]
            if run([executable, "-m", "pip", "install", "--disable-pip-version-check", *packages]):
                raise RuntimeError("Dependency installation failed. Check package-registry access or install from your approved internal mirror.")
            if run([executable, "-c", check]):
                raise RuntimeError("SSH dependency verification failed.")
    print(f"Ready: {executable}")
    return executable


def newest_output():
    results = ROOT / "SecureCrawler_Results"
    candidates = sorted(results.glob("*/unified_topology.html"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not candidates:
        print("No completed reports found yet.")
        return 2
    print(f"Opening: {candidates[0]}")
    webbrowser.open(candidates[0].resolve().as_uri())
    return 0


def main():
    if sys.version_info < (3, 10):
        print("Python 3.10 or newer is required.")
        return 2
    os.chdir(ROOT)
    print("\n================================================")
    print(" SecureCrawler 1.1 | Organization Network Discovery")
    print("================================================")
    print("PURPOSE: Map network infrastructure and responding or recorded endpoints.")
    print("A single /24 is only one subnet. For an organization-wide view, collect route and VLAN evidence, import authorized scope lists and select all appropriate subnets.")
    print("The launcher creates a private Python environment and installs the required dependencies. It never changes switch configuration or guesses credentials.")
    print("\nSelect what you want to do:")
    print("1. Quick / routed network discovery")
    print("   Detect local interfaces and explicit OS routes; optionally import approved networks and known endpoints. No device login required.")
    print("2. Enterprise infrastructure discovery (modern Cisco SSH)")
    print("   Collect VLANs, MAC/ARP, CDP/LLDP and the routing table from administrator-approved Cisco devices; then select approved subnets.")
    print("3. Enterprise infrastructure discovery (older Cisco/legacy SSH)")
    print("   Same workflow, using a separate legacy-compatibility environment for trusted switches such as older Catalyst models.")
    print("4. Preview a demo (no network traffic)")
    print("5. Open the latest completed report")
    print("6. Import one previously saved SecureCrawler inventory (offline)")
    print("7. Combine inventories from multiple sites, VLANs or VRF observation points (offline)")
    print("   Distinct observations remain labeled separately so overlapping IP addresses do not become false device identities.")
    print("0. Exit without doing anything")
    choice = input("Choose an option [1]: ").strip() or "1"
    if choice == "0":
        return 0
    if choice == "5":
        return newest_output()
    if choice not in {"1", "2", "3", "4", "6", "7"}:
        print("Invalid choice. Please run the launcher again.")
        return 2
    mode = {"1": "basic", "2": "modern", "3": "legacy", "4": "basic", "6": "basic", "7":"basic"}[choice]
    if mode == "legacy":
        print("Legacy mode retains compatibility with SHA-1-based SSH only in a separate project environment. Use it solely for specifically authorized older switches with independently verified host keys. Prefer a modern firmware and authentication policy.")
        if not confirm("Continue with isolated legacy compatibility?"):
            return 0
    if choice in {"1", "2", "3"}:
        ensure_nmap()
    try:
        executable = make_environment(mode)
    except RuntimeError as exc:
        print(str(exc))
        return 2
    if choice in {"4", "6", "7"}:
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        output = ROOT / "SecureCrawler_Results" / stamp
        if choice == "4":
            command = [executable, ENGINE, "--demo", "--out", output]
        elif choice=="6":
            value = input("Paste the full path of your previous network_inventory.json: ").strip().strip('"')
            path = Path(value).expanduser()
            if not path.is_file():
                print("Inventory not found.")
                return 2
            command = [executable, ENGINE, "--inventory", path, "--out", output]
        else:
            print("Paste paths to network_inventory.json files collected at each approved site/observation point. Press Enter after the last file. Do not mix synthetic and live inventories.")
            paths=[]
            while len(paths)<20:
                value=input(f"Inventory file {len(paths)+1} (Enter to finish): ").strip().strip('"')
                if not value: break
                path=Path(value).expanduser()
                if not path.is_file(): print("File not found; try again.");continue
                if path.resolve() in paths: print("File already selected.");continue
                paths.append(path.resolve())
            if len(paths)<2:
                print("Choose at least two inventory files to combine.");return 2
            command=[executable, ENGINE,"--out",output]
            for path in paths: command.extend(['--combine',path])
        result = run(command)
        if result == 0 and (output / "unified_topology.html").is_file():
            webbrowser.open((output / "unified_topology.html").as_uri())
        return result
    command = [executable, ENGINE, "--guided"]
    if mode == "basic":
        command.append("--discovery-only")
    return run(command)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        print("\nLauncher cancelled.")
        raise SystemExit(2)
