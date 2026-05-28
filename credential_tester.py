#!/usr/bin/env python3
"""
Educational Credential Testing Tool
====================================
This tool demonstrates how credentials can be exposed on a system.
For AUTHORIZED TESTING and EDUCATIONAL PURPOSES ONLY.

Only use on systems you own or have explicit permission to test.
"""

import os
import re
import sys
import platform
import json
from pathlib import Path
from datetime import datetime
import subprocess

class CredentialTester:
    def __init__(self, output_dir="./test_results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "system": platform.system(),
            "findings": []
        }

    def banner(self):
        print("=" * 60)
        print("Educational Credential Testing Tool")
        print("For AUTHORIZED TESTING ONLY")
        print("=" * 60)
        print(f"System: {platform.system()} {platform.release()}")
        print(f"Output Directory: {self.output_dir}")
        print("=" * 60)

    def test_environment_variables(self):
        """Check for credentials in environment variables"""
        print("\n[*] Checking environment variables for credentials...")
        sensitive_patterns = ['PASSWORD', 'SECRET', 'TOKEN', 'API_KEY', 'AUTH', 'CREDENTIAL']
        found = []

        for key, value in os.environ.items():
            if any(pattern in key.upper() for pattern in sensitive_patterns):
                found.append({
                    "location": "Environment Variable",
                    "key": key,
                    "value": value[:20] + "..." if len(value) > 20 else value
                })
                print(f"  [!] Found: {key}")

        self.results["findings"].extend(found)
        return found

    def test_browser_profiles(self):
        """Locate browser profile directories (demonstrates where credentials might be stored)"""
        print("\n[*] Locating browser profile directories...")
        browser_paths = []

        home = Path.home()

        # Common browser profile locations
        if platform.system() == "Windows":
            potential_paths = [
                home / "AppData/Local/Google/Chrome/User Data",
                home / "AppData/Local/Microsoft/Edge/User Data",
                home / "AppData/Roaming/Mozilla/Firefox/Profiles",
            ]
        elif platform.system() == "Darwin":  # macOS
            potential_paths = [
                home / "Library/Application Support/Google/Chrome",
                home / "Library/Application Support/Firefox/Profiles",
                home / "Library/Application Support/Microsoft Edge",
            ]
        else:  # Linux
            potential_paths = [
                home / ".config/google-chrome",
                home / ".mozilla/firefox",
                home / ".config/chromium",
            ]

        for path in potential_paths:
            if path.exists():
                browser_paths.append(str(path))
                print(f"  [!] Found: {path}")
                self.results["findings"].append({
                    "location": "Browser Profile",
                    "path": str(path),
                    "note": "Contains saved credentials database"
                })

        return browser_paths

    def test_ssh_keys(self):
        """Check for SSH keys"""
        print("\n[*] Checking for SSH keys...")
        ssh_dir = Path.home() / ".ssh"
        found_keys = []
        # Files in ~/.ssh that are never private keys
        skip_names = {"known_hosts", "known_hosts_old", "authorized_keys", "config"}

        if ssh_dir.exists():
            # Detect private keys by their PEM header rather than relying on the
            # "id_*" naming convention, so keys with custom filenames are caught.
            for key_file in ssh_dir.iterdir():
                if not key_file.is_file():
                    continue
                if key_file.name.endswith('.pub') or key_file.name in skip_names:
                    continue
                try:
                    with open(key_file, 'r', errors='ignore') as f:
                        first_line = f.readline()
                except OSError:
                    continue
                if "PRIVATE KEY" in first_line:
                    found_keys.append(str(key_file))
                    print(f"  [!] Found private key: {key_file}")
                    self.results["findings"].append({
                        "location": "SSH Directory",
                        "file": str(key_file),
                        "type": "Private Key"
                    })

        return found_keys

    def test_config_files(self):
        """Search for common configuration files that might contain credentials"""
        print("\n[*] Searching for configuration files...")
        home = Path.home()
        config_files = [
            ".aws/credentials",
            ".docker/config.json",
            ".git-credentials",
            ".netrc",
            ".pgpass",
            ".config/gcloud/credentials.db"
        ]

        found = []
        for config in config_files:
            config_path = home / config
            if config_path.exists():
                found.append(str(config_path))
                print(f"  [!] Found: {config_path}")
                self.results["findings"].append({
                    "location": "Configuration File",
                    "file": str(config_path),
                    "note": "May contain credentials"
                })

        return found

    def test_wifi_passwords(self):
        """Attempt to retrieve saved WiFi passwords (platform-specific)"""
        print("\n[*] Checking for saved WiFi credentials...")
        passwords = []

        if platform.system() == "Windows":
            try:
                # Show WiFi profiles
                result = subprocess.run(
                    ["netsh", "wlan", "show", "profiles"],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                # Profile entries are indented "<label> : <name>" lines. Matching
                # the structure rather than the English label "All User Profile"
                # keeps this working on localized Windows installations.
                profile_pattern = re.compile(r"^\s+.*?:\s*(.+?)\s*$")
                profiles = [match.group(1) for match in
                            (profile_pattern.match(line) for line in result.stdout.split("\n"))
                            if match]

                print(f"  [*] Found {len(profiles)} WiFi profiles")
                for profile in profiles[:5]:  # Limit to first 5
                    print(f"      - {profile}")
                    passwords.append(profile)
                    self.results["findings"].append({
                        "location": "WiFi Profile",
                        "profile": profile,
                        "note": "Can be extracted with 'netsh wlan show profile name=\"X\" key=clear'"
                    })
            except Exception as e:
                print(f"  [-] Could not enumerate WiFi: {e}")

        elif platform.system() == "Linux":
            # Check NetworkManager connections
            nm_dir = Path("/etc/NetworkManager/system-connections")
            if nm_dir.exists():
                try:
                    connections = list(nm_dir.glob("*"))
                    print(f"  [*] Found {len(connections)} NetworkManager connections")
                    for conn in connections[:5]:
                        print(f"      - {conn.name}")
                        passwords.append(conn.name)
                        self.results["findings"].append({
                            "location": "WiFi Profile",
                            "profile": conn.name,
                            "note": "NetworkManager connection file"
                        })
                except PermissionError:
                    print("  [-] Permission denied (requires root)")

        return passwords

    def test_bash_history(self):
        """Check bash history for potential credentials"""
        print("\n[*] Checking shell history for sensitive commands...")
        history_files = [
            Path.home() / ".bash_history",
            Path.home() / ".zsh_history",
            Path.home() / ".python_history"
        ]

        sensitive_commands = ['password', 'token', 'api_key', 'secret', 'curl', 'wget', 'ssh']
        all_entries = []

        for hist_file in history_files:
            if hist_file.exists():
                try:
                    file_entries = []
                    with open(hist_file, 'r', errors='ignore') as f:
                        lines = f.readlines()
                        for line in lines[-100:]:  # Check last 100 commands
                            if any(pattern in line.lower() for pattern in sensitive_commands):
                                file_entries.append(line.strip()[:80])

                    if file_entries:
                        print(f"  [!] Found {len(file_entries)} potentially sensitive commands in {hist_file.name}")
                        self.results["findings"].append({
                            "location": "Shell History",
                            "file": str(hist_file),
                            "count": len(file_entries)
                        })
                        all_entries.extend(file_entries)
                except Exception as e:
                    print(f"  [-] Error reading {hist_file}: {e}")

        return all_entries

    def save_results(self):
        """Save test results to file"""
        output_file = self.output_dir / f"credential_test_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.json"
        with open(output_file, 'w') as f:
            json.dump(self.results, f, indent=2)

        print(f"\n[+] Results saved to: {output_file}")
        print(f"[+] Total findings: {len(self.results['findings'])}")

    def run_all_tests(self):
        """Run all credential tests"""
        self.banner()

        print("\n" + "="*60)
        print("WARNING: This tool demonstrates credential exposure risks.")
        print("Use only on systems you own for educational purposes.")
        print("="*60)

        try:
            response = input("\nContinue? (yes/no): ")
        except EOFError:
            print("\nNo input available. Aborted.")
            return
        if response.lower() != 'yes':
            print("Aborted.")
            return

        self.test_environment_variables()
        self.test_browser_profiles()
        self.test_ssh_keys()
        self.test_config_files()
        self.test_wifi_passwords()
        self.test_bash_history()

        self.save_results()

        print("\n" + "="*60)
        print("Educational Test Complete")
        print("Review the findings to understand credential exposure risks.")
        print("="*60)

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--help":
        print(__doc__)
        print("\nUsage: python credential_tester.py [output_directory]")
        print("\nThis tool demonstrates how credentials can be exposed on a system.")
        print("For educational and authorized testing purposes only.")
        return

    output_dir = sys.argv[1] if len(sys.argv) > 1 else "./test_results"

    tester = CredentialTester(output_dir)
    tester.run_all_tests()

if __name__ == "__main__":
    main()
