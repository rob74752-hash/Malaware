#!/usr/bin/env python3
"""
Educational Credential Testing Tool
====================================
This tool demonstrates how credentials can be exposed on a system.
For AUTHORIZED TESTING and EDUCATIONAL PURPOSES ONLY.

Only use on systems you own or have explicit permission to test.
"""

import argparse
import configparser
import os
import re
import sys
import platform
import json
from pathlib import Path
from datetime import datetime
import subprocess

SEVERITY_HIGH   = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW    = "LOW"


class CredentialTester:
    def __init__(self, output_dir="./test_results", verbose=False, no_save=False):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.verbose = verbose
        self.no_save = no_save
        self.results = {
            "timestamp": datetime.now().isoformat(),
            "system": platform.system(),
            "findings": []
        }

    def _add(self, finding):
        self.results["findings"].append(finding)

    def _log(self, msg):
        if self.verbose:
            print(f"  [v] {msg}")

    def banner(self):
        print("=" * 60)
        print("Educational Credential Testing Tool")
        print("For AUTHORIZED TESTING ONLY")
        print("=" * 60)
        print(f"System: {platform.system()} {platform.release()}")
        print(f"Output Directory: {self.output_dir}")
        print("=" * 60)

    # ------------------------------------------------------------------
    # Individual tests
    # ------------------------------------------------------------------

    def test_environment_variables(self):
        """Check for credentials in environment variables."""
        print("\n[*] Checking environment variables for credentials...")
        sensitive_patterns = ['PASSWORD', 'SECRET', 'TOKEN', 'API_KEY', 'AUTH', 'CREDENTIAL']
        found = []

        for key, value in os.environ.items():
            if any(pattern in key.upper() for pattern in sensitive_patterns):
                entry = {
                    "location": "Environment Variable",
                    "severity": SEVERITY_HIGH,
                    "key": key,
                    "value_preview": value[:20] + "..." if len(value) > 20 else value,
                }
                found.append(entry)
                self._add(entry)
                print(f"  [!] Found: {key}")

        self._log(f"{len(found)} env-var findings")
        return found

    def test_browser_profiles(self):
        """Locate browser profile directories."""
        print("\n[*] Locating browser profile directories...")
        browser_paths = []
        home = Path.home()

        if platform.system() == "Windows":
            potential_paths = [
                home / "AppData/Local/Google/Chrome/User Data",
                home / "AppData/Local/Microsoft/Edge/User Data",
                home / "AppData/Roaming/Mozilla/Firefox/Profiles",
            ]
        elif platform.system() == "Darwin":
            potential_paths = [
                home / "Library/Application Support/Google/Chrome",
                home / "Library/Application Support/Firefox/Profiles",
                home / "Library/Application Support/Microsoft Edge",
            ]
        else:
            potential_paths = [
                home / ".config/google-chrome",
                home / ".mozilla/firefox",
                home / ".config/chromium",
            ]

        for path in potential_paths:
            if path.exists():
                browser_paths.append(str(path))
                print(f"  [!] Found: {path}")
                self._add({
                    "location": "Browser Profile",
                    "severity": SEVERITY_MEDIUM,
                    "path": str(path),
                    "note": "Contains saved credentials database",
                })

        self._log(f"{len(browser_paths)} browser profiles found")
        return browser_paths

    def test_ssh_keys(self):
        """Check for SSH private keys by PEM header (catches non-standard filenames)."""
        print("\n[*] Checking for SSH keys...")
        ssh_dir = Path.home() / ".ssh"
        found_keys = []
        skip_names = {"known_hosts", "known_hosts_old", "authorized_keys", "config"}

        if ssh_dir.exists():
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
                    self._add({
                        "location": "SSH Directory",
                        "severity": SEVERITY_HIGH,
                        "file": str(key_file),
                        "type": "Private Key",
                    })

        self._log(f"{len(found_keys)} SSH private keys found")
        return found_keys

    def test_config_files(self):
        """Search for common credential config files and parse their contents."""
        print("\n[*] Searching for configuration files...")
        home = Path.home()
        config_files = {
            ".aws/credentials":           (SEVERITY_HIGH,   _parse_aws_credentials),
            ".git-credentials":           (SEVERITY_HIGH,   _parse_git_credentials),
            ".netrc":                     (SEVERITY_HIGH,   _parse_netrc),
            ".docker/config.json":        (SEVERITY_MEDIUM, _parse_docker_config),
            ".pgpass":                    (SEVERITY_MEDIUM, None),
            ".config/gcloud/credentials.db": (SEVERITY_MEDIUM, None),
        }

        found = []
        for config, (severity, parser) in config_files.items():
            config_path = home / config
            if not config_path.exists():
                continue
            found.append(str(config_path))
            print(f"  [!] Found: {config_path}")
            entry = {
                "location": "Configuration File",
                "severity": severity,
                "file": str(config_path),
            }
            if parser:
                try:
                    parsed = parser(config_path)
                    if parsed:
                        entry["parsed"] = parsed
                        print(f"      -> {len(parsed)} credential(s) extracted")
                except Exception as exc:
                    self._log(f"parse error for {config_path}: {exc}")
            else:
                entry["note"] = "May contain credentials (manual review needed)"
            self._add(entry)

        self._log(f"{len(found)} config files found")
        return found

    def test_wifi_passwords(self):
        """Enumerate saved WiFi profiles (platform-specific)."""
        print("\n[*] Checking for saved WiFi credentials...")
        passwords = []

        if platform.system() == "Windows":
            try:
                result = subprocess.run(
                    ["netsh", "wlan", "show", "profiles"],
                    capture_output=True, text=True, timeout=5,
                )
                # Match indented "label : name" lines; locale-independent.
                profile_pattern = re.compile(r"^\s+.*?:\s*(.+?)\s*$")
                profiles = [
                    m.group(1)
                    for m in (profile_pattern.match(l) for l in result.stdout.split("\n"))
                    if m
                ]
                print(f"  [*] Found {len(profiles)} WiFi profiles")
                for profile in profiles[:5]:
                    print(f"      - {profile}")
                    passwords.append(profile)
                    self._add({
                        "location": "WiFi Profile",
                        "severity": SEVERITY_MEDIUM,
                        "profile": profile,
                        "note": 'Extract with: netsh wlan show profile name="X" key=clear',
                    })
            except Exception as e:
                print(f"  [-] Could not enumerate WiFi: {e}")

        elif platform.system() == "Linux":
            nm_dir = Path("/etc/NetworkManager/system-connections")
            if nm_dir.exists():
                try:
                    connections = list(nm_dir.glob("*"))
                    print(f"  [*] Found {len(connections)} NetworkManager connections")
                    for conn in connections[:5]:
                        print(f"      - {conn.name}")
                        passwords.append(conn.name)
                        self._add({
                            "location": "WiFi Profile",
                            "severity": SEVERITY_MEDIUM,
                            "profile": conn.name,
                            "note": "NetworkManager connection file",
                        })
                except PermissionError:
                    print("  [-] Permission denied (requires root)")

        self._log(f"{len(passwords)} WiFi profiles found")
        return passwords

    def test_bash_history(self):
        """Scan shell history files for potentially sensitive commands."""
        print("\n[*] Checking shell history for sensitive commands...")
        history_files = [
            Path.home() / ".bash_history",
            Path.home() / ".zsh_history",
            Path.home() / ".python_history",
        ]
        sensitive_patterns = ['password', 'token', 'api_key', 'secret', 'curl', 'wget', 'ssh']
        all_entries = []

        for hist_file in history_files:
            if not hist_file.exists():
                continue
            try:
                file_entries = []
                with open(hist_file, 'r', errors='ignore') as f:
                    for line in f.readlines()[-100:]:
                        if any(p in line.lower() for p in sensitive_patterns):
                            file_entries.append(line.strip()[:80])
                if file_entries:
                    print(f"  [!] {len(file_entries)} sensitive command(s) in {hist_file.name}")
                    self._add({
                        "location": "Shell History",
                        "severity": SEVERITY_LOW,
                        "file": str(hist_file),
                        "count": len(file_entries),
                        "entries": file_entries,
                    })
                    all_entries.extend(file_entries)
            except Exception as e:
                print(f"  [-] Error reading {hist_file}: {e}")

        self._log(f"{len(all_entries)} total history entries matched")
        return all_entries

    # ------------------------------------------------------------------
    # Output
    # ------------------------------------------------------------------

    def print_summary(self):
        findings = self.results["findings"]
        counts = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 0, SEVERITY_LOW: 0}
        for f in findings:
            counts[f.get("severity", SEVERITY_LOW)] += 1
        print("\n" + "=" * 60)
        print("SUMMARY")
        print(f"  Total findings : {len(findings)}")
        print(f"  HIGH           : {counts[SEVERITY_HIGH]}")
        print(f"  MEDIUM         : {counts[SEVERITY_MEDIUM]}")
        print(f"  LOW            : {counts[SEVERITY_LOW]}")
        print("=" * 60)

    def save_results(self):
        output_file = self.output_dir / f"credential_test_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.json"
        with open(output_file, 'w') as f:
            json.dump(self.results, f, indent=2)
        print(f"\n[+] Results saved to: {output_file}")

    def run_all_tests(self, skip_confirm=False):
        self.banner()

        if not skip_confirm:
            print("\n" + "=" * 60)
            print("WARNING: This tool demonstrates credential exposure risks.")
            print("Use only on systems you own for educational purposes.")
            print("=" * 60)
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

        self.print_summary()
        if not self.no_save:
            self.save_results()

        print("\n[+] Educational test complete.")


# ------------------------------------------------------------------
# Credential file parsers
# ------------------------------------------------------------------

def _parse_aws_credentials(path: Path) -> list:
    """Return list of {profile, key_id_preview} dicts from ~/.aws/credentials."""
    config = configparser.ConfigParser()
    config.read(path)
    results = []
    for section in config.sections():
        key_id = config.get(section, "aws_access_key_id", fallback=None)
        if key_id:
            results.append({
                "profile": section,
                "aws_access_key_id_preview": key_id[:8] + "...",
                "has_secret": config.has_option(section, "aws_secret_access_key"),
            })
    return results


def _parse_git_credentials(path: Path) -> list:
    """Return list of {host, user} dicts from ~/.git-credentials (one URL per line)."""
    results = []
    with open(path, 'r', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            # Format: https://user:pass@host
            m = re.match(r'https?://([^:@]+)(?::[^@]+)?@(.+)', line)
            if m:
                results.append({"user": m.group(1), "host": m.group(2)})
    return results


def _parse_netrc(path: Path) -> list:
    """Return list of {machine, login} dicts from ~/.netrc."""
    results = []
    with open(path, 'r', errors='ignore') as f:
        content = f.read()
    # Each entry: machine <host> login <user> password <pass>
    for m in re.finditer(r'machine\s+(\S+)\s+login\s+(\S+)', content):
        results.append({"machine": m.group(1), "login": m.group(2)})
    return results


def _parse_docker_config(path: Path) -> list:
    """Return list of registries that have stored auth tokens in ~/.docker/config.json."""
    with open(path, 'r', errors='ignore') as f:
        data = json.load(f)
    auths = data.get("auths", {})
    return [{"registry": host, "has_auth": bool(creds.get("auth"))}
            for host, creds in auths.items()]


# ------------------------------------------------------------------
# Entry point
# ------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Educational credential exposure tester. Authorized use only.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Only use on systems you own or have explicit written permission to test.",
    )
    parser.add_argument(
        "-o", "--output-dir",
        default="./test_results",
        metavar="DIR",
        help="Directory to write JSON results (default: ./test_results)",
    )
    parser.add_argument(
        "-y", "--yes",
        action="store_true",
        help="Skip the confirmation prompt",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Print extra diagnostic messages",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Run tests but do not write results to disk",
    )
    args = parser.parse_args()

    tester = CredentialTester(
        output_dir=args.output_dir,
        verbose=args.verbose,
        no_save=args.no_save,
    )
    tester.run_all_tests(skip_confirm=args.yes)


if __name__ == "__main__":
    main()
