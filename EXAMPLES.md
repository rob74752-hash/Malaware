# Example Usage and Output

## Running the Tool

When you run the credential tester, you'll see output like this:

```bash
$ python credential_tester.py

============================================================
Educational Credential Testing Tool
For AUTHORIZED TESTING ONLY
============================================================
System: Linux 5.15.0
Output Directory: ./test_results
============================================================

============================================================
WARNING: This tool demonstrates credential exposure risks.
Use only on systems you own for educational purposes.
============================================================

Continue? (yes/no): yes

[*] Checking environment variables for credentials...
  [!] Found: AWS_SECRET_KEY
  [!] Found: DATABASE_PASSWORD
  [!] Found: API_TOKEN

[*] Locating browser profile directories...
  [!] Found: /home/user/.config/google-chrome
  [!] Found: /home/user/.mozilla/firefox

[*] Checking for SSH keys...
  [!] Found private key: /home/user/.ssh/id_rsa
  [!] Found private key: /home/user/.ssh/id_ed25519

[*] Searching for configuration files...
  [!] Found: /home/user/.aws/credentials
  [!] Found: /home/user/.docker/config.json

[*] Checking for saved WiFi credentials...
  [*] Found 5 WiFi profiles
      - HomeNetwork
      - OfficeWiFi
      - CoffeeShop_Guest

[*] Checking shell history for sensitive commands...
  [!] Found 12 potentially sensitive commands in .bash_history

[+] Results saved to: ./test_results/credential_test_20231209_143022.json
[+] Total findings: 23

============================================================
Educational Test Complete
Review the findings to understand credential exposure risks.
============================================================
```

## Understanding the Results

### 1. Environment Variables

**What it finds**: Variables like `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`

**Why it matters**: Environment variables are often accessible to all processes running under your user account. Malicious software could read these.

**How to protect yourself**:
- Use secret management tools (HashiCorp Vault, AWS Secrets Manager)
- Store credentials in encrypted files instead
- Use temporary credentials that expire

### 2. Browser Profiles

**What it finds**: Directories where browsers store saved passwords

**Why it matters**: Browser password databases can be decrypted if someone has access to your user account.

**How to protect yourself**:
- Use a dedicated password manager (1Password, Bitwarden, KeePass)
- Enable full-disk encryption
- Use a strong user account password
- Lock your screen when away from your computer

### 3. SSH Keys

**What it finds**: Private SSH keys in `~/.ssh/`

**Why it matters**: Private SSH keys without passphrases can be copied and used to access remote systems.

**How to protect yourself**:
- Always use passphrase-protected SSH keys
- Use SSH agent to avoid repeatedly entering passphrases
- Set proper file permissions (600 for private keys)
- Consider using hardware tokens (YubiKey) for SSH authentication

### 4. Configuration Files

**What it finds**: Common config files like `.aws/credentials`, `.docker/config.json`, `.netrc`

**Why it matters**: These files often contain API keys, tokens, and passwords in plain text.

**How to protect yourself**:
- Use credential helpers when available (AWS CLI credential process)
- Encrypt sensitive config files
- Set restrictive file permissions (chmod 600)
- Use environment-specific credentials, not production credentials on local machines

### 5. WiFi Passwords

**What it finds**: Saved WiFi network passwords on your system

**Why it matters**: These passwords are stored in a way that users with the right access level can retrieve them.

**How to protect yourself**:
- Use strong, unique WiFi passwords
- Enable WPA3 if available
- Understand that anyone with admin access to your computer can view these
- Use VPN on untrusted networks

### 6. Shell History

**What it finds**: Commands in bash/zsh history that might contain credentials

**Why it matters**: Developers sometimes accidentally type passwords in commands, which get saved to history files.

**How to protect yourself**:
- Never type credentials directly in the command line
- Prefix sensitive commands with a space (prevents history storage in bash)
- Use `HISTIGNORE` to exclude certain patterns
- Regularly clear history of sensitive entries
- Use configuration files or interactive prompts instead

## Example JSON Output

The tool generates a JSON report:

```json
{
  "timestamp": "2023-12-09T14:30:22.123456",
  "system": "Linux",
  "findings": [
    {
      "location": "Environment Variable",
      "key": "AWS_SECRET_KEY",
      "value": "AKIAxxxxxxxxxxxxxxxx..."
    },
    {
      "location": "SSH Directory",
      "file": "/home/user/.ssh/id_rsa",
      "type": "Private Key"
    },
    {
      "location": "Configuration File",
      "file": "/home/user/.aws/credentials",
      "note": "May contain credentials"
    }
  ]
}
```

## Testing Scenarios

### Scenario 1: Testing Your Development Machine

Use this tool to audit your development laptop:

```bash
python credential_tester.py ./dev_machine_audit
```

Review the results and secure any exposed credentials.

### Scenario 2: Before Disposing of a Computer

Before selling or recycling a computer:

```bash
python credential_tester.py ./final_check
```

Ensure all credentials found are either removed or the disk is securely wiped.

### Scenario 3: Security Training

Use in a classroom or training environment to demonstrate:
- The importance of credential management
- How easy it is to find credentials on an unprotected system
- Best practices for secure credential storage

## Advanced Usage

### Testing Specific Areas Only

You can modify the script to test specific areas. For example, to only check environment variables:

```python
from credential_tester import CredentialTester

tester = CredentialTester()
tester.banner()
tester.test_environment_variables()
tester.save_results()
```

## What This Tool Does NOT Do

For educational purposes, this tool intentionally does NOT:

- Decrypt browser password databases (requires master password)
- Extract passwords from encrypted sources
- Send data to external servers
- Modify or delete any files
- Attempt to crack or bypass encryption
- Install persistence mechanisms
- Escalate privileges

This is a **read-only audit tool** designed for learning and authorized testing.

## Learning More

After running this tool, you may want to learn about:

1. **Credential Management**: Study tools like HashiCorp Vault, AWS Secrets Manager
2. **Encryption**: Learn about full-disk encryption (BitLocker, FileVault, LUKS)
3. **Password Managers**: Understand how they work and why they're secure
4. **Security Auditing**: Explore tools like Lynis, OpenVAS for system security audits
5. **Incident Response**: Learn how to detect and respond to credential theft

## Responsible Disclosure

If you discover vulnerabilities in software while learning with this tool, practice responsible disclosure:

1. Report the issue to the software vendor privately
2. Give them time to fix the issue before public disclosure
3. Follow coordinated disclosure guidelines
4. Never exploit vulnerabilities maliciously

## Additional Resources

- OWASP Top 10: https://owasp.org/www-project-top-ten/
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks/
- NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
