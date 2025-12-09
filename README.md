# Malaware - Educational Credential Security Testing Tool

## ⚠️ IMPORTANT NOTICE

This tool is for **EDUCATIONAL AND AUTHORIZED TESTING PURPOSES ONLY**.

- Only use on systems you own or have explicit written permission to test
- Unauthorized access to computer systems is illegal
- This tool is designed to help you understand security vulnerabilities
- Use this knowledge to improve your own security posture

## Purpose

This educational tool demonstrates how credentials and sensitive information can be exposed on computer systems. It's designed to help security professionals, students, and system administrators understand:

- Where credentials are commonly stored
- How they can be accessed
- Why proper security practices are important
- How to audit your own systems for credential exposure

## What It Does

The credential tester scans your local system for:

1. **Environment Variables**: Checks for passwords, tokens, and API keys in environment variables
2. **Browser Profiles**: Locates browser directories where saved passwords are stored
3. **SSH Keys**: Finds private SSH keys in your .ssh directory
4. **Configuration Files**: Searches for common config files (.aws/credentials, .docker/config.json, etc.)
5. **WiFi Passwords**: Enumerates saved WiFi profiles (platform-specific)
6. **Shell History**: Checks command history for potentially sensitive commands

## Requirements

- Python 3.6 or higher
- Runs on Windows, macOS, and Linux

## Installation

```bash
git clone https://github.com/yourusername/Malaware.git
cd Malaware
chmod +x credential_tester.py
```

## Usage

Basic usage:
```bash
python credential_tester.py
```

Specify custom output directory:
```bash
python credential_tester.py ./my_results
```

View help:
```bash
python credential_tester.py --help
```

## How to Protect Yourself

Based on what this tool finds, here are security best practices:

1. **Environment Variables**: Never store sensitive credentials in environment variables in production
2. **Browser Passwords**: Use a dedicated password manager instead of browser storage
3. **SSH Keys**: Use passphrase-protected SSH keys and store them securely
4. **Configuration Files**: Encrypt sensitive config files and use proper file permissions
5. **WiFi Passwords**: Use WPA3 encryption and strong, unique passwords
6. **Shell History**: Avoid typing credentials in the command line; use config files or prompts instead

## Educational Value

This tool teaches:

- Common credential storage locations on different operating systems
- Why physical access to a computer is a serious security risk
- The importance of full-disk encryption
- Why you should use password managers
- How to audit your own systems for credential exposure

## Legal and Ethical Use

By using this tool, you agree to:

- Only test systems you own or have explicit permission to test
- Use this tool for educational and defensive security purposes only
- Take responsibility for your actions
- Comply with all applicable laws and regulations

## Contributing

Contributions for educational improvements are welcome. Please ensure all contributions maintain the educational focus and include appropriate warnings.

## License

This project is for educational purposes. Use responsibly and ethically.

## Disclaimer

The authors are not responsible for misuse of this tool. This tool is provided "as is" for educational purposes only. Users are solely responsible for ensuring their use complies with applicable laws and regulations.