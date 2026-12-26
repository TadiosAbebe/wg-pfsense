# Security

Please do not open a public issue for a vulnerability. Use **Security > Report a vulnerability** on this repository's GitHub page, and include the version or commit, what an attacker could do, and how to reproduce it.

Only the latest version gets fixes.

## What the portal holds

- pfSense API keys, client private keys, preshared keys and two-factor secrets are encrypted with `MASTER_KEY` (AES-256-GCM). Anyone with both the database and that key can read them.
- Passwords are stored as Argon2 hashes, and session tokens and recovery codes as SHA-256 hashes.
- On pfSense, the portal's user has only the privileges listed in the README. They include changing firewall rules, so treat access to the portal like access to the firewall.
- The setup script runs as root on pfSense. The portal shows it in full before you run it, and it contains only the hash of the API key.

Serve the portal over HTTPS, turn on two-factor sign-in, and limit who can reach both the portal and the pfSense web interface.
