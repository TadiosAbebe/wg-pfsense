# WireGuard portal for pfSense

A web panel for administering WireGuard tunnels and peers on pfSense. pfSense stays the source of truth: tunnels, peers and firewall rules live there, and changes made directly in pfSense show up here.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/peers-dark.png">
  <img src="docs/screenshots/peers.png" alt="The peers page: a map of every address in the tunnel, coloured by state, above a searchable list of peers">
</picture>

- One workspace per firewall, with separate roles for each
- Add a peer with just a name, then scan its QR code or download its config
- Turn peers on and off, remove them, and control what each one can reach
- See and edit the existing firewall rules and aliases that involve the VPN, and add new ones
- Import existing peers, client keys and per-peer rules
- Append-only audit log you can filter by firewall, date and result, with CSV export
- Local accounts with two-factor sign-in

| Add a peer and scan its QR code | See and edit the VPN's firewall rules |
| :---: | :---: |
| ![A new peer's QR code, with a button to download its config](docs/screenshots/add-peer.png) | ![The firewall rules that involve the VPN](docs/screenshots/rules.png) |

The screenshots show made-up data.

To start, [run the portal](#run-the-portal), then [connect a firewall](#connect-a-firewall). This is an independent project, not affiliated with or endorsed by Netgate or the WireGuard project.

## Run the portal

### On Coolify

Use `docker-compose.coolify.yaml`. The [Coolify guide](docs/coolify.md) covers installing, updating and backups.

### With Docker Compose

```
cp .env.example .env      # then set MASTER_KEY and PUBLIC_URL
docker compose up -d --build
docker compose logs portal   # shows the one-time setup token
```

Put an HTTPS reverse proxy in front of port 8080 and set `TRUST_PROXY` (see `.env.example`). Open the portal and create the first owner with the setup token. Then add your first firewall from the home page; the import page opens once it is connected.

To update, run `git pull` and `docker compose up -d --build`. If the new version changes the database, it first saves a copy next to it, such as `/data/portal.db.v2.bak`. An older version refuses to start on a database that a newer one has changed.

**Back up two things, separately:** the `portal-data` volume (stop the portal first) and `MASTER_KEY`. Without the key, stored client keys and API keys cannot be read. Tunnels and peers on pfSense are not affected.

## Connect a firewall

1. In the portal, choose **Add a firewall**, enter the pfSense address, and copy the setup script.
2. In pfSense, open Diagnostics > Command Prompt, paste it into **Execute PHP Commands**, and press Execute.
3. Paste what it prints back into the portal.

Then allow only the portal's address, and your own, to reach the pfSense web interface. The script leaves this to you because a mistake could lock you out.

The script:

- installs WireGuard and the REST API, and skips each one that is already installed
- turns on key authentication and Keep Backup in the REST API settings
- creates the user `wg-portal` with only the privileges listed below
- adds the API key; the portal makes the key and the script only holds its hash
- creates a certificate if the current one does not list the portal's address, but never replaces one signed by another authority

It is safe to run again. Installing the REST API or a certificate restarts the pfSense web interface, so the page may stop loading: wait a minute and run the script again to see the result. Undo it under Diagnostics > Backup & Restore > Config History (packages stay installed). Its log is `/root/wg-portal-setup.log`.

The certificate lasts 825 days. **Repair connection** in the workspace settings renews it.

<details><summary>Set up pfSense by hand instead</summary>

1. **WireGuard.** Install it under System > Package Manager > Available Packages, if it is not there yet.
2. **REST API package.** Under Diagnostics > Command Prompt, run this in Execute Shell Command. Use the build for your exact version, from the [releases page](https://github.com/pfrest/pfSense-pkg-RESTAPI/releases).
   ```
   pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-2.9.0-pkg-RESTAPI.pkg
   ```
3. **Settings.** Under System > REST API > Settings, select **Key** in Authentication Methods. Leave Read Only and Expose Sensitive Fields off, and Keep Backup on.
4. **Certificate.** The address you give the portal must be listed in pfSense's certificate, and the default certificate usually lists only a generated name. Under System > Certificates:
   - Authorities > Add: create an internal certificate authority.
   - Certificates > Add: create an internal certificate signed by it, type Server Certificate, with pfSense's IP address under Alternative Names.
   - System > Advanced > Admin Access: choose it as the SSL/TLS Certificate.
   - Back in Authorities, export the CA certificate (not its key). You paste its text into the portal.
5. **User.** Under System > User Manager, add a user such as `wg-portal` with a long password and no group. Save, edit it again, and add the privileges below.
6. **Key.** Also give the user the WebCfg privileges for the REST API Keys pages. Sign in to pfSense as that user in a private window, open System > REST API > Keys, add a key and copy it. It is shown once. Then remove the WebCfg privileges.
7. **Portal.** Under Add a firewall, choose **I already have an API key**.

Each privilege is listed in pfSense as `REST API - ` followed by:

```
/api/v2/system/version GET
/api/v2/system/restapi/settings GET
/api/v2/interfaces GET
/api/v2/firewall/aliases GET
/api/v2/firewall/rules GET
/api/v2/firewall/apply GET
/api/v2/vpn/wireguard/settings GET
/api/v2/vpn/wireguard/tunnels GET
/api/v2/vpn/wireguard/peers GET
/api/v2/vpn/wireguard/apply GET
/api/v2/status/wireguard/tunnels GET
/api/v2/vpn/wireguard/tunnel POST
/api/v2/vpn/wireguard/peer POST
/api/v2/vpn/wireguard/apply POST
/api/v2/firewall/rule POST
/api/v2/firewall/alias POST
/api/v2/firewall/apply POST
/api/v2/vpn/wireguard/settings PATCH
/api/v2/vpn/wireguard/tunnel PATCH
/api/v2/vpn/wireguard/peer PATCH
/api/v2/firewall/rule PATCH
/api/v2/firewall/alias PATCH
/api/v2/vpn/wireguard/tunnel DELETE
/api/v2/vpn/wireguard/peer DELETE
/api/v2/firewall/rule DELETE
/api/v2/firewall/alias DELETE
```

</details>

### Removing a firewall

**Remove workspace** in the settings can also undo the setup. Tick **Also undo the setup on pfSense** and run the script it shows before you confirm. It removes the API key, the `wg-portal` user and the certificate and authority it made, and puts the previous web certificate and REST API settings back. It leaves alone the WireGuard and REST API packages, tunnels, peers, firewall rules, and anything that existed before setup or is still in use. If another portal also uses `wg-portal` on that firewall, only this portal's key is removed.

### After updating the portal

Editing address lists needs three privileges that older setups did not add. If the portal says the API key's user is not allowed to change `/firewall/alias`, run **Repair connection** in the workspace's settings once.

### After every pfSense update

pfSense removes the REST API package during system updates. Open the workspace's settings, choose **Repair connection**, and run the script again: it installs the build for the new version and puts the key back. Until then the portal says the package is missing; tunnels and peers keep working.

## How firewall rules work

- Rules go on the interface the tunnel is assigned to, or on the **WireGuard** group if it is not assigned.
- Rules the portal owns end with a marker like `[wgp:ab12cd34ef56]`. Do not edit it.
- **Firewall rules** also lists the rules you made in pfSense that involve the VPN: those on a tunnel's interface, those that name VPN addresses (directly or through an alias), and those that open a tunnel's port. Workspace admins can edit, move and remove them there. Options the portal has no field for, such as a gateway or schedule, are kept.
- **Address lists** are pfSense aliases. A list can go in the From, To or Port of a rule. Lists used only by rules outside the VPN, and lists pfSense fills from a URL, are shown but can only be changed in pfSense.
- Removing a peer does not remove its address from address lists. The portal says so, and does not give that address to a new peer while a list still has it.
- Before removing a list the portal checks firewall rules and other lists, but not NAT rules, routes or packages.
- New rules go directly above the first catch-all rule, so your own specific rules are checked first.
- The portal warns when another rule makes a peer's access list ineffective. For aliases with host names or URLs, which only pfSense can look up, it says "may".
- Changing access does not cut connections that are already open. Reset them under Diagnostics > States if it matters.
- Rule separators in the pfSense page may appear to shift when rules are inserted.

## Not covered

- **Internet through the tunnel:** may need an outbound NAT rule in pfSense, which you add yourself.
- Assigning tunnels to interfaces, IPsec, and importing from other devices.

## Lifespan of the REST API package

Its maintainers have put it in maintenance mode, and it will stop working once Netgate removes PHP from pfSense, some time after 26.10. Everything specific to it is in `server/src/backend/pfrest.ts`, behind the interface in `types.ts`, so support for Netgate's own API can be added without changing the rest.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
