# Contributing

Open an issue before a large change, so we can agree on the approach first.

## Set up

You need Node.js 22 or later and `openssl`. On Linux, `wireguard-tools` is worth installing too: without it, two tests that check against the real tools are skipped. No pfSense is needed: `npm run dev:fake` runs two pretend firewalls.

```
npm install
cp .env.example .env   # set MASTER_KEY, and COOKIE_SECURE=false
npm run dev:fake       # prints each firewall's address, key and CA
npm run dev:server     # in a second terminal; prints the setup token
npm run dev:web        # in a third; open http://localhost:5173
```

To add a pretend firewall, choose **I already have an API key**.

## Before a pull request

```
npm run typecheck
npm test
npm run build && npm run test:browser   # needs Google Chrome; run it for interface changes
```

## Where things are

- `server/src/backend`: everything that talks to pfSense, behind the interface in `types.ts`
- `server/src/services`: what the portal does with it
- `server/src/routes`: the HTTP API. Every route declares who may call it, or the server does not start.
- `shared`: types and validation used by both sides
- `web/src`: the React interface
- `server/test`: tests and the pretend firewall

## Rules

- **Never edit an existing entry in `MIGRATIONS`** (`server/src/db/index.ts`). Add a new one at the end: installed portals run only the entries they have not seen.
- Never commit real addresses, keys or client configs. Use `203.0.113.0/24` for public addresses in tests.
- If the portal needs a new pfSense privilege, add it to `PRIVILEGES` in `setup-script.ts` and to the README, and say there that existing users must run **Repair connection**.
