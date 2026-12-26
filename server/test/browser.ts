/** Drives the built portal in Chrome. Run `npm run build` first. Screenshots go to the folder given as the first argument. */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import jsQR from "jsqr";
import { chromium, type Page } from "playwright-core";
import { PNG } from "pngjs";
import { buildApp } from "../src/app.ts";
import { totpAt } from "../src/crypto/totp.ts";
import { Vault } from "../src/crypto/vault.ts";
import { openDb } from "../src/db/index.ts";
import { testCert } from "./cert.ts";
import { demoState } from "./demo.ts";
import { baseState, startFake } from "./fake-pfrest.ts";
import { runScript } from "./helpers.ts";

const out = process.argv[2] ?? "data/screens"; mkdirSync(out, { recursive: true });
const vault = new Vault(randomBytes(32)), db = openDb(":memory:", vault);
const [big, small] = await Promise.all([startFake(demoState(220)), startFake(baseState())]);
const { app, ctx } = await buildApp({ db, vault, cookieSecure: true, webRoot: "dist/web" });
const url = (await app.listen({ host: "127.0.0.1", port: 0 })).replace("127.0.0.1", "localhost");
const browser = await chromium.launch({ channel: "chrome" }), context = await browser.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true });
const page = await context.newPage(), problems: string[] = [];
page.setDefaultTimeout(8000);
page.on("console", (m) => { if (m.type() === "error" && !/status of (4|5)\d\d/.test(m.text())) problems.push(m.text()); }); page.on("pageerror", (e) => problems.push(e.message));
const shot = async (n: string, p: Page = page) => { await p.waitForTimeout(120); await p.screenshot({ path: `${out}/${n}.png` }); };
const btn = (name: string | RegExp) => page.getByRole("button", { name, exact: typeof name === "string" }), field = (l: string) => page.getByLabel(l, { exact: true });
const step = (s: string) => console.log("ok", s);
try {
  await page.goto(url); await field("Setup token").fill(ctx.auth.setupToken!); await field("Username").fill("almaz"); await field("Password").fill("correct horse battery"); await shot("01-setup");
  await btn("Create owner").click(); await page.getByRole("heading", { name: "Firewalls" }).waitFor(); await shot("01b-home-empty"); await page.getByRole("link", { name: "Add a firewall" }).click(); await page.getByRole("heading", { name: "Add a firewall" }).waitFor(); step("setup");

  const add = async (name: string, f: typeof big, host: string) => {
    await btn("I already have an API key").click();
    await field("Name").fill(name); await field("pfSense address").fill(f.url); await field("API key").fill(f.key); await field("Certificate authority (PEM)").fill(testCert().cert); await field("Public address for clients").fill(host);
    await btn("Test connection").click(); await page.getByText("The portal can read everything it needs.").waitFor(); await shot(`02-add-${name}`);
    await btn("Add firewall").click(); await page.getByRole("heading", { name: `Import into ${name}` }).waitFor();
  };
  await field("Name").fill("Bole"); await field("pfSense address").fill(big.url); await field("Public address for clients").fill("vpn.example.com"); await btn("Make setup script").click(); await page.getByRole("heading", { name: "Connect Bole" }).waitFor();
  await context.grantPermissions(["clipboard-read", "clipboard-write"]); await btn("Copy script").click(); const script = await page.evaluate(() => navigator.clipboard.readText());
  await field("Connection code").fill("WGP1.half"); await btn("Connect firewall").click(); await page.getByText(/no complete connection code/).waitFor();
  await page.reload(); await page.getByText("Read the script").click(); assert.equal(await page.getByLabel("Setup script").inputValue(), script); await shot("02-script");
  await field("Connection code").fill(runScript(big, script)); await btn("Connect firewall").click(); await page.getByRole("heading", { name: "Import into Bole" }).waitFor(); step("add workspace with the setup script");

  const sara = big.state.peers.find((p) => p.descr === "Sara's laptop")!, vendor = big.state.peers.at(-1)!;
  await page.getByLabel("Client configs").setInputFiles([{ name: "sara.conf", mimeType: "text/plain", buffer: Buffer.from(`[Interface]\nPrivateKey = ${sara._private}\n[Peer]\nPublicKey = ${big.state.tunnels[0]!.publickey}\nAllowedIPs = 10.0.0.0/8\n`) }, { name: "holiday.conf", mimeType: "text/plain", buffer: Buffer.from("nope") }]);
  await page.getByText("1 key matched").waitFor(); await page.getByPlaceholder("Give it a name").fill("CCTV vendor"); await shot("03-import");
  await btn("Import 1 key, 1 rule, 1 name").click(); await page.getByText(/Imported 1 client keys/).waitFor(); assert.equal(vendor.descr === "CCTV vendor" || big.state.peers.at(-1)!.descr === "CCTV vendor", true); step("import");

  await page.getByRole("link", { name: "Peers", exact: true }).click(); await page.getByRole("heading", { name: "All peers on Bole" }).waitFor(); await shot("04-all-peers");
  await page.getByRole("link", { name: /Staff VPN/ }).click(); await page.getByRole("heading", { name: "Staff VPN" }).waitFor(); await shot("05-tunnel");

  await page.getByRole("button", { name: /10\.0\.10\.250 free/ }).click(); await page.getByRole("dialog").getByLabel("Name", { exact: true }).fill("Tigist's phone"); await shot("06-add-peer");
  await page.getByRole("dialog").getByRole("button", { name: "Add peer" }).click(); const qr = page.getByRole("img", { name: /QR code/ }); await qr.waitFor(); await shot("07-peer-ready");
  const png = PNG.sync.read(await qr.screenshot()), text = jsQR(new Uint8ClampedArray(png.data), png.width, png.height)?.data;
  const [dl] = await Promise.all([page.waitForEvent("download"), btn("Download config").click()]);
  const conf = Buffer.concat(await (await dl.createReadStream()).toArray()).toString();
  assert.equal(text, conf); assert.match(conf, /Address = 10\.0\.10\.250\/32/); assert.equal(dl.suggestedFilename(), "Tigist-s-phone.conf"); step("QR on screen decodes to exactly the downloaded config");
  await btn("Done").click();

  await page.getByRole("button", { name: /10\.0\.10\.250 Tigist/ }).click(); const panel = page.getByRole("dialog", { name: "Tigist's phone", exact: true }); await panel.waitFor();
  await btn("Change access").click(); await page.getByRole("radio", { name: /Selected networks/ }).check(); await page.getByRole("combobox", { name: "Destination" }).fill("Servers"); await page.getByRole("combobox", { name: "Protocol" }).selectOption("tcp"); await page.getByRole("combobox", { name: "Port" }).fill("443"); await shot("08-access");
  await btn("Save access").click(); await panel.getByText("Access: 1 destination").waitFor(); await shot("09-panel");
  assert.deepEqual(big.state.rules.filter((r) => r.source === "10.0.10.250").map((r) => [r.type, r.destination, r.destination_port]), [["pass", "Servers", "443"], ["block", "any", null]]); step("access rules");

  await panel.getByRole("switch").click(); await panel.getByText("Turned off, cannot connect").waitFor(); assert.equal(big.state.peers.find((p) => p.descr === "Tigist's phone")!.enabled, false); step("disable");
  await panel.getByRole("button", { name: "Close" }).click(); await panel.waitFor({ state: "detached" });
  await btn("Edit Tigist's phone").click(); const edit = page.getByRole("dialog", { name: "Edit Tigist's phone on Bole" }); await edit.waitFor(); assert.equal(await page.getByRole("dialog").count(), 1); await shot("09b-edit"); await edit.getByLabel("MTU").fill("1380"); await btn("Save peer").click(); await edit.waitFor({ state: "detached" }); assert.equal(await panel.count(), 0); step("edit from the list");
  await page.getByRole("button", { name: "Tigist's phone", exact: true }).click(); await panel.waitFor(); await page.mouse.click(5, 450); await panel.waitFor({ state: "detached" }); await page.getByRole("button", { name: "Tigist's phone", exact: true }).click(); step("click outside closes the details");
  await btn("Remove peer").click(); await page.getByRole("heading", { name: "Remove Tigist's phone from Bole?" }).waitFor(); await shot("10-remove"); await page.getByRole("dialog").getByRole("button", { name: "Remove peer" }).click(); await page.getByRole("dialog").waitFor({ state: "detached" });
  assert.equal(big.state.rules.some((r) => r.source === "10.0.10.250"), false); step("remove");

  // keyboard only: move across the map, open a peer, close it
  await page.locator('.map-frame [data-i="0"]').focus(); for (const k of ["ArrowDown", "ArrowRight", "ArrowRight", "Enter"]) await page.keyboard.press(k);
  const any = page.getByRole("dialog"); await any.waitFor(); await page.keyboard.press("Escape"); await any.waitFor({ state: "detached" }); assert.equal(await page.evaluate(() => document.activeElement?.classList.contains("cell")), true); step("keyboard map");

  await page.getByRole("link", { name: /All peers/ }).click(); await btn("Add peer").click(); await any.getByLabel("Tunnel", { exact: true }).selectOption("tun_wg1"); await any.getByLabel("Name", { exact: true }).fill("Lift backup"); await shot("10b-add-any"); await any.getByRole("button", { name: "Add peer" }).click(); await page.getByRole("heading", { name: "Lift backup is ready" }).waitFor(); await btn("Done").click();
  assert.equal(big.state.peers.find((p) => p.descr === "Lift backup")!.tun, "tun_wg1"); step("add a peer from all peers");
  const shown = () => page.evaluate(() => [document.documentElement.dataset.theme, localStorage.getItem("theme")]);
  await btn("Switch to dark theme").click(); assert.deepEqual(await shown(), ["dark", "dark"]); await btn("Switch to light theme").click(); assert.deepEqual(await shown(), ["light", "system"]); step("theme button");

  for (const [link, head, n] of [["Firewall rules", "Firewall rules on Bole", "11-rules"], ["Audit log", "Audit log", "12-audit"], ["Settings", "Settings for Bole", "13-settings"]] as const) { await page.getByRole("link", { name: link, exact: true }).click(); await page.getByRole("heading", { name: head, exact: true }).waitFor(); await page.waitForTimeout(250); if (n === "12-audit") await page.locator("button.expand").first().click(); await shot(n); }

  await page.getByRole("link", { name: "Address lists", exact: true }).click(); await page.getByRole("heading", { name: "Address lists on Bole" }).waitFor(); await btn("Add list").click();
  await any.getByLabel("Name", { exact: true }).fill("Branches"); await any.getByLabel("Entries").fill("10.1.0.0/16 Head office"); await any.getByLabel("Add a peer's address").selectOption({ index: 1 }); await shot("13c-add-list"); await any.getByRole("button", { name: "Add list" }).click(); await any.waitFor({ state: "detached" });
  assert.equal(big.state.aliases.at(-1)!.address[0], "10.1.0.0/16"); assert.equal(big.state.aliases.at(-1)!.address.length, 2); await shot("13d-lists");
  await btn("Add rule for Branches").click(); await btn("To Branches").click(); await any.getByLabel("Description").fill("Reach branches"); await shot("13e-add-rule"); await any.getByRole("button", { name: "Add rule" }).click(); await any.waitFor({ state: "detached" });
  assert.equal(big.state.rules.find((r) => r.descr === "Reach branches")!.destination, "Branches");
  await page.getByRole("link", { name: "Firewall rules", exact: true }).click(); await btn("Edit rule Keep peers off the pfSense login").click(); await any.getByLabel("Log matching traffic").check(); await any.getByRole("button", { name: "Save rule" }).click(); await any.waitFor({ state: "detached" });
  assert.equal(big.state.rules.find((r) => r.descr === "Keep peers off the pfSense login")!.log, true); await shot("13f-rules"); step("address list, rule for it, and edit of an existing rule");
  await page.getByRole("link", { name: "Settings", exact: true }).click();

  big.packageRemoved = true; await btn("Repair connection").click(); await page.getByRole("dialog").getByRole("button", { name: "Copy script" }).waitFor(); await shot("13b-repair"); await page.getByRole("dialog").getByLabel("Connection code").fill(runScript(big, await page.getByRole("dialog").getByLabel("Setup script").inputValue())); await btn("Check connection").click(); await page.getByText("The portal can read everything it needs.").waitFor(); await page.keyboard.press("Escape"); step("repair");
  await btn("Bole").click(); await page.getByRole("link", { name: "Add a firewall" }).click(); await add("Legehar", small, ""); await page.getByRole("link", { name: "Peers", exact: true }).click(); await page.getByRole("heading", { name: "No tunnels on Legehar" }).waitFor(); await shot("14-empty");
  await btn("Add tunnel").click(); await field("Name").fill("Site VPN"); await field("Tunnel address").fill("10.50.0.1/24"); await shot("15-add-tunnel"); await page.getByRole("dialog").getByRole("button", { name: "Add tunnel" }).click(); await page.getByRole("heading", { name: "Site VPN" }).waitFor(); await page.getByText("No peers yet").waitFor(); await shot("16-new-tunnel"); step("second workspace and new tunnel");
  assert.equal(big.state.tunnels.length, 2);

  await btn("almaz").click(); await page.getByRole("link", { name: "Your account" }).click(); await btn("Set up two-factor").click(); await page.getByText("Enter the key by hand").click();
  const secret = (await page.locator("details p.mono").textContent())!; await field("Code").fill(totpAt(secret, Math.floor(Date.now() / 30000))); await btn("Turn on two-factor").click(); await page.getByText("Save these recovery codes now").waitFor(); await btn("I have saved them").click();
  await btn("almaz").click(); await page.getByRole("link", { name: "Users", exact: true }).click(); await btn("Add user").click(); await page.getByRole("dialog").getByLabel("Role in Bole").selectOption("operator"); await shot("17-users"); await page.keyboard.press("Escape");
  await page.goto(url); await btn("almaz").click(); await page.getByRole("link", { name: "Audit log", exact: true }).click(); await page.getByRole("heading", { name: "Audit log", exact: true }).waitFor(); const where = page.getByLabel("Workspace", { exact: true }), rows = page.locator(".audit tr.entry");
  await rows.filter({ hasText: "Legehar" }).first().waitFor(); await shot("17b-audit-all"); await where.selectOption({ label: "Bole" }); await rows.filter({ hasText: "Site VPN" }).first().waitFor({ state: "detached" }); assert.match(page.url(), /workspace=1/); await rows.filter({ hasText: "Edited firewall rule" }).first().getByRole("button").click(); await page.locator(".audit .kv").getByText("Log matching traffic").waitFor(); await shot("17c-audit-bole");
  await page.reload(); await page.getByRole("heading", { name: "Audit log", exact: true }).waitFor(); assert.equal(await where.inputValue(), "1"); await where.selectOption("none"); await rows.filter({ hasText: "Signed in" }).or(rows.filter({ hasText: "Set up portal" })).first().waitFor(); await btn("Clear filters").click(); await rows.filter({ hasText: "Legehar" }).first().waitFor(); assert.equal(new URL(page.url()).search, ""); step("audit log filters");
  await btn("almaz").click(); await btn("Sign out").click(); await field("Username").fill("almaz"); await field("Password").fill("correct horse battery"); await btn("Sign in").click(); await shot("18-code"); await field("Two-factor code").fill(totpAt(secret, Math.floor(Date.now() / 30000) + 1)); await btn("Sign in").click(); await page.getByRole("link", { name: /Legehar.*No peers yet/ }).waitFor(); await page.getByRole("link", { name: /Bole.*peers online/ }).waitFor(); await shot("18b-home"); await page.getByRole("link", { name: /Legehar/ }).click(); await page.getByRole("link", { name: /Site VPN/ }).first().waitFor(); step("sign out and in with two-factor");

  await page.goto(`${url}/w/1/t/tun_wg0`); await page.getByRole("heading", { name: "Staff VPN" }).waitFor();
  const looks = async (tag: string) => { for (const [n, p] of [["home", "/"], ["add", "/workspaces/new"], ["tunnel", "/w/1/t/tun_wg0"], ["panel", `/w/1/t/tun_wg0?peer=${encodeURIComponent(sara.publickey)}`], ["rules", "/w/1/rules"], ["lists", "/w/1/lists"], ["audit", "/w/1/audit"], ["audit-all", "/audit"], ["import", "/w/1/import"], ["settings", "/w/1/settings"], ["vendors", "/w/1/t/tun_wg1"]]) {
    await page.goto(url + p); await page.locator("main h1").waitFor(); await page.waitForTimeout(350);
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth); if (wide > 0) problems.push(`${tag} ${n} overflows by ${wide}px`); await shot(`${tag}-${n}`);
  } };
  await page.setViewportSize({ width: 390, height: 844 }); await looks("phone");
  await page.emulateMedia({ colorScheme: "dark" }); await looks("phone-dark"); await page.setViewportSize({ width: 1440, height: 900 }); await looks("dark"); await page.emulateMedia({ colorScheme: "light" }); step("phone and dark");

  await page.goto(`${url}/w/2/settings`); await btn("Remove workspace").click(); const ask = page.getByRole("dialog"), go = ask.getByRole("button", { name: "Remove workspace" }); await ask.getByLabel("Type Legehar to confirm").fill("Legehar"); assert.equal(await go.isDisabled(), false);
  await ask.getByLabel(/Also undo the setup/).check(); assert.equal(await go.isDisabled(), true); assert.match(await ask.getByLabel("Setup script", { exact: true }).inputValue(), /undoes the portal setup on/); await shot("20-remove-workspace");
  await ask.getByLabel(/The script printed/).check(); await go.click(); await page.getByRole("heading", { name: "Firewalls" }).waitFor(); await page.getByRole("link", { name: /Legehar/ }).waitFor({ state: "detached" }); step("remove workspace");

  await page.goto(`${url}/w/1/t/tun_wg0`); await page.getByRole("heading", { name: "Staff VPN" }).waitFor(); await big.close(); await page.getByText(/Editing is off until it answers/).waitFor({ timeout: 25_000 }); assert.equal(await btn("Add peer").isDisabled(), true); await shot("19-unreachable"); step("unreachable firewall");
} catch (e) { await shot("failure"); console.error(e); process.exitCode = 1; }
finally { console.log(problems.length ? `PROBLEMS\n${[...new Set(problems)].join("\n")}` : "no console errors or overflow"); if (problems.length) process.exitCode = 1; await browser.close(); await app.close(); await Promise.allSettled([big.close(), small.close()]); process.exit(); }
