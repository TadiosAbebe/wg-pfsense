import { writeFileSync } from "node:fs";
import { testCert } from "./cert.ts";
import { demoState } from "./demo.ts";
import { baseState, startFake } from "./fake-pfrest.ts";

// Two pretend firewalls for development. Stop with Ctrl+C; nothing is saved.
writeFileSync("data/fake-ca.pem", testCert().cert);
for (const [port, state] of [[9443, demoState(40)], [9444, baseState()]] as const) {
  const f = await startFake(state, { port });
  console.log(`Fake pfSense at ${f.url}  API key ${f.key}  CA data/fake-ca.pem`);
}
