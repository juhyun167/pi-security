// Serve the web UI of a directory outside pi, for looking at it (docs/web-ui/ARCHITECTURE.md §8).
//   node --no-warnings --import ./test/support/register.mjs e2e/web-serve.ts <dir> [--fixture] [--ticking] [--asks] [--auto]
// Prints one JSON line with the origin and the address of the page, then serves until stopped.
// Every further line on stdin prints the address again; the line "finding" instead records a new finding, "answer"
// has auto mode's reviewer answer the first open question (with --asks), and
// "pause" and "resume" pause and resume the live run (--paused starts it paused); "fail" pauses it as a
// model API failure does. A pause scheduled in the page pauses the run when its time has come. --continued and
// --continuing reopen run #1 with /security-review continue.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { WebServer } from "../src/web/server.ts";
import { addArrival, addAsks, addAutoMode, addHostile, addWaiting, answerAutomatically, buildFixture, continueFixture, pauseFixture, pauseWhenDue, resumeFixture, tickUsage } from "./web-fixture.ts";

const dir = resolve(process.argv[2] ?? mkdtempSync(join(tmpdir(), "pisec-web-")));
if (process.argv.includes("--fixture")) buildFixture(dir);
if (process.argv.includes("--waiting")) addWaiting(join(dir, ".pi-security", "security.db"));
// --auto: the live run in auto mode, with what its reviewer decided while the user was away (docs/DESIGN.md §36).
if (process.argv.includes("--auto")) addAutoMode(join(dir, ".pi-security", "security.db"));
// --asks: one open question of each kind, to look at the question window and answer in it.
if (process.argv.includes("--asks")) addAsks(join(dir, ".pi-security", "security.db"));
if (process.argv.includes("--paused")) pauseFixture(join(dir, ".pi-security", "security.db"));
// --continued: run #1 reopened with /security-review continue; --continuing: still waiting for the user's confirmation.
if (process.argv.includes("--continued") || process.argv.includes("--continuing")) continueFixture(join(dir, ".pi-security", "security.db"), process.argv.includes("--continuing"));
const hostile = process.argv.includes("--hostile") ? addHostile(join(dir, ".pi-security", "security.db")) : undefined;
const server = new WebServer({ cwd: dir, dbPath: join(dir, ".pi-security", "security.db"), assetsDir: resolve(import.meta.dirname, "..", "dist", "web"), version: "dev" });
await server.start();
// The server does not keep the process alive inside pi; here it should.
setInterval(() => {}, 1 << 30);
// --ticking: the running workers reply every few seconds, for watching the usage count live.
if (process.argv.includes("--ticking")) setInterval(() => tickUsage(join(dir, ".pi-security", "security.db")), 4000);
// A pause scheduled in the page comes when its time has, as in pi (there the driving session's tick does it).
setInterval(() => pauseWhenDue(join(dir, ".pi-security", "security.db")), 1000);
console.log(JSON.stringify({ dir, origin: server.origin(), link: `${server.origin()}/`, ...(hostile ? { hostile } : {}) }));
const db = join(dir, ".pi-security", "security.db");
createInterface({ input: process.stdin }).on("line", (line) => {
	const cmd = line.trim();
	const out = cmd === "answer" ? { answered: answerAutomatically(db) ?? null } : cmd === "finding" ? { finding: addArrival(db) } : cmd === "pause" ? { paused: pauseFixture(db) } : cmd === "fail" ? { paused: pauseFixture(db, true) } : cmd === "resume" ? { resumed: resumeFixture(db) } : { link: `${server.origin()}/` };
	console.log(JSON.stringify(out));
});
for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => void server.stop("the preview server ended").then(() => process.exit(0)));
