// Run /security-review report in a real pi (RPC mode) against an existing review record.
//   node --no-warnings e2e/report.mjs <directory with .pi-security/> [--model provider/id] [--timeout-min N]
// Prints the notifications, the time taken, and checks the written security-review.md.
import { spawn } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

const args = process.argv.slice(2);
const arg = (name, fallback) => {
	const i = args.indexOf(`--${name}`);
	return i >= 0 ? args[i + 1] : fallback;
};
const dir = resolve(args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1]?.startsWith("--") !== true) ?? ".");
const model = arg("model", "anthropic/claude-sonnet-5-5");
const timeoutMin = Number(arg("timeout-min", "15"));
if (!existsSync(join(dir, ".pi-security", "security.db"))) {
	console.error(`no review record in ${dir}`);
	process.exit(2);
}
const t0 = Date.now();
const stamp = () => `[${String(Math.round((Date.now() - t0) / 1000)).padStart(4)}s]`;
const pi = spawn("pi", ["--mode", "rpc", "--no-session", "--model", model, "--thinking", "off"], { cwd: dir, stdio: ["pipe", "pipe", "pipe"] });
const send = (obj) => pi.stdin.write(`${JSON.stringify(obj)}\n`);
let buffer = "";
let done = false;
const statuses = new Set();
pi.stdout.on("data", (chunk) => {
	buffer += chunk.toString("utf8");
	let nl;
	while ((nl = buffer.indexOf("\n")) >= 0) {
		const line = buffer.slice(0, nl);
		buffer = buffer.slice(nl + 1);
		let rec;
		try {
			rec = JSON.parse(line);
		} catch {
			continue;
		}
		if (rec.type !== "extension_ui_request") continue;
		if (rec.method === "notify") {
			console.log(`${stamp()} NOTIFY ${rec.notifyType ?? "info"}: ${rec.message}`);
			if (/pi-security: (wrote|no review|there is no)/.test(rec.message)) done = true;
		} else if (rec.method === "confirm") {
			console.log(`${stamp()} CONFIRM "${rec.title}" -> yes`);
			send({ type: "extension_ui_response", id: rec.id, confirmed: true });
		} else if (rec.method === "setStatus" && rec.statusKey === "pi-security-report" && rec.statusText && !statuses.has(rec.statusText)) {
			statuses.add(rec.statusText);
			console.log(`${stamp()} STATUS ${rec.statusText}`);
		}
	}
});
pi.stderr.on("data", (d) => process.stderr.write(d));
await new Promise((r) => setTimeout(r, 5000));
send({ id: "report", type: "prompt", message: "/security-review report" });
const deadline = Date.now() + timeoutMin * 60_000;
while (!done && Date.now() < deadline) await new Promise((r) => setTimeout(r, 500));
pi.kill();
const file = join(dir, "security-review.md");
if (!done || !existsSync(file)) {
	console.log(`${stamp()} FAILED: no report written`);
	process.exit(1);
}
const md = readFileSync(file, "utf8");
const bullets = md.split("\n").filter((l) => /^- \*\*[^*]+:\*\* /.test(l) || /^- [^*]/.test(l));
console.log(`${stamp()} ${file}: ${md.length} chars, ${md.split("\n").length} lines, ${bullets.length} bullets, em dashes: ${(md.match(/\u2014/g) ?? []).length}`);
