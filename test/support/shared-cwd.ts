// Child of test/placeholders.test.ts: run sandboxed commands in a directory other processes use too.
// Prints {"runs": n, "failures": {message: count}}.
import { createLocalBashOperations } from "@earendil-works/pi-coding-agent";
import { chooseBwrapPath, createSandbox } from "../../src/sandbox/runtime.ts";

const dir = process.argv[2]!;
const runs = Number(process.argv[3] ?? 30);
process.chdir(dir);
const sandbox = createSandbox();
const bwrapPath = chooseBwrapPath(undefined);
await sandbox.start(async () => ({ allowed: true, reason: "ok" }), undefined, bwrapPath ? { bwrapPath } : {});
const local = createLocalBashOperations();
const failures: Record<string, number> = {};
for (let i = 0; i < runs; i++) {
	let out = "";
	const r = await sandbox.exec("true", dir, { denyRead: [], allowWrite: ["/"], denyWrite: [] }, { onData: (d) => (out += d.toString()) }, (c, d, o) => local.exec(c, d, o), false);
	if (r.exitCode !== 0 || /bwrap:/.test(out)) {
		const key = out.trim().split("\n")[0]!.replaceAll(dir, "<cwd>");
		failures[key] = (failures[key] ?? 0) + 1;
	}
}
await sandbox.stop();
console.log(JSON.stringify({ runs, failures }));
process.exit(0);
