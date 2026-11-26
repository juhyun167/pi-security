// Protective placeholders of the working directory shared by several processes (docs/DESIGN.md §29).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { isStartFailure } from "../src/sandbox/bash.ts";
import { acquirePlaceholders, PLACEHOLDER_DIRS, PLACEHOLDER_FILES, registryDir, testBase } from "../src/sandbox/placeholders.ts";

const linux = process.platform === "linux";

function setup() {
	const base = testBase();
	const cwd = mkdtempSync(join(tmpdir(), "pisec-ph-cwd-"));
	return { base, cwd, done: () => (rmSync(base, { recursive: true, force: true }), rmSync(cwd, { recursive: true, force: true })) };
}

test("placeholders exist while a command runs and go when the last one ends", { skip: !linux }, () => {
	const t = setup();
	try {
		const a = acquirePlaceholders(t.cwd, { base: t.base });
		for (const f of PLACEHOLDER_FILES) assert.ok(existsSync(join(t.cwd, f)), f);
		for (const d of PLACEHOLDER_DIRS) assert.ok(existsSync(join(t.cwd, d)), d);
		const b = acquirePlaceholders(t.cwd, { base: t.base });
		a.release();
		assert.ok(existsSync(join(t.cwd, ".claude", "commands")), "another command still runs");
		a.release();
		assert.ok(existsSync(join(t.cwd, ".bashrc")), "releasing twice does not count twice");
		b.release();
		assert.deepEqual(readdirSync(t.cwd), []);
		assert.equal(existsSync(registryDir(t.cwd, t.base)), false, "the registry goes with the last command");
	} finally {
		t.done();
	}
});

test("what the project already has or something wrote into stays", { skip: !linux }, () => {
	const t = setup();
	try {
		writeFileSync(join(t.cwd, ".bashrc"), "mine");
		mkdirSync(join(t.cwd, ".claude"));
		writeFileSync(join(t.cwd, ".claude", "settings.json"), "{}");
		const lease = acquirePlaceholders(t.cwd, { base: t.base });
		writeFileSync(join(t.cwd, ".zshrc"), "written during the command");
		lease.release();
		assert.deepEqual(readdirSync(t.cwd).sort(), [".bashrc", ".claude", ".zshrc"]);
		assert.deepEqual(readdirSync(join(t.cwd, ".claude")), ["settings.json"]);
	} finally {
		t.done();
	}
});

test("a command of a process that died does not keep the placeholders", { skip: !linux }, () => {
	const t = setup();
	try {
		const lease = acquirePlaceholders(t.cwd, { base: t.base });
		const dir = registryDir(t.cwd, t.base);
		writeFileSync(join(dir, "run-999999999.1"), "");
		lease.release();
		assert.deepEqual(readdirSync(t.cwd), []);
	} finally {
		t.done();
	}
});

test("off Linux nothing is made", () => {
	const t = setup();
	try {
		acquirePlaceholders(t.cwd, { base: t.base, platform: "darwin" }).release();
		assert.deepEqual(readdirSync(t.cwd), []);
	} finally {
		t.done();
	}
});

test("sandbox start failures are recognized", () => {
	assert.ok(isStartFailure("bwrap: Can't get type of source /x/.claude/commands: No such file or directory\n"));
	assert.ok(!isStartFailure("cat: bwrap: not found"));
});

// Four processes share one directory and run sandboxed commands in a loop (the failure that
// motivated this): none may fail to start, and the directory is empty afterwards.
test("commands of several processes in one directory all start", { skip: !linux || !existsSync("/usr/bin/bwrap") && !existsSync("/usr/local/bin/bwrap") ? "needs bubblewrap on Linux" : false, timeout: 240_000 }, async () => {
	const cwd = mkdtempSync(join(tmpdir(), "pisec-race-"));
	const script = join(import.meta.dirname, "support", "shared-cwd.ts");
	try {
		const results = await Promise.all(
			[1, 2, 3, 4].map(
				() =>
					new Promise<{ runs: number; failures: Record<string, number> }>((resolve, reject) => {
						const child = spawn(process.execPath, ["--no-warnings", "--import", join(import.meta.dirname, "support", "register.mjs"), script, cwd, "30"], { stdio: ["ignore", "pipe", "inherit"] });
						let out = "";
						child.stdout.on("data", (d) => (out += d));
						child.on("close", () => {
							try {
								resolve(JSON.parse(out.trim().split("\n").at(-1)!));
							} catch {
								reject(new Error(`no result: ${out}`));
							}
						});
					}),
			),
		);
		for (const r of results) assert.deepEqual(r.failures, {}, "no command failed to start");
		assert.deepEqual(readdirSync(cwd), [], "nothing is left in the directory");
	} finally {
		rmSync(cwd, { recursive: true, force: true });
	}
});
