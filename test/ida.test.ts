// IDA support (docs/DESIGN.md §34): finding the user's IDA and ida-mcp, the ida.use rule, the server's
// environment, the analysis copies, the worker's tools against a stand-in server, and ending a stuck IDA.
// With PI_SECURITY_TEST_IDA=1 the last test runs against the IDA installed on this machine
// (PI_SECURITY_TEST_IDA_MCP: an ida-mcp source directory to use, as the idaMcpPath setting).
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { dirVersion, findServer, idaAvailability, onPath, piPackageDirs, tooOld } from "../src/ida/install.ts";
import { endIda, GRACEFUL_END, ownedIda } from "../src/ida/processes.ts";
import { idaSelfTest } from "../src/ida/selftest.ts";
import { databaseOf, IdaSession, serverEnvironment, serverLaunch } from "../src/ida/session.ts";
import { analysisCopy, idaPaths, storeSummary } from "../src/ida/store.ts";
import { IDA_TOOL_NAMES, idaToolDefinitions, isForeignIdaTool } from "../src/ida/tool.ts";
import { describeRule, idaAllowed, isCatchAllDeny, renderPolicy, validatePolicy } from "../src/policy/policy.ts";
import { workerPrompt } from "../src/prompts.ts";
import { readBinding } from "../src/child/worker-ext.ts";
import { openDb } from "../src/core/db.ts";
import { renderRoeLines, rulesOfEngagement } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import { createRun } from "../src/core/store.ts";
import { approvePolicy } from "./helpers.ts";

const FAKE_SERVER = join(import.meta.dirname, "support", "fake-ida-server.mjs");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const WINDOWS = process.platform === "win32";
/** A path pattern for a regular expression: "/" matches either separator. */
const P = (re: RegExp) => new RegExp(re.source.replace(/\\\//g, "[\\\\/]"));

function temp(): { dir: string; cleanup: () => void } {
	const dir = realpathSync(mkdtempSync(join(tmpdir(), "pisec-ida-")));
	// Windows: a directory stays locked for a moment after the process working in it ended.
	return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }) };
}

/** Command lines of all processes (ps has no -o on Windows). */
function commandLines(): string[] {
	if (!WINDOWS) return execFileSync("ps", ["-axo", "command="], { encoding: "utf8" }).split("\n");
	const script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-CimInstance Win32_Process | ForEach-Object { $_.CommandLine }";
	return execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], { encoding: "utf8", windowsHide: true, stdio: ["ignore", "pipe", "ignore"] }).split(/\r?\n/);
}

/** An IDA user directory, an IDA installation with idat, an hcli plugin with the server, and uv on PATH. */
function machine(dir: string, opts: { plugin?: boolean; uv?: boolean; uvx?: boolean; ida?: boolean } = {}) {
	const idausr = join(dir, "idausr");
	const install = join(dir, "IDA");
	const bin = join(dir, "bin");
	mkdirSync(idausr, { recursive: true });
	mkdirSync(bin, { recursive: true });
	if (opts.ida !== false) {
		mkdirSync(install, { recursive: true });
		writeFileSync(join(install, "idat"), "");
		writeFileSync(join(idausr, "ida-config.json"), JSON.stringify({ Paths: { "ida-install-dir": install } }));
	}
	if (opts.plugin !== false) project(join(idausr, "plugins", "ida-mcp"), "20261028.0.3");
	for (const tool of ["uv", "uvx"] as const)
		if (opts[tool] !== false) {
			writeFileSync(join(bin, tool), "#!/bin/sh\n");
			chmodSync(join(bin, tool), 0o755);
		}
	return { env: { IDAUSR: idausr, PATH: bin, HOME: dir } as NodeJS.ProcessEnv, idausr, install, bin };
}

function project(dir: string, version: string): string {
	mkdirSync(join(dir, "ida_mcp"), { recursive: true });
	writeFileSync(join(dir, "pyproject.toml"), `[project]\nname = "ida-mcp"\nversion = "${version}"\n`);
	writeFileSync(join(dir, "uv.lock"), "");
	writeFileSync(join(dir, "ida_mcp", "mcp.py"), "");
	return dir;
}

test("finding IDA and ida-mcp: the setting, a pi package, the hcli plugin, then PyPI; with reasons when something is missing", () => {
	const { dir, cleanup } = temp();
	try {
		const m = machine(dir);
		const a = idaAvailability({ env: m.env, platform: "linux" });
		assert.ok(a.ok);
		assert.equal(a.ida.dir, m.install);
		assert.deepEqual(a.server, { kind: "project", dir: join(m.idausr, "plugins", "ida-mcp"), version: "20261028.0.3", source: "IDA plugin (hcli)" });
		assert.equal(a.uv, join(m.bin, "uv"));
		// IDADIR wins over ida-config.json.
		const other = join(dir, "other-ida");
		mkdirSync(other);
		writeFileSync(join(other, "libidalib.so"), "");
		const b = idaAvailability({ env: { ...m.env, IDADIR: other }, platform: "linux" });
		assert.ok(b.ok && b.ida.dir === other && b.ida.from === "IDADIR");
		// A pi package of the session comes before the plugin; the setting comes before both.
		const pkg = project(join(dir, "pkg"), "1.0");
		const c = idaAvailability({ env: m.env, platform: "linux", piPackages: [pkg] });
		assert.ok(c.ok && c.server.kind === "project" && c.server.dir === pkg && c.server.source === "ida-mcp pi package");
		const clone = project(join(dir, "clone"), "2.0");
		const d = idaAvailability({ env: m.env, platform: "linux", piPackages: [pkg], configured: clone });
		assert.ok(d.ok && d.server.kind === "project" && d.server.dir === clone);
		const bad = idaAvailability({ env: m.env, platform: "linux", configured: join(dir, "nothing") });
		assert.ok(!bad.ok && /idaMcpPath setting names .*not an ida-mcp source directory/.test(bad.reason));
		// Without the plugin: PyPI through uvx, or nothing without uvx.
		rmSync(join(m.idausr, "plugins"), { recursive: true });
		const e = idaAvailability({ env: m.env, platform: "linux" });
		assert.ok(e.ok && e.server.kind === "uvx");
		rmSync(join(m.bin, "uvx"));
		const f = idaAvailability({ env: m.env, platform: "linux" });
		assert.ok(!f.ok && /ida-mcp server was not found/.test(f.reason));
		rmSync(join(m.bin, "uv"));
		const g = idaAvailability({ env: m.env, platform: "linux" });
		assert.ok(!g.ok && /uv is not on PATH/.test(g.reason));
		const none = machine(join(dir, "empty"), { ida: false, plugin: false, uvx: false });
		const h = idaAvailability({ env: none.env, platform: "linux" });
		assert.ok(!h.ok && /IDA was not found/.test(h.reason));
		const bsd = idaAvailability({ env: m.env, platform: "freebsd" });
		assert.ok(!bsd.ok && /macOS, Linux, and Windows only/.test(bsd.reason));
		assert.equal(tooOld("9.3.250101"), true);
		assert.equal(tooOld("9.4"), false);
		assert.equal(tooOld("10.0"), false);
		assert.equal(tooOld(undefined), false);
		assert.deepEqual(piPackageDirs([{ name: "ida_open_database", sourceInfo: { path: "/p/ida-mcp/ida-mcp.ts" } }, { name: "read", sourceInfo: { path: "builtin:read" } }]), ["/p/ida-mcp"]);
		// The extension may sit below the package root (ida-mcp's extension/pi.ts).
		const nested = project(join(dir, "nested"), "3.0");
		assert.deepEqual(piPackageDirs([{ name: "ida_open_database", sourceInfo: { path: join(nested, "extension", "pi.ts") } }]), [nested]);
		assert.deepEqual(findServer({ env: none.env }), undefined);
	} finally {
		cleanup();
	}
});

test("finding IDA and ida-mcp on Windows: idat.exe or idalib.dll, uv.exe through PATHEXT, the version from the directory's name", () => {
	const { dir, cleanup } = temp();
	try {
		const m = machine(dir, { uv: false, uvx: false });
		rmSync(join(m.install, "idat"));
		const win = (env: NodeJS.ProcessEnv = {}) => idaAvailability({ env: { IDAUSR: m.idausr, Path: m.bin, PATHEXT: ".COM;.EXE;.BAT", ...env }, platform: "win32" });
		const none = win();
		assert.ok(!none.ok && /neither idat\.exe nor idalib\.dll/.test(none.reason));
		writeFileSync(join(m.install, "idalib.dll"), "");
		const noUv = win();
		assert.ok(!noUv.ok && /uv is not on PATH/.test(noUv.reason));
		writeFileSync(join(m.bin, "uv.exe"), "");
		const a = win();
		assert.ok(a.ok, a.ok ? "" : a.reason);
		assert.equal(a.uv, join(m.bin, "uv.exe"));
		assert.equal(a.uvx, undefined);
		assert.equal(onPath("uv", { PATH: m.bin }, "linux"), undefined, "no extensions elsewhere");
		// The version in the directory's name, where there is no bundle to read it from.
		assert.equal(dirVersion("C:\\Program Files\\IDA Professional 9.5".replace(/\\/g, "/")), "9.5");
		assert.equal(dirVersion("/opt/ida-pro-9.4"), "9.4");
		assert.equal(dirVersion("/opt/tools"), undefined);
		const old = join(dir, "IDA Professional 9.2");
		mkdirSync(old);
		writeFileSync(join(old, "idat.exe"), "");
		const b = win({ IDADIR: old });
		assert.ok(!b.ok && /IDA 9\.2 is too old/.test(b.reason));
	} finally {
		cleanup();
	}
});

test("ida.use: a tool rule without destination fields, shown with what it means, never a catch-all deny", () => {
	const policy = validatePolicy({ rules: [{ effect: "allow", action: "ida.use" }] });
	assert.equal(idaAllowed(policy), true);
	assert.equal(describeRule(policy.rules[0]!), "workers may analyze binaries with IDA Pro");
	assert.match(renderPolicy(policy), /IDA is allowed for workers \(ida\.use\)[\s\S]*runs OUTSIDE the sandbox/);
	assert.throws(() => validatePolicy({ rules: [{ effect: "allow", action: "ida.use", host: "a.com" }] }), /ida\.use has no destination fields/);
	assert.equal(isCatchAllDeny({ effect: "deny", action: "ida.use" }), false);
	assert.equal(idaAllowed(validatePolicy({ rules: [{ effect: "allow", action: "ida.use" }, { effect: "deny", action: "ida.use" }] })), false);
	assert.equal(idaAllowed(validatePolicy({ rules: [{ effect: "allow", action: "ida.use", disabled: true }] })), false);
	// ida.use decides no connection.
	assert.doesNotMatch(renderPolicy(validatePolicy({ rules: [{ effect: "allow", action: "net.connect", host: "a.com" }] })), /IDA is allowed/);
});

test("the server gets only what it needs: no model credentials, private ida-nexus state, packages outside the installation", () => {
	const base = { HOME: "/h", PATH: "/bin", ANTHROPIC_API_KEY: "sk-secret", OPENAI_API_KEY: "x", IDADIR: "/ida", IDAPYTHON_VENV_EXECUTABLE: "/v/python", UV_CACHE_DIR: "/c", IDA_NEXUS_STATE_DIR: "/users/own", HTTP_PROXY: "http://p", EMPTY: "" };
	const env = serverEnvironment(base, "/proj/.pi-security/ida", { kind: "project", dir: "/plugin", source: "s" });
	assert.equal(env.ANTHROPIC_API_KEY, undefined);
	assert.equal(env.OPENAI_API_KEY, undefined);
	assert.equal(env.HTTP_PROXY, undefined);
	assert.equal(env.IDADIR, "/ida");
	assert.equal(env.IDAPYTHON_VENV_EXECUTABLE, "/v/python");
	assert.equal(env.UV_CACHE_DIR, "/c");
	assert.equal(env.IDA_NEXUS_STATE_DIR, join("/proj/.pi-security/ida", "nexus"));
	assert.equal(env.IDA_MCP_STATE_DIR, join("/proj/.pi-security/ida", "mcp"));
	assert.equal(env.UV_PROJECT_ENVIRONMENT, join("/proj/.pi-security/ida", "venv"));
	assert.equal(serverEnvironment(base, "/r", { kind: "uvx", source: "s" }).UV_PROJECT_ENVIRONMENT, undefined);
	// Credentials among the passed prefixes stay out too: Python in IDA can read its environment.
	const secrets = serverEnvironment(
		{ ...base, UV_PUBLISH_TOKEN: "pypi-x", UV_INDEX_CORP_PASSWORD: "pw", UV_INDEX_CORP_USERNAME: "u", UV_INDEX_URL: "https://user:pw@pypi.corp/simple", UV_DEFAULT_INDEX: "https://pypi.corp/simple", IDA_API_KEY: "k", HEXRAYS_AUTH: "a", IDAUSR: "/u" },
		"/r",
		{ kind: "project", dir: "/plugin", source: "s" },
	);
	for (const name of ["UV_PUBLISH_TOKEN", "UV_INDEX_CORP_PASSWORD", "UV_INDEX_CORP_USERNAME", "UV_INDEX_URL", "IDA_API_KEY", "HEXRAYS_AUTH"]) assert.equal(secrets[name], undefined, name);
	assert.equal(secrets.UV_DEFAULT_INDEX, "https://pypi.corp/simple");
	assert.equal(secrets.IDAUSR, "/u");
	const launch = serverLaunch({ kind: "project", dir: "/plugin", source: "s" }, { uv: "/bin/uv", root: "/r", env: base });
	assert.deepEqual(launch.args, ["run", "--frozen", "--no-dev", "--project", "/plugin", "ida-mcp", "stdio", "--agent=pi-security"]);
	assert.equal(launch.cwd, join("/r", "work"));
	// Windows: names without case (Path), and what Python, uv, and IDA need there (APPDATA holds the license).
	const win = serverEnvironment(
		{ Path: "C:\\bin", SystemRoot: "C:\\Windows", APPDATA: "C:\\u\\Roaming", LocalAppData: "C:\\u\\Local", TEMP: "C:\\t", PATHEXT: ".EXE", ANTHROPIC_API_KEY: "sk", IdaDir: "C:\\IDA" },
		"/r",
		{ kind: "project", dir: "/plugin", source: "s" },
		"win32",
	);
	assert.deepEqual(
		Object.keys(win).filter((k) => !k.startsWith("IDA_") && k !== "UV_PROJECT_ENVIRONMENT" && k !== "PYTHONDONTWRITEBYTECODE").sort(),
		["APPDATA", "IDADIR", "LOCALAPPDATA", "PATH", "PATHEXT", "SYSTEMROOT", "TEMP"],
	);
	assert.equal(serverEnvironment({ SystemRoot: "C:\\Windows" }, "/r", { kind: "uvx", source: "s" }, "linux").SystemRoot, undefined);
	assert.deepEqual(serverLaunch({ kind: "uvx", source: "s" }, { uv: "/bin/uv", uvx: "/bin/uvx", root: "/r" }).args, ["ida-mcp", "stdio", "--agent=pi-security"]);
});

test("IDA tools of other integrations are recognized for the planner; reference and pi-security's own names are not", () => {
	for (const name of ["ida_open_database", "ida_execute_python", "mcp__ida__execute_python", "mcp__my_ida__open_database", "ida_close_database"]) assert.equal(isForeignIdaTool(name), true, name);
	for (const name of ["ida_reference", "mcp__ida__reference", "execute_python", "mcp__pi_security__run_overview", "bash", "mcp__x__execute"]) assert.equal(isForeignIdaTool(name), false, name);
});

test("analysis copies: one per content, reused by name or by path, never next to the original", async () => {
	const { dir, cleanup } = temp();
	try {
		const store = join(dir, ".pi-security", "ida", "store");
		const target = join(dir, "target");
		mkdirSync(target);
		writeFileSync(join(target, "a.bin"), "same bytes");
		writeFileSync(join(target, "b.bin"), "same bytes");
		writeFileSync(join(target, "c bin"), "other");
		const a = await analysisCopy(join(target, "a.bin"), store);
		assert.equal(a.reused, false);
		assert.match(a.copy, P(/store\/[0-9a-f]{64}\/a\.bin$/));
		assert.equal(readFileSync(a.copy, "utf8"), "same bytes");
		const b = await analysisCopy(join(target, "b.bin"), store);
		assert.equal(b.copy, a.copy, "the same content shares one copy and one database");
		assert.equal(b.reused, true);
		writeFileSync(`${a.copy}.i64`, "db");
		assert.equal((await analysisCopy(a.copy, store)).copy, a.copy, "a path inside the store is used as it is");
		// A database given as the input is found again by its own name.
		writeFileSync(join(target, "old.i64"), "an existing database");
		const db1 = await analysisCopy(join(target, "old.i64"), store);
		const db2 = await analysisCopy(join(target, "old.i64"), store);
		assert.equal(db1.reused, false);
		assert.equal(db2.reused, true);
		assert.equal(db2.copy, db1.copy);
		rmSync(join(target, "old.i64"));
		const c = await analysisCopy(join(target, "c bin"), store);
		assert.match(c.copy, /c_bin$/);
		assert.deepEqual(readdirSync(target).sort(), ["a.bin", "b.bin", "c bin"]);
		await assert.rejects(analysisCopy(target, store), /not a regular file/);
		const s = storeSummary(join(dir, ".pi-security", "ida"))!;
		assert.equal(s.binaries, 3);
		assert.ok(s.bytes > 0);
		assert.equal(storeSummary(join(dir, "none")), undefined);
	} finally {
		cleanup();
	}
});

function fakeSession(root: string, extraEnv: Record<string, string> = {}) {
	const log = join(root, "calls.jsonl");
	const p = idaPaths(root);
	const session = new IdaSession({
		launch: { command: process.execPath, args: [FAKE_SERVER, root], env: { PATH: process.env.PATH ?? "", IDA_NEXUS_STATE_DIR: p.nexus, FAKE_IDA_LOG: log, ...extraEnv }, cwd: p.work },
		root,
		clientName: "test",
	});
	const calls = () => (existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : []).filter((c: { tool: string }) => c.tool !== "(start)");
	return { session, calls };
}

test("worker tools: open a copy, cap the timeout, cut long output, refuse while the policy does not allow IDA", async () => {
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	const { session, calls } = fakeSession(root);
	let refusal: string | undefined;
	const tools = new Map(
		idaToolDefinitions({ session: async () => session, refusal: () => refusal, cwd: dir, root, artifactDir: join(dir, "artifacts"), maxTimeoutSeconds: 30 }).map((t) => [t.name, t]),
	);
	try {
		assert.deepEqual([...tools.keys()], [...IDA_TOOL_NAMES]);
		assert.doesNotMatch(JSON.stringify(tools.get("ida_open_database")!.parameters), /gui/, "the GUI cannot be asked for");
		mkdirSync(join(dir, "bin"));
		writeFileSync(join(dir, "bin", "app"), "\x7fELF fake");
		const opened = JSON.parse((await tools.get("ida_open_database")!.execute("1", { path: "bin/app", load_options: { processor: "arm" } })).content[0]!.text);
		assert.equal(opened.original, join(dir, "bin", "app"));
		assert.match(opened.analyzed_copy, P(/\.pi-security\/ida\/store\/[0-9a-f]{64}\/app$/));
		assert.equal(opened.instance_id, "inst1");
		assert.equal(opened.database, "new");
		const open = calls().find((c) => c.tool === "open_database")!;
		assert.equal(open.args.path, opened.analyzed_copy, "the server opens the copy, not the target's file");
		assert.deepEqual(open.args.load_options, { processor: "arm" });
		assert.equal(open.args.gui, undefined);
		const ran = (await tools.get("ida_execute_python")!.execute("2", { code: "len(db.functions)", timeout: 9999 })).content[0]!.text;
		assert.equal(ran, "result: 42\nstdout:\nprinted");
		assert.equal(calls().find((c) => c.tool === "execute_python")!.args.timeout, 30, "the timeout is capped");
		assert.equal((await tools.get("ida_reference")!.execute("3", { query: "xrefs" })).content[0]!.text, "reference for xrefs");
		await assert.rejects(tools.get("ida_execute_python")!.execute("4", { code: "FAIL" }), /NameError/);
		const big = (await tools.get("ida_execute_python")!.execute("5", { code: "BIG" })).content[0]!.text;
		assert.match(big, P(/output cut at 30000 of \d+ characters; the whole output is in .*artifacts\/ida\/ida_execute_python-/));
		await assert.rejects(tools.get("ida_open_database")!.execute("6", { path: "bin/none" }), /is not a file/);
		refusal = "IDA is not allowed by policy v3 (no active allow ida.use rule)";
		await assert.rejects(tools.get("ida_execute_python")!.execute("7", { code: "1" }), /pi-security: IDA is not allowed by policy v3/);
		await tools.get("ida_close_database")!.execute("8", {});
		assert.equal(calls().at(-1)!.tool, "close_database", "closing is allowed after IDA was switched off");
		const started = JSON.parse(readFileSync(join(root, "calls.jsonl"), "utf8").split("\n")[0]!);
		assert.equal(started.cwd, realpathSync(idaPaths(root).work), "IDA's working directory is pi-security's");
		assert.deepEqual(workerPrompt({ ida: { maxTimeoutSeconds: 30 } }).match(/at most 30 s/)?.[0], "at most 30 s");
	} finally {
		await session.close();
		await session.exited();
		cleanup();
	}
});

/** A process that plays IDA: its command line names `idb`, and it ignores SIGTERM when `stubborn`. */
function fakeIda(root: string, idb: string, stubborn: boolean): number {
	const child = spawn(process.execPath, ["-e", `${stubborn ? "process.on('SIGTERM', () => {});" : ""} setInterval(() => {}, 1000);`, idb], { detached: true, stdio: "ignore" });
	child.unref();
	const dir = join(root, "nexus", "instances");
	mkdirSync(dir, { recursive: true });
	writeFileSync(join(dir, `${child.pid}-x.json`), JSON.stringify({ pid: child.pid, idb_path: idb, backend: "idat" }));
	return child.pid!;
}

function alive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch {
		return false;
	}
}

test("ending IDA: only processes whose command line names pi-security's IDA directory; SIGKILL when SIGTERM is not enough", async () => {
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	const pids: number[] = [];
	try {
		const polite = fakeIda(root, join(root, "store", "a", "a.i64"), false);
		const stubborn = fakeIda(root, join(root, "store", "b", "b.i64"), true);
		// A record whose pid now belongs to an unrelated process (the registry keeps records of ended ones).
		const stranger = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { detached: true, stdio: "ignore" });
		stranger.unref();
		writeFileSync(join(root, "nexus", "instances", `${stranger.pid}-y.json`), JSON.stringify({ pid: stranger.pid, idb_path: join(root, "store", "c", "c.i64") }));
		writeFileSync(join(root, "nexus", "instances", "999999-z.json"), JSON.stringify({ pid: 999999, idb_path: "/gone.i64" }));
		pids.push(polite, stubborn, stranger.pid!);
		await sleep(300);
		assert.deepEqual(ownedIda(root).map((p) => p.pid).sort(), [polite, stubborn].sort());
		assert.deepEqual(ownedIda(root, new Set([join(root, "store", "b", "b.i64")])).map((p) => p.pid), [stubborn]);
		const r = await endIda(ownedIda(root), root, 1000);
		if (GRACEFUL_END) {
			assert.deepEqual(r.terminated, [polite]);
			assert.deepEqual(r.killed, [stubborn]);
		} else {
			// Windows: no process can be asked to exit; both are ended at once.
			assert.deepEqual(r.terminated, []);
			assert.deepEqual(r.killed.sort(), [polite, stubborn].sort());
		}
		await sleep(200);
		assert.equal(alive(polite), false);
		assert.equal(alive(stubborn), false);
		assert.equal(alive(stranger.pid!), true, "a process that does not name the IDA directory is never signalled");
	} finally {
		for (const pid of pids) if (alive(pid)) process.kill(pid, "SIGKILL");
		cleanup();
	}
});

test("calls made in the same turn as ida_open_database wait for the database to open", async () => {
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	const { session, calls } = fakeSession(root, { FAKE_IDA_OPEN_MS: "400" });
	const tools = new Map(idaToolDefinitions({ session: async () => session, refusal: () => undefined, cwd: dir, root, artifactDir: dir, maxTimeoutSeconds: 30 }).map((t) => [t.name, t]));
	try {
		writeFileSync(join(dir, "app"), "x");
		// As pi runs the tool calls of one reply: started together.
		const [opened, ran] = await Promise.all([tools.get("ida_open_database")!.execute("1", { path: "app" }), tools.get("ida_execute_python")!.execute("2", { code: "1" })]);
		assert.match(opened.content[0]!.text, /"instance_id": "inst1"/);
		assert.match(ran.content[0]!.text, /^result: 42/);
		assert.deepEqual(calls().map((c) => c.tool), ["open_database", "execute_python"]);
		// A failed opening does not block later calls.
		await assert.rejects(tools.get("ida_open_database")!.execute("3", { path: "missing" }), /is not a file/);
		assert.match((await tools.get("ida_execute_python")!.execute("4", { code: "1" })).content[0]!.text, /^result: 42/);
	} finally {
		await session.close();
		await session.exited();
		cleanup();
	}
});

test("a session closed while its server is starting does not leave the server running", async () => {
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	const { session } = fakeSession(root);
	try {
		const starting = session.toolNames().catch((e) => String(e));
		await session.close();
		assert.match(String(await starting), /the IDA session has ended/);
		await sleep(2500);
		const left = commandLines().filter((l) => l.includes("fake-ida-server") && l.includes(dir));
		assert.deepEqual(left, []);
		await assert.rejects(session.call("reference", { query: "x" }, { timeoutMs: 1000 }), /has ended/);
	} finally {
		cleanup();
	}
});

test("a worker that ends in the middle of an IDA call cancels it and ends the IDA of its database; an idle one leaves IDA alone", async () => {
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	const pidFile = join(dir, "ida.pid");
	const { session } = fakeSession(root, { FAKE_IDA_SPAWN: pidFile });
	try {
		mkdirSync(join(root, "store", "s"), { recursive: true });
		const input = join(root, "store", "s", "app");
		writeFileSync(input, "x");
		const r = await session.call("open_database", { path: input }, { timeoutMs: 10_000 });
		assert.equal(r.isError, false);
		session.noteDatabase(input);
		const ida = Number(readFileSync(pidFile, "utf8"));
		assert.deepEqual(ownedIda(root).map((p) => p.pid), [ida]);
		assert.equal(databaseOf(input), `${input}.i64`);
		const stuck = session.call("execute_python", { code: "STUCK" }, { timeoutMs: 60_000 }).catch((e) => e);
		await sleep(300);
		assert.equal(session.busy(), true);
		const closed = await session.close(100);
		assert.deepEqual(closed.ended, [ida]);
		assert.match(String(await stuck), /abort/i);
		await sleep(500);
		assert.equal(alive(ida), false, GRACEFUL_END ? "SIGTERM ended it (the real IDA saves first)" : "it was ended");

		// Idle at the end: IDA is left to close the database itself when its lease goes.
		const second = fakeSession(join(dir, "other", ".pi-security", "ida"), { FAKE_IDA_SPAWN: pidFile });
		const root2 = join(dir, "other", ".pi-security", "ida");
		mkdirSync(join(root2, "store", "s"), { recursive: true });
		writeFileSync(join(root2, "store", "s", "app"), "x");
		await second.session.call("open_database", { path: join(root2, "store", "s", "app") }, { timeoutMs: 10_000 });
		second.session.noteDatabase(join(root2, "store", "s", "app"));
		const ida2 = Number(readFileSync(pidFile, "utf8"));
		assert.deepEqual((await second.session.close()).ended, []);
		await Promise.all([session.exited(), second.session.exited()]);
		assert.equal(alive(ida2), true);
		process.kill(ida2, "SIGKILL");
	} finally {
		cleanup();
	}
});

// Runs against the IDA of this machine: PI_SECURITY_TEST_IDA=1 npm test
test("with the installed IDA: self-test, analysis of a copy through the worker tools, and a stuck call ended with the database saved", { skip: process.env.PI_SECURITY_TEST_IDA !== "1" }, async () => {
	const a = idaAvailability(process.env.PI_SECURITY_TEST_IDA_MCP ? { configured: process.env.PI_SECURITY_TEST_IDA_MCP } : {});
	assert.ok(a.ok, a.ok ? "" : a.reason);
	const { dir, cleanup } = temp();
	const root = join(dir, ".pi-security", "ida");
	try {
		assert.equal(await idaSelfTest(a, root), undefined);
		if (WINDOWS) {
			// No compiler to count on: a small program of Windows itself.
			copyFileSync(join(process.env.SystemRoot ?? "C:\\Windows", "System32", "whoami.exe"), join(dir, "t"));
		} else {
			mkdirSync(join(dir, "src"));
			writeFileSync(join(dir, "src", "t.c"), 'int check(int x) { return x * 7 == 42; }\nint main(int c, char **v) { return check(c); }\n');
			execFileSync("cc", ["-O0", "-o", join(dir, "t"), join(dir, "src", "t.c")]);
		}
		const session = new IdaSession({ launch: serverLaunch(a.server, { uv: a.uv, ...(a.uvx ? { uvx: a.uvx } : {}), root }), root, clientName: "test" });
		const tools = new Map(idaToolDefinitions({ session: async () => session, refusal: () => undefined, cwd: dir, root, artifactDir: join(dir, "art"), maxTimeoutSeconds: 20 }).map((t) => [t.name, t]));
		const opened = JSON.parse((await tools.get("ida_open_database")!.execute("1", { path: "t" })).content[0]!.text);
		assert.match(opened.analyzed_copy, P(/store\/[0-9a-f]{64}\/t$/));
		const pick = WINDOWS ? "f = next(iter(db.functions))" : "f = next(f for f in db.functions if db.functions.get_name(f) in ('check', '_check'))";
		const code = `${pick}\ndb.functions.set_name(f, 'renamed_check')\nstr(db.functions.get_pseudocode(f))`;
		const ran = (await tools.get("ida_execute_python")!.execute("2", { code })).content[0]!.text;
		assert.match(ran, /renamed_check|42/);
		assert.deepEqual(readdirSync(dir).filter((n) => /\.(i64|id0)$/.test(n)), [], "nothing next to the original");
		// Windows: IDA is ended without saving, so what must survive is saved first.
		if (!GRACEFUL_END) await tools.get("ida_save_database")!.execute("2b", {});
		void tools.get("ida_execute_python")!.execute("3", { code: "import time\ntime.sleep(600)" }).catch(() => {});
		await sleep(1500);
		const { ended } = await session.close();
		assert.equal(ended.length, 1);
		const deadline = Date.now() + 15_000;
		while (ownedIda(root).length && Date.now() < deadline) await sleep(250);
		assert.deepEqual(ownedIda(root), []);
		assert.ok(existsSync(`${opened.analyzed_copy}.i64`), GRACEFUL_END ? "IDA saved the database when told to exit" : "the database saved before");
		const again = new IdaSession({ launch: serverLaunch(a.server, { uv: a.uv, root }), root, clientName: "test2" });
		await again.call("open_database", { path: opened.analyzed_copy }, { timeoutMs: 120_000 });
		const kept = await again.call("execute_python", { code: "'renamed_check' in [db.functions.get_name(f) for f in db.functions]" }, { timeoutMs: 120_000 });
		assert.equal((kept.structured as { result?: unknown }).result, true, "the rename made before the stuck call was saved");
		await again.call("close_database", {}, { timeoutMs: 60_000 });
		await again.close();
		await Promise.all([session.exited(), again.exited()]);
	} finally {
		const deadline = Date.now() + 10_000;
		while (ownedIda(root).length && Date.now() < deadline) await sleep(250);
		await endIda(ownedIda(root), root, 2000);
		cleanup();
	}
});

test("the worker binding carries IDA only in a usable shape; the record and the report say IDA ran outside the sandbox", () => {
	const base = { intentId: 3, runId: 1, db: "/d", artifactDir: "/a" };
	const ida = { server: { kind: "project", dir: "/p", version: "1", source: "IDA plugin (hcli)" }, uv: "/uv", root: "/r", executeTimeoutSeconds: 60 };
	assert.deepEqual(readBinding(JSON.stringify({ "pi-security/1": { ...base, ida } }))!.ida, ida);
	assert.deepEqual(readBinding(JSON.stringify({ "pi-security/1": { ...base, ida: { ...ida, server: { kind: "uvx", source: "PyPI" } } } }))!.ida!.server, { kind: "uvx", source: "PyPI" });
	assert.equal(readBinding(JSON.stringify({ "pi-security/1": { ...base, ida: { ...ida, server: { kind: "shell", dir: "/p" } } } }))!.ida, undefined);
	assert.equal(readBinding(JSON.stringify({ "pi-security/1": { ...base, ida: { ...ida, uv: 1 } } }))!.ida, undefined);
	const { dir, cleanup } = temp();
	try {
		const db = openDb(join(dir, "security.db"));
		const run = createRun(db, { request: "review the firmware" });
		approvePolicy(db, run.id, [{ effect: "allow", action: "ida.use" }]);
		assert.match(String(rulesOfEngagement(db, run.id).ida), /outside the sandbox/);
		// The planner's run state (wake, checkpoint) says so too.
		assert.match(renderRoeLines(db, run.id).join("\n"), /IDA allowed: workers have the ida_\* tools/);
		assert.match(renderReport(db, run.id, { runDir: dir, version: "t" }), /IDA: workers were allowed IDA Pro \(ida\.use\)[^\n]*outside the sandbox/);
		db.close();
	} finally {
		cleanup();
	}
});
