// Browser integration without a browser (docs/DESIGN.md §26): which commands the tool passes, the
// browser.use rule, the worker binding, and where saved logins and the browser show up in the record.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { parseCommand } from "../src/browser/commands.ts";
import { browserAvailability, chromeExecutable, loginBrowserAvailability } from "../src/browser/install.ts";
import { DISPLAY_FAILURE, loginCheckPassed, loginPlacement } from "../src/browser/login.ts";
import { browserToolDefinition } from "../src/browser/tool.ts";
import { readBinding } from "../src/child/worker-ext.ts";
import { getAssignment, loginsDir, renderRoeLines, rulesOfEngagement, savedUserLogins } from "../src/core/overview.ts";
import { listBlocks } from "../src/core/policy-store.ts";
import { renderReport } from "../src/core/report.ts";
import { addEvent } from "../src/core/store.ts";
import { PolicyEnforcer } from "../src/policy/enforcer.ts";
import { browserAllowed, decideHttp, decideNet, diffPolicy, isCatchAllDeny, renderPolicy, validatePolicy } from "../src/policy/policy.ts";
import { withChromiumMachRule } from "../src/sandbox/runtime.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const mac = { runCode: true };
const linux = { runCode: false };

test("browser commands: allowed ones pass as given; the session, its configuration, and other browsers are pi-security's", () => {
	assert.deepEqual(parseCommand(["goto", "http://localhost:8080/"], mac), { kind: "run", command: "goto", args: ["goto", "http://localhost:8080/"] });
	assert.deepEqual(parseCommand(["--raw", "eval", "document.cookie"], mac), { kind: "run", command: "eval", args: ["--raw", "eval", "document.cookie"] });
	assert.deepEqual(parseCommand(["tab-new", "http://a/", "--isolated-context=bob"], mac).kind, "run");
	assert.deepEqual(parseCommand(["open", "http://a/", "--device=iPhone 15"], mac), { kind: "open", url: "http://a/", mobile: false, device: "iPhone 15", output: [] });
	assert.deepEqual(parseCommand(["open"], mac), { kind: "open", mobile: false, output: [] });
	assert.deepEqual(parseCommand(["close"], mac), { kind: "close" });
	assert.deepEqual(parseCommand(["--help"], mac), { kind: "help", args: ["--help"] });
	assert.deepEqual(parseCommand(["click", "--help"], mac), { kind: "help", args: ["click", "--help"] });
	for (const [args, re] of [
		[["attach", "--cdp=chrome"], /--cdp is not allowed/],
		[["attach", "http://x"], /attach is not allowed: attaching to another browser/],
		[["-s=other", "goto", "x"], /-s is not allowed/],
		[["goto", "x", "--session", "y"], /--session is not allowed/],
		[["open", "--headed"], /--headed is not allowed/],
		[["open", "--browser=firefox"], /--browser is not allowed/],
		[["open", "a", "b"], /at most one URL/],
		[["open", "--foo"], /open accepts a URL, --mobile, and --device/],
		[["config-print"], /proxy credentials/],
		[["kill-all"], /kill-all is not allowed/],
		[["install-browser"], /installation is not allowed/],
		[["webmcp-call", "x"], /WebMCP/],
		[["teleport"], /unknown command "teleport"/],
		[["--verbose", "goto", "x"], /only --raw and --json/],
		[[], /non-empty list/],
		["goto x", /non-empty list/],
	] as Array<[unknown, RegExp]>)
		assert.throws(() => parseCommand(args, mac), re, JSON.stringify(args));
	assert.equal(parseCommand(["run-code", "async page => page.title()"], mac).kind, "run");
	assert.throws(() => parseCommand(["run-code", "async page => 1"], linux), /run-code is not allowed on Linux/);
	assert.equal(parseCommand(["eval", "1+1"], linux).kind, "run");
});

test("browser.use: no destination, decides only the browser, and never matches network decisions", () => {
	const policy = validatePolicy({ rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }, { effect: "allow", action: "browser.use", note: "SPA" }] });
	assert.deepEqual(policy.rules[1], { id: "R2", effect: "allow", action: "browser.use", note: "SPA" });
	assert.equal(browserAllowed(policy), true);
	assert.equal(browserAllowed(validatePolicy({ rules: [{ effect: "allow", action: "browser.use" }, { effect: "deny", action: "browser.use" }] })), false);
	assert.equal(browserAllowed(validatePolicy({ rules: [{ effect: "allow", action: "browser.use", disabled: true }] })), false);
	assert.equal(browserAllowed(undefined), false);
	for (const extra of [{ host: "a.com" }, { cidr: "10.0.0.0/8" }, { ports: "80" }, { methods: ["GET"] }, { paths: ["/a"] }])
		assert.throws(() => validatePolicy({ rules: [{ effect: "allow", action: "browser.use", ...extra }] as never }), /browser\.use has no destination fields/);
	assert.equal(decideNet(policy, { host: "example.com", port: 443 }).allowed, false, "browser.use allows no connection");
	assert.equal(decideNet(policy, { host: "localhost", port: 8080 }).allowed, true);
	assert.equal(decideHttp(policy, { host: "example.com", port: 443, method: "GET", target: "/" }).allowed, false);
	assert.equal(isCatchAllDeny({ effect: "deny", action: "browser.use" }), false);
	const text = renderPolicy(policy);
	assert.match(text, /R2 allow browser\.use workers may use a headless browser {2}\(SPA\)/);
	assert.match(text, /BROWSER is allowed for workers/);
	assert.doesNotMatch(renderPolicy(validatePolicy({ rules: [{ effect: "allow", action: "net.connect", host: "a.com" }] })), /BROWSER/);
	assert.deepEqual(diffPolicy(validatePolicy({ rules: [] }), policy).added.length, 2);
});

test("the enforcer reports the browser rule and records refused browser use", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: [] });
		assert.equal(enforcer.browserAllowed(), false);
		assert.match(enforcer.recordBrowserRefusal(), /not allowed by policy v1/);
		const block = listBlocks(t.db, run.id, { intentId }).find((b) => b.action === "browser.use");
		assert.ok(block, "the refusal is recorded");
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "browser.use" }]);
		assert.equal(enforcer.browserAllowed(), true);
	} finally {
		t.cleanup();
	}
});

test("the browser tool refuses while the policy does not allow it, before starting anything", async () => {
	let started = 0;
	let refusal: string | undefined = "the browser is not allowed by policy v2";
	const tool = browserToolDefinition({
		refusal: () => refusal,
		session: async () => {
			started++;
			return { run: async (args: unknown) => `ran ${JSON.stringify(args)}` } as never;
		},
	});
	await assert.rejects(tool.execute("t1", { args: ["snapshot"] }), /not allowed by policy v2\. The browser cannot be used now/);
	assert.equal(started, 0);
	refusal = undefined;
	const ok = await tool.execute("t2", { args: ["snapshot"] });
	assert.equal(ok.content[0]!.text, 'ran ["snapshot"]');
	assert.match(tool.description, /without "playwright-cli"/);
});

test("worker binding: the browser settings pass through; other workers get none", () => {
	const base = { runId: 1, intentId: 2, db: "/x/security.db", artifactDir: "/x/a" };
	const read = (b: Record<string, unknown>) => readBinding(JSON.stringify({ "pi-security/1": { ...base, ...b } }));
	assert.equal(read({})!.browser, undefined);
	assert.deepEqual(read({ browser: { commandTimeoutSeconds: 30, idleTimeoutSeconds: 120 } })!.browser, { commandTimeoutSeconds: 30, idleTimeoutSeconds: 120 });
	assert.deepEqual(read({ browser: {} })!.browser, { commandTimeoutSeconds: 60, idleTimeoutSeconds: 600 });
});

test("saved user logins reach workers only while the browser is allowed; the report names the browser and the logins", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const runDir = join(dirname(t.path), "runs", String(run.id));
		const artifactDir = join(runDir, "intents", String(intentId));
		mkdirSync(loginsDir(runDir), { recursive: true });
		writeFileSync(join(loginsDir(runDir), "alice.json"), "{}");
		assert.equal(getAssignment(t.db, intentId, artifactDir).user_logins, undefined, "not without browser.use");
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }, { effect: "allow", action: "browser.use" }]);
		const a = getAssignment(t.db, intentId, artifactDir);
		assert.deepEqual(a.user_logins, [{ name: "alice", state_file: join(loginsDir(runDir), "alice.json"), load: `browser(["state-load", "${join(loginsDir(runDir), "alice.json")}"])` }]);
		assert.match(a.rules_of_engagement.browser, /workers have the browser tool/);
		addEvent(t.db, run.id, "user_login", "user", 'login "alice" at https://app.test/login saved: cookies app.test (2)');
		const report = renderReport(t.db, run.id, { runDir, language: "English" });
		assert.match(report, /Browser: workers were allowed a headless Chromium/);
		assert.match(report, /login "alice" at https:\/\/app\.test\/login saved/);
	} finally {
		t.cleanup();
	}
});

test("the planner's run state says which user logins are saved: the latest attempt per name counts", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		assert.ok(!renderRoeLines(t.db, run.id).some((l) => l.includes("user logins")), "not without browser.use");
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }, { effect: "allow", action: "browser.use" }]);
		assert.ok(renderRoeLines(t.db, run.id).some((l) => /user logins saved: none \(request_user_login/.test(l)));
		addEvent(t.db, run.id, "user_login", "user", 'login "alice" at https://app.test/ saved: cookies app.test (1)');
		addEvent(t.db, run.id, "user_login", "user", 'login "bob" at https://app.test/ saved: cookies app.test (1)');
		addEvent(t.db, run.id, "user_login_failed", "user", 'login "bob" not saved: the browser may have been closed');
		addEvent(t.db, run.id, "user_login_declined", "user", 'login "carol" declined');
		assert.deepEqual(savedUserLogins(t.db, run.id), ["alice"]);
		assert.ok(renderRoeLines(t.db, run.id).some((l) => /user logins saved: alice \(saved [^,]+, not checked\) \(workers find them in get_assignment\)/.test(l)));
		// Cancelling keeps the saved file, so the login still counts; a later save says what its check showed.
		addEvent(t.db, run.id, "user_login_failed", "user", 'login "alice" not saved: the user cancelled the login');
		assert.deepEqual(savedUserLogins(t.db, run.id), ["alice"]);
		addEvent(t.db, run.id, "user_login", "user", 'login "alice" at https://app.test/ saved, logged-in check FAILED (ended at https://app.test/signup): cookies app.test (1)');
		addEvent(t.db, run.id, "user_login", "user", 'login "dave" at https://app.test/ saved, logged-in check passed: cookies app.test (3)');
		const roe = rulesOfEngagement(t.db, run.id);
		assert.deepEqual(roe.user_logins.map((l: any) => [l.name, l.logged_in]), [["alice", false], ["dave", true]]);
		assert.equal(roe.login_attempts.length, 6, "the latest attempts, so a round sees whether anything changed");
		assert.match(roe.login_attempts.at(-2), /"alice": saved, logged-in check FAILED: most likely not a logged-in session/);
		assert.match(roe.login_attempts[2], /"carol": not saved \(the user declined to open the window\)/);
		const lines = renderRoeLines(t.db, run.id).join("\n");
		assert.match(lines, /alice \(saved [^,]+, logged-in check FAILED: most likely not a logged-in session\), dave \(saved [^,]+, logged-in check passed\)/);
		assert.match(lines, /login attempts, latest last \(a saved login changes only through a new one\): /);
	} finally {
		t.cleanup();
	}
});

test("the login browser: Google Chrome must be installed when chosen; the display hint only for display errors", () => {
	assert.equal(chromeExecutable("linux"), "/opt/google/chrome/chrome");
	assert.equal(chromeExecutable("win32"), undefined);
	if (browserAvailability().ok) {
		const missing = loginBrowserAvailability("chrome", "linux", () => false);
		assert.equal(missing.ok, false);
		assert.match(missing.ok ? "" : missing.reason, /Google Chrome is not installed \(\/opt\/google\/chrome\/chrome\).*browserLoginChannel to "chromium"/);
		assert.equal(loginBrowserAvailability("chrome", "linux", () => true).ok, true);
	}
	for (const line of ["Missing X server or $DISPLAY", "Failed to connect to Wayland display: No such file or directory (2)", "error: XDG_RUNTIME_DIR is invalid or not set", "The platform failed to initialize.  Exiting."])
		assert.match(line, DISPLAY_FAILURE);
	for (const line of ["chrome_crashpad_handler: --database is required", "No usable sandbox!", "recvmsg: Connection reset by peer (104)"]) assert.doesNotMatch(line, DISPLAY_FAILURE);
});

test("macOS: the browser's Mach rule goes before srt's shared-memory rule, or the wrap fails", () => {
	const wrapped = "sandbox-exec -p '(version 1)\n; POSIX IPC - shared memory\n(allow ipc-posix-shm)' bash -c x";
	const out = withChromiumMachRule(wrapped);
	assert.ok(out.indexOf("MachPortRendezvousServer") < out.indexOf("; POSIX IPC - shared memory"));
	assert.ok(!out.includes("'(allow mach-register") && out.split("'").length === wrapped.split("'").length, "no quote added");
	assert.throws(() => withChromiumMachRule("sandbox-exec -p '(version 1)' bash"), /expected shape/);
});

test("the login browser runs in the sandbox on Linux, outside it elsewhere, and never unprotected", () => {
	assert.deepEqual(loginPlacement("chromium", true, "linux"), { where: "sandbox" });
	assert.deepEqual(loginPlacement("chrome", true, "linux"), { where: "outside" }, "Google Chrome keeps its own sandbox");
	assert.equal(loginPlacement("chromium", false, "linux").where, "refused", "no OS sandbox and no Chromium sandbox");
	assert.match((loginPlacement("chromium", false, "linux") as { reason: string }).reason, /browserLoginChannel to "chrome"/);
	assert.deepEqual(loginPlacement("chromium", true, "darwin"), { where: "outside" });
	assert.deepEqual(loginPlacement("chromium", false, "darwin"), { where: "outside" });
});

test("the logged-in check passes only when the window stayed on the page asked for", () => {
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://app.test/inbox"), true);
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://app.test/inbox/?tab=all#top"), true);
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://app.test/inbox/42"), true, "a page below it");
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://app.test/inboxes"), false);
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://app.test/member/register/select_type"), false, "sent to the sign-up page");
	assert.equal(loginCheckPassed("https://app.test/inbox", "https://login.app.test/inbox"), false, "another host");
	assert.equal(loginCheckPassed("https://app.test/inbox", "chrome-error://chromewebdata/"), false);
	assert.equal(loginCheckPassed("https://app.test/inbox", ""), false, "the page could not be read");
	assert.equal(loginCheckPassed("https://app.test/", "https://app.test/home"), true);
});
