// The real browser in the real sandbox (docs/DESIGN.md §26, spikes/REPORT.md S8): the policy decides
// the browser's traffic, refusals are recorded and shown, HTTP inspection works with the browser, a
// proxy restart keeps the login, and nothing is left running. Skipped where the sandbox or the
// downloaded headless Chromium is missing (npm run setup-browser).
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { join } from "node:path";
import { test } from "node:test";
import { browserAvailability, browsersDir, installedBrowser } from "../src/browser/install.ts";
import { userLogin } from "../src/browser/login.ts";
import { browserSelfTest } from "../src/browser/selftest.ts";
import { BrowserSession } from "../src/browser/session.ts";
import { recordFiles } from "../src/child/worker-ext.ts";
import { listBlocks } from "../src/core/policy-store.ts";
import { PolicyEnforcer } from "../src/policy/enforcer.ts";
import { attributionPatched, chooseBwrapPath, createSandbox } from "../src/sandbox/runtime.ts";
import { activeRun, approvePolicy, tempDb, tempDir } from "./helpers.ts";

const has = (cmd: string, args: string[]) => {
	try {
		execFileSync(cmd, args, { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
};
const sandboxOk =
	(process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec")) ||
	(process.platform === "linux" && has("bwrap", ["--version"]) && has("socat", ["-V"]) && has("rg", ["--version"]));
const browser = browserAvailability();
const skip = !sandboxOk ? "needs the OS sandbox" : !browser.ok ? browser.reason : false;

function serve(handler: (url: string, method: string) => { status?: number; body: string; cookie?: string }): Promise<{ server: Server; port: number; hits: string[] }> {
	const hits: string[] = [];
	return new Promise((resolve) => {
		const server = createServer((q, r) => {
			hits.push(`${q.method} ${q.url}`);
			const out = handler(q.url ?? "/", q.method ?? "GET");
			r.statusCode = out.status ?? 200;
			r.setHeader("content-type", "text/html");
			if (out.cookie) r.setHeader("set-cookie", out.cookie);
			r.end(out.body);
		});
		server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port, hits }));
	});
}

// srt protects files such as .ripgreprc in the working directory with placeholders that each command's
// cleanup removes; test files run in parallel processes, so this one works in a directory of its own.
const ownCwd = tempDir();
process.chdir(ownCwd.dir);
process.on("exit", () => ownCwd.cleanup());

const browserProcesses = () => {
	try {
		return execFileSync("pgrep", ["-f", "headless_shell|cliDaemon.js"], { encoding: "utf8" }).trim().split("\n").filter(Boolean).length;
	} catch {
		return 0;
	}
};

test("the browser runs in the sandbox under the policy: refusals recorded, inspection, restart with the login kept, nothing left", { skip, timeout: 180_000 }, async () => {
	const t = tempDb();
	const app = await serve((url) =>
		url.startsWith("/login")
			? { body: "<title>logged-in</title>", cookie: "sid=s3cret; Path=/" }
			: { body: `<title>app</title><button onclick="document.title='clicked'">Go</button><a href="/admin/x">admin</a>` },
	);
	const other = await serve(() => ({ body: "<title>other</title>" }));
	const sandbox = createSandbox();
	const before = browserProcesses();
	let session: BrowserSession | undefined;
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: String(app.port) },
			{ effect: "allow", action: "browser.use" },
		]);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: recordFiles(t.path), inspecting: () => sandbox.inspecting() });
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, { ...(bwrapPath ? { bwrapPath } : {}), requestJudge: enforcer.judgeRequest });
		assert.equal(await browserSelfTest(sandbox, false), undefined, "self-test passes");

		const outputDir = join(t.dir, "artifacts", String(intentId), "browser");
		session = new BrowserSession({ name: `intent-${intentId}`, outputDir, sandbox, inspect: () => enforcer.wantsInspection(), commandTimeoutMs: 60_000, idleTimeoutMs: 600_000 });
		const page = await session.run(["goto", `http://127.0.0.1:${app.port}/`]);
		assert.match(page, /Page Title: app/);
		assert.match(page, new RegExp(`\\[Snapshot\\]\\(${outputDir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/page-`), "snapshot links are absolute");
		assert.match(await session.run(["click", "getByRole('button', { name: 'Go' })"]), /Page Title: clicked/);
		const denied = await session.run(["goto", `http://127.0.0.1:${other.port}/`]);
		assert.match(denied, /403 Forbidden/);
		assert.match(denied, /\[pi-security policy\] The approved rules of engagement blocked/);
		assert.equal(other.hits.length, 0, "the refused server was not reached");
		assert.ok(listBlocks(t.db, run.id, { intentId }).some((b) => b.target === `127.0.0.1:${other.port}`), "the refusal is recorded for the worker");
		await session.run(["goto", `http://127.0.0.1:${app.port}/login`]);
		assert.match(await session.run(["--raw", "cookie-get", "sid"]), /s3cret/);
		assert.equal(await session.run(["--raw", "eval", "1+1"]), "2", "nothing but the result (no Node warnings)");
		await session.run(["screenshot", "--filename=after-login.png"]);
		assert.ok(existsSync(join(outputDir, "after-login.png")), "relative file names go to the browser directory");

		// A policy with an HTTP rule switches the proxy to inspection: the browser restarts, keeps the login,
		// trusts the proxy's CA for HTTPS-less targets too, and requests are decided one by one.
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: String(app.port) },
			{ effect: "deny", action: "http.request", host: "localhost", paths: ["/admin/**"] },
			{ effect: "allow", action: "browser.use" },
		]);
		const restarted = await session.run(["goto", `http://127.0.0.1:${app.port}/admin/x`]);
		assert.match(restarted, /\[pi-security browser\] The browser was restarted/);
		assert.match(restarted, /403 Forbidden/);
		assert.ok(!app.hits.includes("GET /admin/x"), "the refused request did not reach the target");
		assert.match(await session.run(["--raw", "cookie-get", "sid"]), /s3cret/, "the login survived the restart");
		assert.ok(listBlocks(t.db, run.id, { intentId }).some((b) => b.action === "http.request" && b.target.includes("/admin/x")));
		assert.equal(sandbox.inspecting(), true);
		assert.ok(!readFileSync(join(outputDir, "after-login.png")).equals(Buffer.alloc(0)));
	} finally {
		await session?.dispose();
		await sandbox.stop();
		app.server.close();
		other.server.close();
		t.cleanup();
	}
	await new Promise((r) => setTimeout(r, 500));
	assert.ok(browserProcesses() <= before, "no browser process is left");
});

// The mechanism behind the login window's "let other hosts through": the proxy tells one process's
// connections from the others (sandbox-runtime attribution patch) and the policy decides what passes.
test("an observed process passes hosts no rule covers and they are collected; others and deny rules are refused", { skip: !sandboxOk ? "needs the OS sandbox" : !attributionPatched() ? "the sandbox runtime attribution patch is not applied (npm run patch-srt)" : !has("curl", ["--version"]) ? "needs curl" : false, timeout: 60_000 }, async () => {
	const t = tempDb();
	const app = await serve(() => ({ body: "app" }));
	const idp = await serve(() => ({ body: "idp" }));
	const denied = await serve(() => ({ body: "denied" }));
	const sandbox = createSandbox();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const rules = [
			{ effect: "allow" as const, action: "net.connect" as const, host: "127.0.0.1", ports: String(app.port) },
			{ effect: "deny" as const, action: "net.connect" as const, host: "127.0.0.1", ports: String(denied.port) },
		];
		approvePolicy(t.db, run.id, rules);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "planner", intentId, cwd: t.dir, protectedPaths: [], inspecting: () => sandbox.inspecting() });
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, { ...(bwrapPath ? { bwrapPath } : {}), requestJudge: enforcer.judgeRequest });
		for (const inspect of [false, true]) {
			if (inspect) approvePolicy(t.db, run.id, [...rules, { effect: "deny", action: "http.request", host: "*", paths: ["/admin/**"] }]);
			await sandbox.withMode(inspect, async () => {
				const observer = sandbox.observe("login-window")!;
				assert.ok(observer, "the runtime can tell connections apart");
				// Asynchronous: the proxy lives in this process.
				const curl = (id: string, url: string) => {
					const c = sandbox.proxyCredentials(id)!;
					return new Promise<string>((resolve) => execFile("curl", ["-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", "-x", c.server, "-U", `${c.username}:${c.password}`, url], (_e, out) => resolve(String(out))));
				};
				const label = inspect ? "inspecting" : "normal";
				idp.hits.length = denied.hits.length = 0;
				assert.equal(await curl("some-command", `http://127.0.0.1:${idp.port}/authorize`), "403", `${label}: other processes stay refused`);
				assert.equal(idp.hits.length, 0);
				assert.equal(await curl("login-window", `http://127.0.0.1:${app.port}/`), "200");
				assert.equal(await curl("login-window", `http://127.0.0.1:${idp.port}/authorize`), "200", `${label}: the observed process passes`);
				assert.equal(await curl("login-window", `http://127.0.0.1:${denied.port}/x`), "403", `${label}: a deny rule holds`);
				if (inspect) assert.equal(await curl("login-window", `http://127.0.0.1:${idp.port}/admin/x`), "403", "a request deny rule holds");
				assert.deepEqual(idp.hits, ["GET /authorize"]);
				assert.equal(denied.hits.length, 0);
				assert.deepEqual(observer.hosts().map((o) => `${o.host}:${o.port}`), [`127.0.0.1:${idp.port}`], `${label}: only the host outside the rules is collected`);
				observer.stop();
				assert.equal(await curl("login-window", `http://127.0.0.1:${idp.port}/authorize`), "403", `${label}: observation ends with stop()`);
			});
		}
	} finally {
		await sandbox.stop();
		for (const s of [app, idp, denied]) s.server.close();
		t.cleanup();
	}
});

// Opens a window: run with PI_SECURITY_TEST_HEADED=1 on a machine with a display.
// PI_SECURITY_TEST_LOGIN_CHANNEL=chrome: the installed Google Chrome, which runs outside the OS sandbox.
const loginChannel = process.env.PI_SECURITY_TEST_LOGIN_CHANNEL === "chrome" ? "chrome" : "chromium";
const headed = process.env.PI_SECURITY_TEST_HEADED === "1" ? (loginChannel === "chrome" || installedBrowser("chromium") ? skip : "needs the downloaded Chromium (npm run setup-browser -- --login)") : "set PI_SECURITY_TEST_HEADED=1 (opens a browser window)";
test("the user's login browser (inside the sandbox on Linux, outside it but through its proxy on macOS): refusals recorded, state saved privately", { skip: headed, timeout: 120_000 }, async () => {
	const t = tempDir();
	// Linux: an empty home, so the test does not pass only because an earlier Chromium left files there
	// (inside the sandbox the home is read-only; Chromium died when it could not create ~/.config/...).
	const saved = { HOME: process.env.HOME, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME, PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH };
	if (process.platform === "linux" && loginChannel === "chromium") {
		process.env.PLAYWRIGHT_BROWSERS_PATH = browsersDir();
		process.env.HOME = join(t.dir, "home");
		mkdirSync(process.env.HOME);
		delete process.env.XDG_CONFIG_HOME;
	}
	const app = await serve(() => ({ body: `<title>login</title><img src="http://127.0.0.1:47999/tracker.gif"><script>localStorage.setItem("k", "v")</script>`, cookie: "sid=user-login; Path=/" }));
	const sandbox = createSandbox();
	try {
		await sandbox.start(async (_h, port) => (port === app.port ? { allowed: true, reason: "test" } : { allowed: false, reason: "denied by the test" }), undefined, chooseBwrapPath(undefined) ? { bwrapPath: chooseBwrapPath(undefined)! } : {});
		const result = await userLogin({
			name: "alice",
			url: `http://127.0.0.1:${app.port}/login`,
			dir: join(t.dir, "logins"),
			sandbox,
			inspect: false,
			channel: loginChannel,
			timeoutMs: 60_000,
			waitForUser: async () => {
				await new Promise((r) => setTimeout(r, 2500));
				return true;
			},
		});
		assert.equal(result.saved, true);
		assert.equal(result.placement, process.platform === "linux" && loginChannel === "chromium" ? "sandbox" : "outside");
		assert.deepEqual(result.cookies, [{ domain: "127.0.0.1", count: 1 }]);
		assert.equal(result.origins, 1);
		assert.ok(result.refused.some((l) => l.includes("127.0.0.1:47999")), "the refused host is reported under the login's id");
		assert.equal(statSync(result.file!).mode & 0o777, 0o600);
		assert.match(readFileSync(result.file!, "utf8"), /user-login/);
		assert.deepEqual(result.observed, []);
		// The logged-in check: after Done the window opens a page only a logged-in user can open. Here the
		// page's script sends a visitor without the session cookie to /signup, which (standing in for the
		// user finishing the login) sets it; going back to the window and choosing Done again passes.
		const gate = await serve((url) =>
			url.startsWith("/inbox")
				? { body: `<title>inbox</title><script>if (!document.cookie.includes("auth=1")) location.replace("/signup")</script>` }
				: url.startsWith("/signup")
					? { body: "<title>signup</title>", cookie: "auth=1; Path=/" }
					: { body: "<title>login</title>" },
		);
		try {
			sandbox.setJudge(async (_h, port) => (port === gate.port ? { allowed: true, reason: "test" } : { allowed: false, reason: "denied by the test" }));
			const failed: Array<{ passed: boolean; final_url: string; title: string }> = [];
			const checked = await userLogin({
				name: "carol",
				url: `http://127.0.0.1:${gate.port}/login`,
				checkUrl: `http://127.0.0.1:${gate.port}/inbox`,
				dir: join(t.dir, "logins"),
				sandbox,
				inspect: false,
				channel: loginChannel,
				timeoutMs: 60_000,
				waitForUser: async () => (await new Promise((r) => setTimeout(r, 1500)), true),
				onCheckFailed: async (check) => {
					failed.push(check);
					return "retry";
				},
			});
			assert.deepEqual(failed.map((c) => [c.passed, c.final_url, c.title]), [[false, `http://127.0.0.1:${gate.port}/signup`, "signup"]]);
			assert.deepEqual([checked.saved, checked.check?.passed, checked.check?.final_url, checked.check?.title], [true, true, `http://127.0.0.1:${gate.port}/inbox`, "inbox"]);
			assert.match(readFileSync(checked.file!, "utf8"), /"auth"/);
		} finally {
			gate.server.close();
		}
		// With the user's consent the window reaches hosts no rule covers, and they are reported.
		if (attributionPatched()) {
			const extra = await serve(() => ({ body: "x" }));
			const page = await serve(() => ({ body: `<title>login</title><img src="http://127.0.0.1:${extra.port}/font.woff">`, cookie: "sid=two; Path=/" }));
			try {
				sandbox.setJudge(async (_h, port, context) => (port === page.port ? { allowed: true, reason: "test" } : context?.observe ? { allowed: true, observed: true, reason: "observed" } : { allowed: false, reason: "denied by the test" }));
				const seen = await userLogin({ name: "bob", url: `http://127.0.0.1:${page.port}/login`, dir: join(t.dir, "logins"), sandbox, inspect: false, observe: true, channel: loginChannel, timeoutMs: 60_000, waitForUser: async () => (await new Promise((r) => setTimeout(r, 2500)), true) });
				assert.equal(seen.saved, true);
				assert.ok(extra.hits.some((h) => h.includes("/font.woff")), "the host outside the rules was reached");
				assert.ok(seen.observed.some((o) => o.port === extra.port), "and reported");
			} finally {
				extra.server.close();
				page.server.close();
			}
		}
		if (process.platform === "linux" && loginChannel === "chromium") assert.deepEqual(readdirSync(process.env.HOME!), [], "nothing was written to the home directory");
	} finally {
		for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k];
		else process.env[k] = v;
		await sandbox.stop();
		app.server.close();
		t.cleanup();
	}
});
