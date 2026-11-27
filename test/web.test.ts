// The web UI server (docs/web-ui/ARCHITECTURE.md): access, headers, files, API, changes, instances,
// and the sandbox's refusal of its port.
import assert from "node:assert/strict";
import { seqOf } from "../src/core/refs.ts";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { reportFinding } from "../src/core/store.ts";
import { reachesThisMachine, WEB_UI_REFUSAL, webUiRefusal } from "../src/web/guard.ts";
import { currentWebServer, keepFor, onSessionShutdown, startWeb, WEB_ASSETS } from "../src/web/host.ts";
import { candidatePorts, PORT_BASE, PORT_SPAN, preferredPort, readWebRecord, servedElsewhere, webRecordPath, webUiPort } from "../src/web/instance.ts";
import { SECURITY_HEADERS, WebServer } from "../src/web/server.ts";
import { activeRun, tempDb } from "./helpers.ts";

const built = existsSync(join(WEB_ASSETS, "manifest.json"));
const skip = built ? false : "dist/web is not built (npm run build)";

interface Reply {
	status: number;
	headers: Record<string, string | string[] | undefined>;
	body: string;
}

function call(port: number, path: string, opts: { method?: string; headers?: Record<string, string>; body?: string; host?: string } = {}): Promise<Reply> {
	return new Promise((resolve, reject) => {
		const req = request({ host: "127.0.0.1", port, path, method: opts.method ?? "GET", headers: { host: opts.host ?? `127.0.0.1:${port}`, ...opts.headers } }, (res) => {
			let body = "";
			res.setEncoding("utf8");
			res.on("data", (d) => (body += d));
			res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
		});
		req.on("error", reject);
		req.end(opts.body);
	});
}

const finding = (title: string, evidence = "curl -s http://127.0.0.1:8080/x") => ({
	title,
	severity: "high" as const,
	category: "idor",
	description: "The handler does not compare the owner.",
	impact: "Any customer reads any order.",
	evidence,
	verification: { status: "confirmed" as const, method: "behavioral_observation" as const, summary: "Reproduced." },
	remediation: "Check the owner.",
});

let t: ReturnType<typeof tempDb>;
let server: WebServer;
let token = "";
let runId = 0;
let findingId = 0;

before(async () => {
	if (!built) return;
	t = tempDb();
	const { run, intentId } = activeRun(t.db, t.dir);
	runId = run.id;
	// The page addresses a finding by its number in the run (docs/DESIGN.md §33).
	findingId = seqOf(t.db, reportFinding(t.db, intentId, finding("<img src=x onerror=alert(1)> Order lookup has no owner check", "<script>alert(1)</script>")).id)!;
	server = new WebServer({ cwd: t.dir, dbPath: t.path, assetsDir: WEB_ASSETS, version: "test", pollMs: 50 });
	await server.start();
	const code = server.issueCode();
	const r = await call(server.port, "/api/session", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code }) });
	token = (JSON.parse(r.body) as { token: string }).token;
});

after(async () => {
	if (!built) return;
	await server.stop();
	t.cleanup();
});

const auth = () => ({ authorization: `Bearer ${token}` });

test("the server listens on 127.0.0.1 only and records its port", { skip }, () => {
	assert.equal((server as unknown as { server: { address(): { address: string } } }).server.address().address, "127.0.0.1");
	const rec = readWebRecord(t.dir)!;
	assert.equal(rec.port, server.port);
	assert.equal(rec.pid, process.pid);
	assert.equal(rec.instance, server.instance);
	assert.ok(!readFileSync(webRecordPath(t.dir), "utf8").includes(token), "the record holds no token");
	assert.equal(webUiPort(t.dir), server.port);
});

test("the access code works once and only before it expires", { skip }, async () => {
	const code = server.issueCode();
	const send = (c: string) => call(server.port, "/api/session", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: c }) });
	assert.equal((await send(code)).status, 200);
	assert.equal((await send(code)).status, 401, "used twice");
	const old = server.issueCode();
	(server as unknown as { codes: Map<string, number> }).codes.set(old, Date.now() - 1);
	assert.equal((await send(old)).status, 401, "expired");
	const r = await call(server.port, "/api/session", { method: "POST", headers: { "content-type": "text/plain" }, body: JSON.stringify({ code: server.issueCode() }) });
	assert.equal(r.status, 415, "a form post cannot carry it");
	(server as unknown as { failures: number[] }).failures = [];
});

test("the control panel's link opens the page; once used, or near its expiry, the panel gets a new one", { skip }, async () => {
	const send = (link: string) => call(server.port, "/api/session", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: link.split("#c=")[1] }) });
	const first = server.standingLink();
	assert.match(first, new RegExp(`^http://127\\.0\\.0\\.1:${server.port}/#c=[\\w-]{20,}$`));
	assert.equal(server.standingLink(), first, "the same link while it is unused");
	assert.equal((await send(first)).status, 200, "it opens the page");
	const second = server.standingLink();
	assert.notEqual(second, first, "a used link is replaced");
	const codes = (server as unknown as { codes: Map<string, number> }).codes;
	codes.set(second.split("#c=")[1]!, Date.now() + 10_000);
	const third = server.standingLink();
	assert.notEqual(third, second, "a link about to expire is replaced before it does");
	assert.equal((await send(third)).status, 200);
	(server as unknown as { failures: number[] }).failures = [];
});

test("every API call needs the token", { skip }, async () => {
	assert.equal((await call(server.port, "/api/meta")).status, 401);
	assert.equal((await call(server.port, "/api/meta", { headers: { authorization: "Bearer wrong" } })).status, 401);
	assert.equal((await call(server.port, `/api/runs/${runId}/findings`, { headers: { authorization: `Bearer ${token}x` } })).status, 401);
	assert.equal((await call(server.port, "/api/events")).status, 401);
	assert.equal((await call(server.port, "/api/meta", { headers: auth() })).status, 200);
	assert.equal((await call(server.port, "/api/ping")).status, 200, "ping is open: it names the instance only");
	(server as unknown as { failures: number[] }).failures = [];
});

test("repeated failures are refused for a while", { skip }, async () => {
	for (let i = 0; i < 11; i++) await call(server.port, "/api/meta", { headers: { authorization: "Bearer nope" } });
	assert.equal((await call(server.port, "/api/meta", { headers: auth() })).status, 429);
	(server as unknown as { blockedUntil: number; failures: number[] }).blockedUntil = 0;
	(server as unknown as { failures: number[] }).failures = [];
	assert.equal((await call(server.port, "/api/meta", { headers: auth() })).status, 200);
});

test("another Host or Origin is refused (DNS rebinding, other pages)", { skip }, async () => {
	assert.equal((await call(server.port, "/api/meta", { headers: auth(), host: `localhost:${server.port}` })).status, 421);
	assert.equal((await call(server.port, "/", { host: `evil.test:${server.port}` })).status, 421);
	assert.equal((await call(server.port, "/api/meta", { headers: { ...auth(), origin: "http://127.0.0.1:8080" } })).status, 403);
	assert.equal((await call(server.port, "/api/meta", { headers: { ...auth(), origin: `http://127.0.0.1:${server.port}` } })).status, 200);
	assert.equal((await call(server.port, "/api/meta", { method: "POST", headers: auth() })).status, 405, "read-only");
});

test("every answer carries the security headers and none allows other origins", { skip }, async () => {
	for (const path of ["/", "/findings/3", "/api/ping", "/api/meta", "/nope.js", `/api/runs/${runId}/findings/${findingId}`]) {
		const r = await call(server.port, path, { headers: auth() });
		for (const [k, v] of Object.entries(SECURITY_HEADERS)) assert.equal(r.headers[k.toLowerCase()], v, `${path} ${k}`);
		assert.ok(!Object.keys(r.headers).some((k) => k.startsWith("access-control-")), path);
	}
	assert.match(SECURITY_HEADERS["Content-Security-Policy"]!, /default-src 'none'.*script-src 'self'.*require-trusted-types-for 'script'/);
	assert.equal((await call(server.port, "/api/meta", { headers: auth() })).headers["cache-control"], "no-store");
});

test("only the built files are served; page routes get the page", { skip }, async () => {
	const page = await call(server.port, "/findings/3?run=1");
	assert.equal(page.status, 200);
	assert.match(page.body, /<div id="app">/);
	assert.doesNotMatch(page.body, /<script>/, "no inline script");
	for (const path of ["/../package.json", "/%2e%2e/package.json", "/fonts/../../package.json", "/manifest.json", "/nope.js", "/fonts/x.woff2", "/licenses/../../src/web/server.ts"])
		assert.equal((await call(server.port, path)).status, 404, path);
	const manifest = JSON.parse(readFileSync(join(WEB_ASSETS, "manifest.json"), "utf8")) as { files: Record<string, { immutable: boolean }> };
	const js = Object.keys(manifest.files).find((p) => p.endsWith(".js"))!;
	const r = await call(server.port, js);
	assert.equal(r.status, 200);
	assert.equal(r.headers["cache-control"], "max-age=31536000, immutable");
	assert.equal((await call(server.port, "/")).headers["cache-control"], "no-cache");
	for (const lic of ["RobotoMono-OFL.txt", "DepartureMono-OFL.txt", "SchibstedGrotesk-OFL.txt", "InstrumentSans-OFL.txt", "Pretendard-OFL.txt"]) assert.match((await call(server.port, `/licenses/${lic}`)).body, /SIL Open Font License/);
});

test("the API answers with the panel's data and an ETag", { skip }, async () => {
	const meta = JSON.parse((await call(server.port, "/api/meta", { headers: auth() })).body);
	assert.equal(meta.default_run, runId);
	assert.equal(meta.live_run, runId);
	const list = await call(server.port, `/api/runs/${runId}/findings`, { headers: auth() });
	const body = JSON.parse(list.body);
	assert.equal(body.severity.high, 1);
	assert.equal(body.findings[0].title, "<img src=x onerror=alert(1)> Order lookup has no owner check", "text is sent as it was recorded; the page puts it in as text");
	assert.deepEqual(Object.keys(body.findings[0]).sort(), ["affected", "category", "created_at", "cwe", "disputed_by", "from_intent", "id", "severity", "state", "title", "updated_at", "verification_method", "verification_status"]);
	const again = await call(server.port, `/api/runs/${runId}/findings`, { headers: { ...auth(), "if-none-match": String(list.headers.etag) } });
	assert.equal(again.status, 304);
	const detail = JSON.parse((await call(server.port, `/api/runs/${runId}/findings/${findingId}`, { headers: auth() })).body);
	assert.equal(detail.id, findingId);
	assert.equal(detail.evidence, "<script>alert(1)</script>");
	assert.equal(detail.verification.status, "confirmed");
	assert.equal((await call(server.port, `/api/runs/${runId}/findings/99999`, { headers: auth() })).status, 404);
	assert.equal((await call(server.port, `/api/runs/99999/findings/${findingId}`, { headers: auth() })).status, 404);
	assert.equal((await call(server.port, "/api/runs/99999/findings", { headers: auth() })).status, 404);
	const status = JSON.parse((await call(server.port, `/api/runs/${runId}/status`, { headers: auth() })).body);
	assert.equal(status.enforcement.policy_version, 1);
	assert.equal(status.counts.critical_high, 1);
});

test("the overview and its activity are served, with cursors checked", { skip }, async () => {
	const o = JSON.parse((await call(server.port, `/api/runs/${runId}/overview`, { headers: auth() })).body);
	assert.equal(o.run.id, runId);
	assert.equal(o.findings.severity.high, 1);
	const page = JSON.parse((await call(server.port, `/api/runs/${runId}/activity`, { headers: auth() })).body);
	assert.match(page.cursor, /^\d+\.\d+$/);
	assert.ok(page.items.some((i: { kind: string }) => i.kind === "finding_reported"));
	const since = await call(server.port, `/api/runs/${runId}/activity?since=${page.cursor}`, { headers: auth() });
	assert.deepEqual(JSON.parse(since.body).items, []);
	assert.equal((await call(server.port, `/api/runs/${runId}/activity?since=1;2`, { headers: auth() })).status, 400);
	assert.equal((await call(server.port, `/api/runs/99999/overview`, { headers: auth() })).status, 404);
});

test("the server's connection cannot write", { skip }, () => {
	const db = (server as unknown as { database(): import("../src/core/db.ts").Db }).database();
	assert.throws(() => db.exec("DELETE FROM runs"), /readonly|read-only/i);
});

test("the stream says hello, then tells of every change", { skip }, async () => {
	const ctl = new AbortController();
	const res = await fetch(`http://127.0.0.1:${server.port}/api/events`, { headers: auth(), signal: ctl.signal });
	assert.equal(res.status, 200);
	const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
	let text = "";
	const until = async (re: RegExp) => {
		const deadline = Date.now() + 3000;
		while (!re.test(text) && Date.now() < deadline) text += (await reader.read()).value ?? "";
		return re.test(text);
	};
	assert.ok(await until(/event: hello/));
	const { intentId } = { intentId: (t.db.prepare("SELECT id FROM nodes WHERE kind = 'intent' LIMIT 1").get() as { id: number }).id };
	reportFinding(t.db, intentId, finding("Invoices of other customers can be downloaded"));
	assert.ok(await until(/event: change/), "a write by another connection is noticed");
	ctl.abort();
});

test("a second pi session of the directory finds the server and does not start another", { skip }, async () => {
	assert.equal(await servedElsewhere(t.dir), undefined, "this process's own server is not elsewhere");
	const rec = readWebRecord(t.dir)!;
	writeFileSync(webRecordPath(t.dir), JSON.stringify({ ...rec, pid: process.ppid }));
	assert.equal((await servedElsewhere(t.dir))?.port, server.port, "a live process whose port answers with the same instance");
	writeFileSync(webRecordPath(t.dir), JSON.stringify({ ...rec, pid: 999_999_999 }));
	assert.equal(await servedElsewhere(t.dir), undefined, "a dead process's record is stale");
	assert.equal(existsSync(webRecordPath(t.dir)), false, "and removed");
	writeFileSync(webRecordPath(t.dir), JSON.stringify(rec));
});

test("each directory has its own port, the same every time", () => {
	const p = preferredPort("/tmp/project-a");
	assert.equal(preferredPort("/tmp/project-a"), p);
	assert.ok(p >= PORT_BASE && p < PORT_BASE + PORT_SPAN);
	assert.equal(candidatePorts("/tmp/project-a").length, 20);
	assert.deepEqual(candidatePorts("/tmp/project-a", 50000), [50000]);
});

test("the sandbox never reaches the web UI, whatever the rules allow", { skip }, async () => {
	const port = server.port;
	const none = async () => [] as string[];
	for (const host of ["127.0.0.1", "localhost", "LOCALHOST.", "127.0.0.2", "[::1]", "::ffff:127.0.0.1", "0.0.0.0", "0x7f000001", "2130706433", "127.1", "app.localhost"])
		assert.equal(await webUiRefusal(t.dir, host, port, none), WEB_UI_REFUSAL, host);
	assert.equal(await webUiRefusal(t.dir, "127.0.0.1", port + 1, none), undefined, "another port");
	assert.equal(await webUiRefusal(t.dir, "example.com", port, async () => ["93.184.215.14"]), undefined);
	assert.equal(await webUiRefusal(t.dir, "rebind.test", port, async () => ["127.0.0.1"]), WEB_UI_REFUSAL, "a name that resolves to loopback");
	assert.equal(reachesThisMachine("10.0.0.1"), false);
});

test("pi quitting stops the server; a replaced session keeps it for the same directory", { skip }, async () => {
	const t2 = tempDb();
	try {
		const started = await startWeb({ cwd: t2.dir, dbPath: t2.path });
		assert.equal(started.kind, "started");
		const s = currentWebServer(t2.dir)!;
		await onSessionShutdown("reload");
		assert.ok(s.running, "kept across /reload");
		await keepFor(t2.dir);
		assert.ok(s.running, "same directory");
		assert.equal((await startWeb({ cwd: t2.dir, dbPath: t2.path })).kind, "running");
		await keepFor(t.dir);
		assert.equal(s.running, false, "another directory stops it");
		await startWeb({ cwd: t2.dir, dbPath: t2.path });
		const s2 = currentWebServer(t2.dir)!;
		await onSessionShutdown("quit");
		assert.equal(s2.running, false);
		assert.equal(existsSync(webRecordPath(t2.dir)), false, "the record goes with it");
	} finally {
		t2.cleanup();
	}
});

test("stopping says goodbye to open pages and removes the record", { skip }, async () => {
	const t3 = tempDb();
	const s = new WebServer({ cwd: t3.dir, dbPath: t3.path, assetsDir: WEB_ASSETS, version: "test" });
	try {
		await s.start();
		const code = s.issueCode();
		const tok = JSON.parse((await call(s.port, "/api/session", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code }) })).body).token as string;
		const meta = JSON.parse((await call(s.port, "/api/meta", { headers: { authorization: `Bearer ${tok}` } })).body);
		assert.equal(meta.has_records, true, "tempDb created the database");
		const res = await fetch(`http://127.0.0.1:${s.port}/api/events`, { headers: { authorization: `Bearer ${tok}` } });
		const text = res.text();
		await s.stop("pi has quit");
		assert.match(await text, /event: bye\ndata: \{"reason":"pi has quit"\}/);
		assert.equal(existsSync(webRecordPath(t3.dir)), false);
		await s.stop();
	} finally {
		t3.cleanup();
	}
});

test("the enforcer refuses the web UI port even where the policy allows loopback, and records it", { skip }, async () => {
	const { PolicyEnforcer } = await import("../src/policy/enforcer.ts");
	const { approvePolicy } = await import("./helpers.ts");
	const { listBlocks } = await import("../src/core/policy-store.ts");
	approvePolicy(t.db, runId, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: "1-65535" }]);
	const e = new PolicyEnforcer({ db: () => t.db, runId: () => runId, actor: "planner", cwd: t.dir, protectedPaths: [], resolve: async () => [] });
	assert.equal((await e.judge("127.0.0.1", server.port)).allowed, false);
	assert.equal((await e.judge("127.0.0.1", server.port + 1)).allowed, true, "the rest of loopback follows the rules");
	assert.equal((await e.judgeRequest({ host: "localhost", port: server.port, method: "GET", target: "/api/meta" })).allowed, false);
	assert.equal((await e.judgeTunnel("127.0.0.1", server.port, Buffer.from("SSH-2.0-x"))).allowed, false);
	assert.ok(listBlocks(t.db, runId).some((b) => String(b.reason).includes("web UI")), "recorded like other refusals");
});

test("the web UI's record cannot be changed from the sandbox or with pi's file tools while it exists", { skip }, async () => {
	const { PolicyEnforcer } = await import("../src/policy/enforcer.ts");
	const e = new PolicyEnforcer({ db: () => t.db, runId: () => runId, actor: "worker", cwd: t.dir, protectedPaths: [t.path], resolve: async () => [] });
	const web = (fs: { denyWrite: string[] }) => fs.denyWrite.some((p) => p.endsWith("/.pi-security/web.json"));
	assert.ok(web(e.sandboxFs()));
	assert.match(e.checkRecordWrite(".pi-security/web.json") ?? "", /record file/);
	const t4 = tempDb();
	try {
		const none = new PolicyEnforcer({ db: () => t4.db, runId: () => undefined, actor: "worker", cwd: t4.dir, protectedPaths: [t4.path] });
		assert.ok(!web(none.sandboxFs()), "an absent record is left out (no stand-in file on Linux)");
	} finally {
		t4.cleanup();
	}
});
