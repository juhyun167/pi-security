// The web UI server (docs/web-ui/ARCHITECTURE.md): hosts, headers, files, API, changes, instances,
// and the sandbox's refusal of its port.
import assert from "node:assert/strict";
import { seqOf } from "../src/core/refs.ts";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { askTitle, askView, createAsk, getAsk } from "../src/core/asks.ts";
import { reportFinding } from "../src/core/store.ts";
import { reachesThisMachine, WEB_UI_REFUSAL, webUiRefusal } from "../src/web/guard.ts";
import { currentWebServer, keepFor, onSessionShutdown, startWeb, WEB_ASSETS } from "../src/web/host.ts";
import { accessLinks, candidatePorts, linksText, machineAddresses, networkAddresses, PORT_BASE, PORT_SPAN, preferredPort, readWebRecord, servedElsewhere, webRecordPath, webUiPort } from "../src/web/instance.ts";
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
});

after(async () => {
	if (!built) return;
	await server.stop();
	t.cleanup();
});

test("the server listens on 0.0.0.0 and records its port", { skip }, () => {
	assert.equal((server as unknown as { server: { address(): { address: string } } }).server.address().address, "0.0.0.0");
	const rec = readWebRecord(t.dir)!;
	assert.equal(rec.port, server.port);
	assert.equal(rec.pid, process.pid);
	assert.equal(rec.instance, server.instance);
	assert.deepEqual(Object.keys(rec).sort(), ["instance", "pid", "port", "started_at"], "the record holds no secret");
	assert.equal(webUiPort(t.dir), server.port);
});

test("no key is needed: the address is all a page needs, on this machine and from other hosts", { skip }, async () => {
	const links = server.accessLinks();
	assert.equal(links.local, `http://127.0.0.1:${server.port}/`);
	assert.deepEqual(links.network, networkAddresses().map((a) => `http://${a}:${server.port}/`));
	assert.deepEqual(accessLinks(server.port), links);
	assert.equal(linksText({ local: "L", network: ["N"] }), "L\nfrom another host: N");
	assert.equal((await call(server.port, "/api/meta")).status, 200);
	assert.equal((await call(server.port, "/api/events", { method: "HEAD" })).status, 405, "the API is read-only");
	assert.equal((await call(server.port, "/api/session", { method: "POST", body: "{}" })).status, 405, "one-time codes are gone");
	assert.ok(!existsSync(join(t.dir, ".pi-security", "web-key")), "no key file is written");
	// Each network address of this machine is served as the host, so other hosts can open it.
	for (const a of networkAddresses()) assert.equal((await call(server.port, "/api/ping", { host: `${a}:${server.port}` })).status, 200, a);
});

test("another Host or Origin is refused (DNS rebinding, other pages)", { skip }, async () => {
	assert.equal((await call(server.port, "/api/meta", { host: `localhost:${server.port}` })).status, 421, "a name, even one of this machine");
	assert.equal((await call(server.port, "/api/meta", { host: `203.0.113.7:${server.port}` })).status, 421, "an address of another machine");
	assert.equal((await call(server.port, "/api/meta", { host: `127.0.0.1:${server.port + 1}` })).status, 421, "another port");
	assert.equal((await call(server.port, "/", { host: `evil.test:${server.port}` })).status, 421);
	assert.equal((await call(server.port, "/api/meta", { headers: { origin: "http://127.0.0.1:8080" } })).status, 403);
	assert.equal((await call(server.port, "/api/meta", { headers: { origin: `http://127.0.0.1:${server.port}` } })).status, 200);
	assert.equal((await call(server.port, "/api/meta", { method: "POST" })).status, 405, "read-only");
});

test("a question open in pi is shown and answered once, from the page's own origin only", { skip }, async () => {
	const origin = `http://127.0.0.1:${server.port}`;
	const json = { "content-type": "application/json", origin };
	const spec = { title: "pi-security: rules", body: "Rules ...", question: "Approve this policy?", choices: ["Yes", "No"], feedback: { choice: 1, prompt: "What should change?" }, web: { title: "Approve policy version 1?", text: "", labels: ["Approve", "Reject"] } };
	const id = createAsk(t.db, askView(spec, runId));
	const other = createAsk(t.db, askView({ title: "Which?", body: "", choices: ["A", "B", "Other"], feedback: { choice: 2, prompt: "Your answer:", required: true } }, runId));
	// A question of a pi session that is gone is not offered.
	createAsk(t.db, askView(spec, runId), 2 ** 30);

	const shown = JSON.parse((await call(server.port, "/api/asks")).body).asks as Array<Record<string, any>>;
	assert.deepEqual(shown.map((a) => a.id), [id, other]);
	assert.deepEqual([shown[0]!.title, shown[0]!.state, shown[0]!.run_id, shown[0]!.primary, shown[0]!.stack], ["Approve policy version 1?", "pending", runId, 0, false]);
	assert.deepEqual(shown[0]!.choices, [{ label: "Approve" }, { label: "Reject" }]);
	assert.equal(shown[0]!.text, undefined, "the terminal's text is replaced where the page has its own parts");

	const post = (n: number, body: unknown, headers: Record<string, string> = json) => call(server.port, `/api/asks/${n}/answer`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
	assert.equal((await post(id, { choice: 0 }, { "content-type": "application/json" })).status, 403, "no Origin: not the page");
	assert.equal((await post(id, { choice: 0 }, { ...json, origin: "http://evil.test" })).status, 403, "another page");
	assert.equal((await post(id, { choice: 0 }, { origin, "content-type": "text/plain" })).status, 415, "a form of another site cannot send JSON");
	assert.equal((await post(id, "{", json)).status, 400);
	assert.equal((await post(id, { choice: 5 })).status, 400, "not one of the choices");
	assert.equal((await post(id, { choice: "0" })).status, 400);
	assert.equal((await post(999_999, { choice: 0 })).status, 404);
	assert.equal((await post(other, { choice: 2, feedback: "  " })).status, 400, "an answer that is text needs it");
	assert.equal(getAsk(t.db, id)!.state, "pending", "nothing refused was recorded");

	assert.equal((await post(id, { choice: 1, feedback: " keep rule 3 " })).status, 200);
	const a = getAsk(t.db, id)!;
	assert.deepEqual([a.state, a.via, a.answer], ["answered", "web", { choice: 1, label: "Reject", feedback: "keep rule 3" }]);
	assert.equal((await post(id, { choice: 0 })).status, 409, "answered once");
	const after = JSON.parse((await call(server.port, "/api/asks")).body).asks as Array<Record<string, any>>;
	assert.deepEqual(after.find((x) => x.id === id)!.answer, { label: "Reject" }, "what was typed is not sent back to pages");
	assert.equal((await post(other, { choice: 2, feedback: "neither" })).status, 200);
});

test("a pause is scheduled and removed from the page's own origin only", { skip }, async () => {
	const origin = `http://127.0.0.1:${server.port}`;
	const json = { "content-type": "application/json", origin };
	const post = (body: unknown, headers: Record<string, string> = json, id = runId) => call(server.port, `/api/runs/${id}/pause-schedule`, { method: "POST", headers, body: typeof body === "string" ? body : JSON.stringify(body) });
	assert.equal((await post({ minutes: 60 }, { "content-type": "application/json" })).status, 403, "no Origin: not the page");
	assert.equal((await post({ minutes: 60 }, { ...json, origin: "http://evil.test" })).status, 403, "another page");
	assert.equal((await post({ minutes: 60 }, { origin, "content-type": "text/plain" })).status, 415);
	assert.equal((await post("{", json)).status, 400);
	assert.equal((await post({ minutes: 0 })).status, 400);
	assert.equal((await post({ minutes: 60 }, json, runId + 99)).status, 404);
	const set = await post({ minutes: 270 });
	assert.equal(set.status, 200);
	const due = JSON.parse(set.body).pause_due_at as string;
	assert.equal(JSON.parse((await call(server.port, `/api/runs/${runId}/status`)).body).run.pause_due_at, due, "the page reads it back");
	assert.deepEqual(JSON.parse((await post({ minutes: null })).body), { ok: true, pause_due_at: null });
	assert.equal(JSON.parse((await call(server.port, `/api/runs/${runId}/status`)).body).run.pause_due_at, null);
});

test("every answer carries the security headers and none allows other origins", { skip }, async () => {
	for (const path of ["/", "/findings/3", "/api/ping", "/api/meta", "/nope.js", `/api/runs/${runId}/findings/${findingId}`]) {
		const r = await call(server.port, path);
		for (const [k, v] of Object.entries(SECURITY_HEADERS)) assert.equal(r.headers[k.toLowerCase()], v, `${path} ${k}`);
		assert.ok(!Object.keys(r.headers).some((k) => k.startsWith("access-control-")), path);
	}
	assert.match(SECURITY_HEADERS["Content-Security-Policy"]!, /default-src 'none'.*script-src 'self'.*require-trusted-types-for 'script'/);
	assert.equal((await call(server.port, "/api/meta")).headers["cache-control"], "no-store");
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
	const meta = JSON.parse((await call(server.port, "/api/meta")).body);
	assert.equal(meta.default_run, runId);
	assert.equal(meta.live_run, runId);
	const list = await call(server.port, `/api/runs/${runId}/findings`);
	const body = JSON.parse(list.body);
	assert.equal(body.severity.high, 1);
	assert.equal(body.findings[0].title, "<img src=x onerror=alert(1)> Order lookup has no owner check", "text is sent as it was recorded; the page puts it in as text");
	assert.deepEqual(Object.keys(body.findings[0]).sort(), ["affected", "category", "created_at", "cwe", "disputed_by", "from_intent", "id", "severity", "state", "title", "updated_at", "verification_method", "verification_status"]);
	const again = await call(server.port, `/api/runs/${runId}/findings`, { headers: { "if-none-match": String(list.headers.etag) } });
	assert.equal(again.status, 304);
	const detail = JSON.parse((await call(server.port, `/api/runs/${runId}/findings/${findingId}`)).body);
	assert.equal(detail.id, findingId);
	assert.equal(detail.evidence, "<script>alert(1)</script>");
	assert.equal(detail.verification.status, "confirmed");
	assert.equal((await call(server.port, `/api/runs/${runId}/findings/99999`)).status, 404);
	assert.equal((await call(server.port, `/api/runs/99999/findings/${findingId}`)).status, 404);
	assert.equal((await call(server.port, "/api/runs/99999/findings")).status, 404);
	const status = JSON.parse((await call(server.port, `/api/runs/${runId}/status`)).body);
	assert.equal(status.enforcement.policy_version, 1);
	assert.equal(status.counts.critical_high, 1);
});

test("the overview and its activity are served, with cursors checked", { skip }, async () => {
	const o = JSON.parse((await call(server.port, `/api/runs/${runId}/overview`)).body);
	assert.equal(o.run.id, runId);
	assert.equal(o.findings.severity.high, 1);
	const page = JSON.parse((await call(server.port, `/api/runs/${runId}/activity`)).body);
	assert.match(page.cursor, /^\d+\.\d+$/);
	assert.ok(page.items.some((i: { kind: string }) => i.kind === "finding_reported"));
	const since = await call(server.port, `/api/runs/${runId}/activity?since=${page.cursor}`);
	assert.deepEqual(JSON.parse(since.body).items, []);
	assert.equal((await call(server.port, `/api/runs/${runId}/activity?since=1;2`)).status, 400);
	assert.equal((await call(server.port, `/api/runs/99999/overview`)).status, 404);
});

test("the server's connection cannot write", { skip }, () => {
	const db = (server as unknown as { database(): import("../src/core/db.ts").Db }).database();
	assert.throws(() => db.exec("DELETE FROM runs"), /readonly|read-only/i);
});

test("the stream says hello, then tells of every change", { skip }, async () => {
	const ctl = new AbortController();
	const res = await fetch(`http://127.0.0.1:${server.port}/api/events`, { signal: ctl.signal });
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
	for (const a of machineAddresses()) assert.equal(reachesThisMachine(a), true, `${a}: the web UI listens on every address of this machine`);
	assert.equal(reachesThisMachine("203.0.113.7"), false);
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
		const meta = JSON.parse((await call(s.port, "/api/meta")).body);
		assert.equal(meta.has_records, true, "tempDb created the database");
		const res = await fetch(`http://127.0.0.1:${s.port}/api/events`);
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
	const web = (fs: { denyWrite: string[] }) => fs.denyWrite.some((p) => /[\\/]\.pi-security[\\/]web\.json$/.test(p));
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

test("a long question of a model becomes a title and a paragraph, not one long title", () => {
	assert.deepEqual(askTitle("Include the billing service?", "x"), { title: "Include the billing service?", text: "" });
	const long = `Abandon goal 2, or try the search through the browser? ${"Three intents traced every parameter. ".repeat(4).trim()}`;
	assert.deepEqual(askTitle(long, "x"), { title: "Abandon goal 2, or try the search through the browser?", lead: long.slice(55), text: "" });
	const flat = "a".repeat(200);
	assert.deepEqual(askTitle(flat, "The planner asks"), { title: "The planner asks", text: flat });
	assert.deepEqual(askTitle("Which one?\n- a\n- b", "The planner asks"), { title: "The planner asks", text: "Which one?\n- a\n- b" });
});
