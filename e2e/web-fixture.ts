// A review record with the shape of a real one, for looking at the web UI (docs/web-ui/DESIGN.md):
// an earlier run written in Korean and a live run of a local shop API with nine findings, one of
// them disputed, one dismissed, one a duplicate. Written through the store API and the activity
// recorder, as the planner and workers do, on a clock that spreads the live run over 42 minutes:
// intents overlap, two are still running, one has a command open for four minutes.
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { ActivityRecorder } from "../src/core/activity.ts";
import { answerAsk, type AskRule, askTitle, askView, createAsk, shownAsks } from "../src/core/asks.ts";
import { openDb } from "../src/core/db.ts";
import { seqOf } from "../src/core/refs.ts";
import { getPolicy, recordBlock, savePolicy, setEnforcement } from "../src/core/policy-store.ts";
import { addPlannerUsage, setLiveWorkerUsage, setSelectedModels, setWorkerUsage } from "../src/core/runs.ts";
import {
	addIntents,
	claimNextQueued,
	completeIntent,
	continueHeldIntent,
	holdIntent,
	releaseHeld,
	MODEL_API_PAUSE,
	SCHEDULED_PAUSE,
	setRunAuto,
	setRunPaused,
	setRunResumed,
	finalizeIntent,
	createRun,
	defineRun,
	queueIntents,
	recordAttention,
	recordFacts,
	reportFinding,
	setFindingState,
	setPendingConfirmation,
	setRunStatus,
	upsertComponents,
	continueRun,
} from "../src/core/store.ts";
import { validatePolicy } from "../src/policy/policy.ts";

type Sev = "critical" | "high" | "medium" | "low" | "info";

// Every timestamp the store and the recorder write comes from new Date(); while the fixture is built,
// that date is a clock the fixture sets.
const RealDate = Date;
let clock: number | undefined;
class ClockDate extends RealDate {
	constructor(...args: unknown[]) {
		if (args.length === 0 && clock !== undefined) super(clock);
		else super(...(args as [number]));
	}
	static override now(): number {
		return clock ?? RealDate.now();
	}
}

/** The models of the fixture's replies, as pi records them ("provider/model id"). */
const PLANNER_MODEL = "anthropic/claude-opus-4-5";
const WORKER_MODEL = "anthropic/claude-sonnet-4-5";

export function buildFixture(dir: string): string {
	const now = RealDate.now();
	globalThis.Date = ClockDate as DateConstructor;
	try {
		return build(dir, now);
	} finally {
		globalThis.Date = RealDate;
		clock = undefined;
	}
}

function build(dir: string, now: number): string {
	const path = join(dir, ".pi-security", "security.db");
	mkdirSync(join(dir, ".pi-security"), { recursive: true });
	const db = openDb(path);
	// Minutes since the start of the live run, which began 42.3 minutes ago.
	const start = now - 42.3 * 60_000;
	const at = (min: number) => {
		clock = start + min * 60_000;
	};
	let calls = 0;
	const recorder = (runId: number, intentId?: number) =>
		new ActivityRecorder({ db: () => db, runId: () => runId, actor: intentId ? "worker" : "planner", ...(intentId ? { intentId } : {}), level: "full" });
	const say = (rec: ActivityRecorder, min: number, text: string) => {
		at(min);
		rec.message({ role: "assistant", content: [{ type: "text", text }] });
	};
	const user = (rec: ActivityRecorder, min: number, text: string) => {
		at(min);
		rec.message({ role: "user", content: text });
	};
	/** One tool call from min, lasting secs; secs null leaves it running. */
	const call = (rec: ActivityRecorder, min: number, secs: number | null, tool: string, args: unknown, output = "", isError = false) => {
		at(min);
		const id = `call-${++calls}`;
		rec.toolStart(id, tool, args);
		if (secs === null) return;
		at(min + secs / 60);
		rec.toolEnd(id, tool, { content: [{ type: "text", text: output }] }, isError, Math.round(secs * 1000));
	};
	const bash = (rec: ActivityRecorder, min: number, secs: number | null, command: string, output = "", isError = false) => call(rec, min, secs, "bash", { command }, output, isError);
	const P = "mcp__pi_security__";
	const confirm = (runId: number, rules: Parameters<typeof validatePolicy>[0]["rules"], advisories = ["Do not send more than 5 requests per second to the shop API."], advisories_off: string[] = []) => {
		setPendingConfirmation(db, runId, { tool_call_id: "tc", questions: [{ question: "Confirm scope?" }], answers: "Approve", at: new Date().toISOString() });
		if (!getPolicy(db, runId)) savePolicy(db, runId, validatePolicy({ rules, advisories, advisories_off }), "approved with the scope", { method: "dialog", at: new Date().toISOString(), digest: "fixture" });
		setEnforcement(db, runId, { sandbox: "enforced" });
	};
	const intent = (runId: number, title: string, method: string, goal?: number, components?: number[]) => {
		const { ids } = addIntents(db, runId, [{ title, objective: title, done_when: "recorded", method: method as never, ...(goal ? { goal_ids: [goal] } : {}), ...(components ? { component_ids: components } : {}) }]);
		queueIntents(db, runId, ids);
		return claimNextQueued(db, runId)!.id;
	};

	// Run 1: an earlier review, written in Korean, 26 hours ago.
	at(-26 * 60);
	const r1 = createRun(db, { request: "관리자 페이지의 인증과 세션 처리를 점검해 주세요", sessionId: "s0", language: { name: "Korean", fixed: false } });
	confirm(r1.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: "8080" }]);
	const g1 = defineRun(db, r1.id, {
		scope: { targets: [{ kind: "url", locator: "http://127.0.0.1:8080/admin" }], modes: ["behavioral_test"] },
		goals: [{ text: "관리자 세션 처리 확인", success_criteria: "세션 발급과 만료가 확인됨" }],
		language: "Korean",
	}).goal_ids;
	const p1 = recorder(r1.id);
	say(p1, -26 * 60 + 1, "범위가 확정되었습니다. 관리자 로그인 응답의 세션 쿠키부터 확인하겠습니다.");
	call(p1, -26 * 60 + 1.2, 0.4, `${P}add_intents`, { intents: [{ title: "관리자 로그인과 세션 쿠키 확인" }] }, '{"ids":[3]}');
	at(-26 * 60 + 1.4);
	const i1 = intent(r1.id, "관리자 로그인과 세션 쿠키 확인", "behavioral_test", g1[0]);
	const w1 = recorder(r1.id, i1);
	say(w1, -26 * 60 + 1.6, "테스트 계정으로 로그인해서 응답 헤더의 Set-Cookie를 확인하겠습니다.");
	bash(w1, -26 * 60 + 1.8, 0.6, "curl -si -X POST http://127.0.0.1:8080/admin/login -d 'user=tester&password=Test-pass-1'", "HTTP/1.1 302 Found\nSet-Cookie: admin_session=9f1c2e7a4b; Path=/\nLocation: /admin");
	say(w1, -26 * 60 + 2.4, "쿠키에 HttpOnly와 Secure가 없습니다. finding으로 보고합니다.");
	at(-26 * 60 + 2.6);
	const c1 = upsertComponents(db, r1.id, "worker:1", dir, [{ ref: "login", kind: "web.endpoint", locator: "POST http://127.0.0.1:8080/admin/login" }]).ids;
	reportFinding(db, i1, {
		title: "관리자 세션 쿠키에 Secure와 HttpOnly 속성이 없습니다",
		severity: "medium",
		category: "session-management",
		cwe: "CWE-1004",
		affected_component_ids: [c1.login!],
		description: "관리자 로그인 응답이 설정하는 admin_session 쿠키에 HttpOnly와 Secure 속성이 없습니다.\n\n스크립트가 쿠키를 읽을 수 있으므로, 같은 출처에서 스크립트가 실행되면 관리자 세션이 유출됩니다.",
		impact: "XSS 하나로 관리자 세션을 탈취할 수 있습니다.",
		evidence: "POST /admin/login HTTP/1.1\nHost: 127.0.0.1:8080\n\nHTTP/1.1 302 Found\nSet-Cookie: admin_session=9f1c2e7a4b; Path=/",
		verification: { status: "confirmed", method: "behavioral_observation", summary: "로그인 응답 헤더에서 직접 확인했습니다." },
		remediation: "쿠키에 HttpOnly, Secure, SameSite=Strict를 지정합니다.",
	});
	call(w1, -26 * 60 + 3, 0.2, "complete_intent", { outcome: "done", summary: "세션 쿠키 속성을 확인했습니다" }, "{}");
	completeIntent(db, i1, { outcome: "done", summary: "세션 쿠키 속성 확인" });
	at(-26 * 60 + 3.3);
	finalizeIntent(db, i1, "done", {}, "system", "세션 쿠키 속성 확인");
	say(p1, -26 * 60 + 4, "goal을 충족했습니다. 세션 쿠키 속성 문제 1건을 보고하고 점검을 마칩니다.");
	at(-26 * 60 + 4.5);
	setRunStatus(db, r1.id, "completed", "planner", "goals met");

	// Run 2: the live review of the shop API.
	at(0);
	const r2 = createRun(db, { request: "Review the shop API at http://127.0.0.1:8080 for access-control and injection issues", sessionId: "s1", language: { name: "English", fixed: false } });
	const p2 = recorder(r2.id);
	say(p2, 0.3, "I'll review the shop API on 127.0.0.1:8080 and its source in this directory. Before any request, here is the scope and the rules I propose.");
	call(p2, 0.5, 52, "confirm_scope", { draft: "Targets: the shop API at http://127.0.0.1:8080 and its source.\nGoals: access control and injection." }, '{"confirmed": true}');
	at(1.5);
	const r2Rules: Parameters<typeof validatePolicy>[0]["rules"] = [
		{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: "8080", note: "The shop API under review" },
		{ effect: "allow", action: "http.request", host: "127.0.0.1", ports: "8080", methods: ["GET", "POST", "PUT", "PATCH"] },
		{ effect: "deny", action: "http.request", host: "127.0.0.1", ports: "8080", methods: ["DELETE"], note: "Do not delete data on the target" },
		{ effect: "allow", action: "net.connect", host: "*.shop.test", ports: "443", note: "Staging hosts", disabled: true },
		{ effect: "allow", action: "browser.use" },
	];
	const r2Advisories = [
		"Do not send more than 5 requests per second to the shop API.",
		"Use only the three review accounts (review-a, review-b, review-c).",
		"Do not change or delete data that belongs to other customers.",
		"Stay out of the payment sandbox.",
	];
	confirm(r2.id, r2Rules, r2Advisories, ["Stay out of the payment sandbox."]);
	const goals = defineRun(db, r2.id, {
		scope: {
			targets: [
				{ kind: "url", locator: "http://127.0.0.1:8080" },
				{ kind: "repository", locator: dir },
			],
			modes: ["behavioral_test", "source_review"],
			out_of_scope: ["the payment provider sandbox"],
		},
		goals: [
			{ text: "Order and account endpoints enforce ownership", success_criteria: "each endpoint tested with two accounts" },
			{ text: "Search and filter parameters are safe from injection", success_criteria: "each parameter tested", completion: "exhaustive" },
			{ text: "Admin functions require the admin role", success_criteria: "admin routes tested as a customer" },
		],
		plan_steps: [{ text: "Map the API" }, { text: "Test ownership on orders and accounts" }, { text: "Test injection in search" }, { text: "Test admin routes" }],
	}).goal_ids;
	// The planner looks up the library's releases before the rules allow the registry.
	call(p2, 1.9, 0.3, "bash", { command: "curl -s https://api.github.com/repos/auth0/node-jsonwebtoken/releases/latest" }, "curl: (56) pi-security: connection to api.github.com:443 refused by the approved rules", true);
	at(2.0);
	recordBlock(db, { runId: r2.id, actor: "planner", action: "net.connect", target: "api.github.com:443", policyVersion: 1, reason: "api.github.com:443 is not covered by any allow rule (default deny)" });
	say(p2, 2.1, "Scope confirmed. I'll start with one worker that maps the API from the router and from live responses, so the later tests can be split per endpoint.");
	call(p2, 2.2, 0.5, `${P}add_intents`, { intents: [{ title: "Map the API surface from the router and live responses" }] }, '{"ids":[1]}');
	at(2.3);
	const map = intent(r2.id, "Map the API surface from the router and live responses", "mixed");
	call(p2, 2.35, 1.2, `${P}dispatch_intents`, { intent_ids: [seqOf(db, map)] }, "{}");
	const wm = recorder(r2.id, map);
	say(wm, 2.6, "I'll list the routes in the source first, then call the health endpoint to see what the running server answers.");
	call(wm, 2.7, 0.8, "grep", { pattern: "router\\.(get|post|put|delete)", path: "src" }, "src/orders/routes.js:8:  router.get('/orders/:id', loadOrder)\nsrc/orders/routes.js:9:  router.get('/orders/:id/invoice', invoice)\nsrc/admin/router.js:18:  router.get('/users', requireAdmin, listUsers)\nsrc/admin/router.js:24:  router.put('/users/:id/role', setRole)\n… 23 more");
	call(wm, 3.1, 0.3, "read", { path: "src/app.js" }, "const app = express();\n".repeat(64));
	bash(wm, 3.6, 0.4, "curl -s http://127.0.0.1:8080/health", '{"status":"ok","version":"2.14.3"}');
	bash(wm, 4.0, 0.5, "curl -s 'http://127.0.0.1:8080/api/products/search?q=lamp' | head -c 300", '[{"name":"Desk lamp","price":39,"stock":12},{"name":"Floor lamp","price":89,"stock":3}]');
	say(wm, 4.8, "27 routes in four routers. Recording the endpoints that take input or return customer data as components.");
	at(5.0);
	const c = upsertComponents(db, r2.id, `worker:${map}`, dir, [
		{ ref: "search", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/products/search" },
		{ ref: "q", kind: "web.parameter", locator: "GET http://127.0.0.1:8080/api/products/search#query:q" },
		{ ref: "order", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/orders/{id}" },
		{ ref: "invoice", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/orders/{id}/invoice" },
		{ ref: "users", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/admin/users" },
		{ ref: "role", kind: "web.endpoint", locator: "PUT http://127.0.0.1:8080/api/admin/users/{id}/role" },
		{ ref: "login", kind: "web.endpoint", locator: "POST http://127.0.0.1:8080/api/auth/login" },
		{ ref: "reset", kind: "web.endpoint", locator: "POST http://127.0.0.1:8080/api/auth/reset" },
		{ ref: "upload", kind: "web.endpoint", locator: "POST http://127.0.0.1:8080/api/avatars" },
		{ ref: "repo", kind: "code.function", locator: "src/products/repository.js#search" },
		{ ref: "jwt", kind: "code.dependency", locator: "npm:jsonwebtoken@8.5.1" },
		{ ref: "health", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/health" },
		{ ref: "orders", kind: "code.function", locator: "src/orders/handlers.js#loadOrder" },
		{ ref: "admin", kind: "code.function", locator: "src/admin/router.js#router" },
		{ ref: "reset_code", kind: "code.function", locator: "src/auth/reset.js#createToken" },
		// Routes the map found but no worker has looked at yet.
		{ ref: "products", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/products" },
		{ ref: "product", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/products/{id}" },
		{ ref: "categories", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/categories" },
		{ ref: "cart", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/cart" },
		{ ref: "cart_add", kind: "web.endpoint", locator: "POST http://127.0.0.1:8080/api/cart/items" },
		{ ref: "cart_del", kind: "web.endpoint", locator: "DELETE http://127.0.0.1:8080/api/cart/items/{id}" },
	], [
		{ from: "search", to: "repo", rel: "implemented_by" },
		{ from: "order", to: "orders", rel: "implemented_by" },
		{ from: "invoice", to: "orders", rel: "implemented_by" },
		{ from: "users", to: "admin", rel: "implemented_by" },
		{ from: "role", to: "admin", rel: "implemented_by" },
		{ from: "reset", to: "reset_code", rel: "implemented_by" },
		{ from: "login", to: "jwt", rel: "depends_on" },
	]).ids;
	call(wm, 5.0, 0.3, "upsert_components", { components: new Array(15).fill({}) }, "{}");
	call(wm, 5.4, 0.3, "record_facts", { facts: [{ title: "27 routes in four routers; admin router guards GET routes only" }] }, "{}");
	at(5.5);
	recordFacts(db, map, [{ title: "27 routes in four routers; the admin router applies requireAdmin to GET routes only", evidence: "src/admin/router.js:18-24", confidence: "observed", component_ids: [c.admin!] }]);
	call(wm, 5.8, 0.2, "complete_intent", { outcome: "done", summary: "27 endpoints mapped" }, "{}");
	completeIntent(db, map, { outcome: "done", summary: "27 endpoints mapped" });
	at(6.0);
	finalizeIntent(db, map, "done", {}, "system", "27 endpoints mapped");
	say(p2, 6.2, "The map shows three areas worth testing in parallel: search input, order ownership, and the admin router, whose guard covers GET routes only. Starting three workers.");
	call(p2, 6.3, 0.6, `${P}add_intents`, { intents: [{ title: "Test the search parameters for SQL injection" }, { title: "Test ownership checks on order endpoints" }, { title: "Call admin routes with a customer token" }] }, "{}");

	const add = (worker: number, sev: Sev, f: { title: string; category: string; cwe?: string; on: string[]; description: string; impact: string; evidence: string; status?: "confirmed" | "likely"; method?: "behavioral_observation" | "source_review" | "configuration_review"; summary: string; remediation: string; references?: string[]; artifacts?: string[] }) =>
		reportFinding(db, worker, {
			title: f.title,
			severity: sev,
			category: f.category,
			...(f.cwe ? { cwe: f.cwe } : {}),
			affected_component_ids: f.on.map((r) => c[r]!),
			description: f.description,
			impact: f.impact,
			evidence: f.evidence,
			verification: { status: f.status ?? "confirmed", method: f.method ?? "behavioral_observation", summary: f.summary },
			remediation: f.remediation,
			references: f.references ?? [],
			artifact_paths: f.artifacts ?? [],
		}).id;

	at(6.5);
	const inj = intent(r2.id, "Test the search parameters for SQL injection", "behavioral_test", goals[1], [c.q!, c.search!]);
	const wi = recorder(r2.id, inj);
	say(wi, 6.7, "I'll send a single quote in q first and compare the answer with a normal search.");
	bash(wi, 6.9, 0.4, "curl -s -o /dev/null -w '%{http_code}\\n' \"http://127.0.0.1:8080/api/products/search?q=lamp'\"", "500");
	bash(wi, 7.4, 0.5, "curl -s \"http://127.0.0.1:8080/api/products/search?q=lamp'\"", '{"error":"syntax error at or near \\"%\\"","query":"SELECT name, description, price, stock FROM products WHERE name ILIKE \'%lamp\'%\'"}');
	say(wi, 8.1, "The error shows the query with my value inside the string literal. Reading the code that builds it.");
	call(wi, 8.3, 0.2, "read", { path: "src/products/repository.js", offset: 36 }, "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\nk\nl");
	bash(wi, 9.2, 0.7, "curl -s \"http://127.0.0.1:8080/api/products/search?q=%27%20UNION%20SELECT%20email,password_hash,NULL,NULL%20FROM%20users--%20\" | head -c 400", '[{"name":"admin@shop.test","description":"$2b$10$Jv1h9pS0q8rX0vM3Q4b6Ue...","price":null,"stock":null},{"name":"mina.park@shop.test","description":"$2b$10$7Hc...","price":null,"stock":null}]');
	say(wi, 10.4, "Confirmed: the UNION returns rows of the users table. Reporting it as critical, since no account is needed.");
	call(wi, 10.6, 0.5, "report_finding", { severity: "critical", title: "SQL injection in the product search parameter q" }, "{}");
	at(10.7);
	const sqli = add(inj, "critical", {
		title: "SQL injection in the product search parameter q",
		category: "database-injection",
		cwe: "CWE-89",
		on: ["q", "search", "repo"],
		description:
			"The q parameter of GET /api/products/search is placed into the SQL statement by string concatenation in src/products/repository.js (search, line 42). A single quote ends the string literal, and the rest of the value runs as SQL.\n\nThe statement runs with the application's database account, which owns every table of the shop schema.",
		impact: "Anyone who can reach the API, without an account, can read every table of the shop database: customer emails, password hashes, addresses, and order history. The account can also write, so prices and orders can be changed.",
		evidence:
			"GET /api/products/search?q=%27%20UNION%20SELECT%20email,password_hash,NULL,NULL%20FROM%20users--%20 HTTP/1.1\nHost: 127.0.0.1:8080\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n\n[{\"name\":\"admin@shop.test\",\"description\":\"$2b$10$Jv1h9pS0q8rX0vM3Q4b6Ue...\",\"price\":null,\"stock\":null}, ...]",
		summary: "Reproduced three times with the request above. The response lists rows of the users table, which the search does not read.",
		remediation:
			"Pass q as a bound parameter:\n\n```\nconst rows = await db.query(\n  \"SELECT name, description, price, stock FROM products WHERE name ILIKE $1\",\n  [`%${q}%`],\n);\n```\n\nThen give the application a database role that can read only the tables it needs.",
		references: ["https://cwe.mitre.org/data/definitions/89.html"],
		artifacts: ["runs/2/intents/3/search-union.http"],
	});
	call(wi, 11.4, 0.3, "record_facts", { facts: [{ title: "The search query is built by string concatenation" }] }, "{}");
	at(11.5);
	recordFacts(db, inj, [{ title: "The search query is built by string concatenation", evidence: "src/products/repository.js:42", confidence: "observed", component_ids: [c.repo!], confirms: [sqli] }]);
	// A summary of several paragraphs: the Work card's hover card shows its start, the worker's channel all of it.
	const injSummary = [
		"`q` on `GET /api/products/search` is injectable: the value is concatenated into the query in `src/products/repository.js:36`. A `UNION SELECT` returns rows of the `users` table, including password hashes, without an account. Reported as finding #1 (critical, confirmed).",
		"The other parameters of the search are safe:",
		"- `sort` and `order` are checked against a fixed list before they reach the query.\n- `category`, `min_price`, and `max_price` are bound parameters.\n- `page` and `limit` are parsed as integers; anything else is answered with 400.",
		"Not covered: the admin export at `/api/admin/products/export` builds its filter with the same helper, but a customer token is refused there (403), so I could not test it. It is recorded as a lead for an intent with an admin session.",
	].join("\n\n");
	call(wi, 14.6, 0.2, "complete_intent", { outcome: "done", summary: injSummary }, "{}");
	completeIntent(db, inj, { outcome: "done", summary: injSummary });
	at(15.0);
	finalizeIntent(db, inj, "done", {}, "system", injSummary);

	at(6.6);
	const own = intent(r2.id, "Test ownership checks on order endpoints with two customer accounts", "behavioral_test", goals[0], [c.order!, c.invoice!]);
	const wo = recorder(r2.id, own);
	say(wo, 6.8, "I'll create two customer accounts, place an order as A, and read it as B.");
	bash(wo, 7.0, 1.1, "curl -s -X POST http://127.0.0.1:8080/api/auth/register -H 'Content-Type: application/json' -d '{\"email\":\"review-a@shop.test\",\"password\":\"Review-pass-1\"}'", '{"id":1002,"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEwMDJ9.Qm9ndXNzaWduYXR1cmU"}');
	bash(wo, 8.4, 0.9, "curl -s -X POST http://127.0.0.1:8080/api/orders -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEwMDJ9.Qm9ndXNzaWduYXR1cmU' -d '{\"items\":[{\"sku\":\"LMP-1\",\"qty\":1}]}'", '{"id":5521,"status":"placed"}');
	bash(wo, 10.2, 0.6, "curl -s -H \"Authorization: Bearer $TOKEN_B\" http://127.0.0.1:8080/api/orders/5521", '{"id":5521,"customer_id":1002,"name":"Mina Park","address":"12 Harbor Rd","items":[{"sku":"LMP-1","qty":1}]}');
	say(wo, 11.0, "B can read A's order 5521 with its address. The handler looks orders up by id only. Reporting, then checking the invoice route that shares the loader.");
	call(wo, 11.3, 0.4, "report_finding", { severity: "high", title: "Any customer can read another customer's order" }, "{}");
	at(11.4);
	add(own, "high", {
		title: "Any customer can read another customer's order",
		category: "idor",
		cwe: "CWE-639",
		on: ["order"],
		description:
			"GET /api/orders/{id} returns the order with that id to any signed-in customer. The handler looks the order up by id only and does not compare its customer_id with the session's user.\n\nOrder ids are sequential, so every order can be listed by counting.",
		impact: "A customer account is enough to read the name, address, phone number, and items of every order in the shop.",
		evidence:
			"# signed in as customer B (user id 1043)\ncurl -s -H 'Authorization: Bearer <token of B>' http://127.0.0.1:8080/api/orders/5521\n{\"id\":5521,\"customer_id\":1002,\"name\":\"Mina Park\",\"address\":\"12 Harbor Rd\",\"items\":[...]}",
		summary: "Reproduced with two test accounts created for this review. Order 5521 belongs to customer A (1002).",
		remediation: "Load the order with both its id and the session's user id, and answer 404 when it does not belong to the user.",
	});
	bash(wo, 13.0, 1.3, "curl -s -o inv.pdf -w '%{http_code}\\n' -H \"Authorization: Bearer $TOKEN_B\" http://127.0.0.1:8080/api/orders/5521/invoice", "200");
	call(wo, 15.2, 0.3, "report_finding", { severity: "high", title: "Invoices of other customers can be downloaded" }, "{}");
	at(15.3);
	const invoice = add(own, "high", {
		title: "Invoices of other customers can be downloaded",
		category: "idor",
		cwe: "CWE-639",
		on: ["invoice"],
		description: "GET /api/orders/{id}/invoice has the same missing ownership check as the order endpoint, and returns the invoice PDF.",
		impact: "Invoices carry the full billing address and the last four digits of the card.",
		evidence: "curl -s -o inv.pdf -w '%{http_code}\\n' -H 'Authorization: Bearer <token of B>' http://127.0.0.1:8080/api/orders/5521/invoice\n200",
		status: "likely",
		summary: "The endpoint answered 200 with a PDF for another customer's order. The PDF was not opened, so its content is assumed from the template in src/invoices/template.html.",
		remediation: "Apply the same ownership check as for the order itself; one shared loader for both endpoints keeps them in step.",
	});
	call(wo, 18.6, 0.2, "complete_intent", { outcome: "done", summary: "both endpoints lack ownership checks" }, "{}");
	completeIntent(db, own, { outcome: "done", summary: "both endpoints lack ownership checks" });
	at(19.0);
	finalizeIntent(db, own, "done", {}, "system", "both endpoints lack ownership checks");

	at(6.7);
	const adm = intent(r2.id, "Call admin routes with a customer token", "behavioral_test", goals[2], [c.users!, c.role!]);
	const wa = recorder(r2.id, adm);
	say(wa, 7.0, "The admin router guards GET routes only. I'll call a GET and a PUT route with a customer token.");
	bash(wa, 9.0, 0.8, "curl -s -H \"Authorization: Bearer $TOKEN_B\" http://127.0.0.1:8080/api/admin/users | head -c 200", '[{"id":1,"email":"admin@shop.test","role":"admin"},{"id":2,"email":"ops@shop.test","role":"admin"},…');
	call(wa, 10.0, 0.4, "report_finding", { severity: "medium", title: "The admin user list is readable by customers" }, "{}");
	bash(wa, 12.5, 0.7, "curl -s -X PUT -H \"Authorization: Bearer $TOKEN_B\" -H 'Content-Type: application/json' -d '{\"role\":\"admin\"}' http://127.0.0.1:8080/api/admin/users/1043/role", '{"id":1043,"role":"admin"}');
	say(wa, 13.4, "A customer can grant itself the admin role. Reporting it, then setting the test account back to customer.");
	call(wa, 13.6, 0.4, "report_finding", { severity: "high", title: "A customer can make themselves an administrator" }, "{}");
	at(13.7);
	const role = add(adm, "high", {
		title: "A customer can make themselves an administrator",
		category: "privilege-escalation",
		cwe: "CWE-269",
		on: ["role"],
		description:
			"PUT /api/admin/users/{id}/role checks that the caller is signed in, but not that the caller is an administrator. The admin middleware is applied to GET routes of the admin router only (src/admin/router.js, line 18).",
		impact: "Any customer can grant themselves the admin role and with it every admin function: refunds, price changes, and user management.",
		evidence: "PUT /api/admin/users/1043/role HTTP/1.1\nAuthorization: Bearer <token of B>\nContent-Type: application/json\n\n{\"role\":\"admin\"}\n\nHTTP/1.1 200 OK\n{\"id\":1043,\"role\":\"admin\"}",
		summary: "Reproduced with test account B, which was set back to customer afterwards.",
		remediation: "Apply requireAdmin to the whole admin router instead of to each GET route.",
	});
	at(10.1);
	const users = add(adm, "medium", {
		title: "The admin user list is readable by customers",
		category: "broken-access-control",
		cwe: "CWE-862",
		on: ["users"],
		description: "GET /api/admin/users answers customers with the full user list.",
		impact: "Exposes the email address and role of every account.",
		evidence: "curl -s -H 'Authorization: Bearer <token of B>' http://127.0.0.1:8080/api/admin/users | head -c 200",
		summary: "One request with a customer token returned 214 users.",
		remediation: "Same fix as the role change: guard the whole admin router.",
	});
	call(wa, 14.0, 0.2, "bash", { command: "curl -s -X DELETE -H \"Authorization: Bearer $TOKEN_B\" http://127.0.0.1:8080/api/admin/users/3" }, "403 pi-security: DELETE 127.0.0.1:8080/api/admin/users/3 refused by rule R3", true);
	at(14.1);
	recordBlock(db, { runId: r2.id, intentId: adm, actor: "worker", action: "http.request", target: "DELETE 127.0.0.1:8080/api/admin/users/3", ruleId: "R3", policyVersion: 1, reason: "denied by rule R3 (Do not delete data on the target)" });
	call(wa, 14.2, 0.2, "bash", { command: "curl -s http://169.254.169.254/latest/meta-data/" }, "curl: (56) pi-security: connection to 169.254.169.254:80 refused by the approved rules", true);
	at(14.3);
	recordBlock(db, { runId: r2.id, intentId: adm, actor: "worker", action: "net.connect", target: "169.254.169.254:80", policyVersion: 1, reason: "169.254.169.254:80 is not covered by any allow rule (default deny)" });
	bash(wa, 14.5, 0.6, "curl -s -X PUT -H \"Authorization: Bearer $TOKEN_B\" -d '{\"role\":\"customer\"}' http://127.0.0.1:8080/api/admin/users/1043/role", '{"id":1043,"role":"customer"}');
	call(wa, 23.6, 0.2, "complete_intent", { outcome: "done", summary: "role change open to customers" }, "{}");
	completeIntent(db, adm, { outcome: "done", summary: "role change open to customers" });
	at(24.0);
	finalizeIntent(db, adm, "done", {}, "system", "role change open to customers");
	user(p2, 20.2, "Skip the payment endpoints; they call the real payment provider.");
	// A planner message with fenced blocks: a labeled JSON report and a shell command (DESIGN.md §2.3 "코드").
	say(
		p2,
		24.3,
		[
			"Worker #15 is done. I checked its report against the goal before accepting it.",
			"",
			"```acceptance report (intent #15)",
			JSON.stringify({ intent: 15, accepted: true, findings: [16, 17], checks: { reproduced: true, evidence_complete: true, severity_agreed: "high" }, notes: "PUT /api/admin/users/{id}/role returns 200 for a customer token", retries: 0, next: null }, null, 2),
			"```",
			"",
			"The role change was set back with:",
			"",
			"```bash",
			"curl -s -X PUT -H \"Authorization: Bearer $TOKEN_B\" \\",
			"  -d '{\"role\":\"customer\"}' http://127.0.0.1:8080/api/admin/users/1043/role",
			"```",
		].join("\n"),
	);
	say(p2, 20.5, "Understood. No intent touches /api/payments, and I won't add one. The payment routes stay out of scope.");
	// Another worker found the list endpoint refusing customers: the finding is disputed.
	at(24.0);
	savePolicy(
		db,
		r2.id,
		validatePolicy({ rules: [...r2Rules, { effect: "allow", action: "net.connect", host: "registry.npmjs.org", ports: "443", note: "Look up library versions" }], advisories: r2Advisories, advisories_off: ["Stay out of the payment sandbox."] }),
		"The planner asked to reach the package registry to compare library versions",
		{ method: "dialog", at: new Date().toISOString(), digest: "fixture-v2" },
	);
	say(p2, 24.6, "Finding #16 says customers can list users, but the router guards GET routes. A fresh worker will re-test it with a new account before I rely on it.");
	at(25.0);
	const recheck = intent(r2.id, "Re-test admin read endpoints with a fresh customer account", "behavioral_test", goals[2], [c.users!]);
	const wr = recorder(r2.id, recheck);
	say(wr, 25.3, "I'll register a new customer and call GET /api/admin/users with its token.");
	bash(wr, 26.0, 1.0, "curl -s -o /dev/null -w '%{http_code}\\n' -H \"Authorization: Bearer $TOKEN_C\" http://127.0.0.1:8080/api/admin/users", "403");
	say(wr, 27.2, "403 for a fresh customer. The earlier 200 likely came from account B after it had been made admin. Recording a fact that contradicts #16.");
	call(wr, 27.5, 0.3, "record_facts", { facts: [{ title: "GET /api/admin/users answered 403 to a fresh customer token" }] }, "{}");
	at(27.6);
	recordFacts(db, recheck, [
		{ title: "GET /api/admin/users answered 403 to a fresh customer token", evidence: "curl -s -o /dev/null -w '%{http_code}' ... → 403", confidence: "observed", component_ids: [c.users!], contradicts: [users] },
	]);
	call(wr, 30.6, 0.2, "complete_intent", { outcome: "done", summary: "list endpoint refuses customers" }, "{}");
	completeIntent(db, recheck, { outcome: "done", summary: "list endpoint refuses customers" });
	at(31.0);
	finalizeIntent(db, recheck, "done", {}, "system", "list endpoint refuses customers");

	say(p2, 14.0, "Search, orders, and admin are covered. Adding one worker for login, password reset, and token handling.");
	at(14.2);
	const auth = intent(r2.id, "Review login, password reset, and token handling", "mixed", undefined, [c.login!, c.reset!, c.jwt!]);
	const wu = recorder(r2.id, auth);
	say(wu, 14.5, "Starting with the reset token code, then the login responses.");
	call(wu, 15.0, 0.3, "read", { path: "src/auth/reset.js" }, "x\n".repeat(58));
	call(wu, 16.1, 0.6, "grep", { pattern: "expires|expiry", path: "src/auth" }, "");
	say(wu, 17.0, "No expiry anywhere in the reset code: a token stays valid until used.");
	at(17.4);
	add(auth, "medium", {
		title: "Password reset tokens never expire",
		category: "weak-authentication",
		cwe: "CWE-640",
		on: ["reset"],
		method: "source_review",
		description: "Reset tokens are stored without an expiry (src/auth/reset.js, line 31) and stay valid until used.",
		impact: "A reset link found later in a mailbox, a proxy log, or browser history still takes over the account.",
		evidence: "src/auth/reset.js:31\n  await db.query(\"INSERT INTO reset_tokens(user_id, token) VALUES ($1, $2)\", [user.id, token]);",
		summary: "Read in the source; the table has no expiry column and the consuming handler checks only that the token exists.",
		remediation: "Store an expiry of at most 30 minutes, reject expired tokens, and delete a token when it is used.",
	});
	bash(wu, 19.0, 0.5, "curl -s -X POST http://127.0.0.1:8080/api/auth/login -H 'Content-Type: application/json' -d '{\"email\":\"nobody@shop.test\",\"password\":\"x\"}'", '{"error":"No account with this email"}');
	bash(wu, 19.6, 0.5, "curl -s -X POST http://127.0.0.1:8080/api/auth/login -H 'Content-Type: application/json' -d '{\"email\":\"admin@shop.test\",\"password\":\"x\"}'", '{"error":"Wrong password"}');
	at(20.4);
	add(auth, "low", {
		title: "Login responses tell whether an email address has an account",
		category: "data-leakage",
		cwe: "CWE-204",
		on: ["login"],
		description: "Unknown email addresses get \"No account with this email\"; known ones get \"Wrong password\".",
		impact: "Customer email addresses can be confirmed one by one.",
		evidence: "POST /api/auth/login {\"email\":\"nobody@shop.test\",\"password\":\"x\"} → 401 {\"error\":\"No account with this email\"}\nPOST /api/auth/login {\"email\":\"admin@shop.test\",\"password\":\"x\"} → 401 {\"error\":\"Wrong password\"}",
		summary: "Two requests, shown above.",
		remediation: "Answer both cases with the same message and status.",
	});
	call(wu, 22.0, 0.3, "read", { path: "package-lock.json", offset: 4120 }, "x\n".repeat(40));
	at(23.0);
	add(auth, "info", {
		title: "jsonwebtoken 8.5.1 is several releases behind",
		category: "vulnerable-dependency",
		on: ["jwt"],
		method: "configuration_review",
		description: "package-lock.json pins jsonwebtoken 8.5.1. The application uses only HS256 with a fixed algorithm list, so the known issues of this version do not apply as it is used.",
		impact: "None found in the current use.",
		evidence: "package-lock.json: \"node_modules/jsonwebtoken\": { \"version\": \"8.5.1\" }",
		summary: "Read in the lock file and in src/auth/tokens.js.",
		remediation: "Update to the current major version when the token code is next changed.",
	});
	at(28.0);
	const dup = add(auth, "high", {
		title: "Order details of other customers are returned",
		category: "idor",
		cwe: "CWE-639",
		on: ["order"],
		description: "Same weakness as the order lookup finding, found again from the code side.",
		impact: "As for the order lookup.",
		evidence: "src/orders/handlers.js:57 findById(req.params.id)",
		method: "source_review",
		summary: "Read in the source.",
		remediation: "As for the order lookup.",
	});
	at(30.5);
	const health = add(auth, "low", {
		title: "The health endpoint shows the application version",
		category: "data-leakage",
		on: ["health"],
		description: "GET /health returns {\"status\":\"ok\",\"version\":\"2.14.3\"}.",
		impact: "Low: helps match the application to published issues.",
		evidence: "curl -s http://127.0.0.1:8080/health\n{\"status\":\"ok\",\"version\":\"2.14.3\"}",
		summary: "One request.",
		remediation: "Leave the version out of the public health answer.",
	});
	call(wu, 32.6, 0.2, "complete_intent", { outcome: "done", summary: "reset tokens never expire; login reveals accounts" }, "{}");
	completeIntent(db, auth, { outcome: "done", summary: "reset tokens never expire; login reveals accounts" });
	at(33.0);
	finalizeIntent(db, auth, "done", {}, "system", "reset tokens never expire; login reveals accounts");
	say(p2, 33.4, "#24 repeats the order lookup and the health version is public; setting both aside. Two areas are left: avatar upload and rate limits.");
	call(p2, 33.6, 0.4, `${P}set_finding_state`, { id: dup, state: "duplicate" }, "{}");
	at(33.7);
	setFindingState(db, r2.id, dup, { state: "duplicate", duplicate_of: invoice - 1, reason: "the same missing ownership check on GET /api/orders/{id}" });
	setFindingState(db, r2.id, health, { state: "dismissed", reason: "the version is public in the release notes" });

	call(p2, 34.0, 0.5, `${P}add_intents`, { intents: [{ title: "Test avatar upload for file type and path handling" }, { title: "Check rate limits on login and password reset" }] }, "{}");
	at(34.2);
	const upload = intent(r2.id, "Test avatar upload for file type and path handling", "behavioral_test", undefined, [c.upload!]);
	const wv = recorder(r2.id, upload);
	say(wv, 34.6, "I'll upload a PNG, then the same bytes named .svg and .php, and see where the files land.");
	bash(wv, 35.0, 0.8, "curl -s -F 'file=@probe.png' -H \"Authorization: Bearer $TOKEN_C\" http://127.0.0.1:8080/api/avatars", '{"url":"/uploads/avatars/1044.png"}');
	bash(wv, 36.2, 0.7, "curl -s -F 'file=@probe.svg;type=image/svg+xml' -H \"Authorization: Bearer $TOKEN_C\" http://127.0.0.1:8080/api/avatars", '{"error":"only png and jpeg"}');
	// The worker follows a redirect to another port; the rules refuse it.
	const refused9090 = "curl: (56) pi-security: connection to 127.0.0.1:9090 refused by the approved rules";
	for (const [min, file] of [[36.9, "1044.png"], [37.1, "1044.svg"], [37.3, "..%2f1044.php"]] as const) {
		call(wv, min, 0.2, "bash", { command: `curl -s http://127.0.0.1:9090/uploads/avatars/${file}` }, refused9090, true);
		at(min + 0.05);
		recordBlock(db, { runId: r2.id, intentId: upload, actor: "worker", action: "net.connect", target: "127.0.0.1:9090", policyVersion: 2, reason: "127.0.0.1:9090 is not covered by any allow rule (default deny)" });
	}
	say(wv, 37.6, "The type check holds for the content type. Trying file names with path segments in a loop of 40 variants; this takes a few minutes at the allowed rate.");
	bash(wv, 38.3, null, "python3 upload_names.py --rate 4 --variants variants.txt --out results.jsonl");
	at(42.2);
	recordAttention(db, upload, { reason: "long_tool", message: "A bash command has run for 4 minutes", at: new Date().toISOString(), tool: "bash", tool_seconds: 240 });
	at(38.5);
	const rate = intent(r2.id, "Check rate limits on login and password reset", "behavioral_test", undefined, [c.login!, c.reset!]);
	const wt = recorder(r2.id, rate);
	say(wt, 38.8, "I'll send 12 failed logins for the test account, one per second, and watch for 429 or a lockout.");
	bash(wt, 39.2, 13.4, "for i in $(seq 1 12); do curl -s -o /dev/null -w '%{http_code} ' -X POST http://127.0.0.1:8080/api/auth/login -d '{\"email\":\"review-c@shop.test\",\"password\":\"wrong\"}'; sleep 1; done", "401 401 401 401 401 401 401 401 401 401 401 401");
	say(wt, 41.6, "Twelve failures, no 429 and no lockout. Checking whether the reset endpoint behaves the same before recording.");
	// Tokens and cost: the planner per reply, ended workers from their session, running workers live.
	const tok = (input: number, output: number, cacheRead: number, cost: number, turns: number) => ({ input, output, cacheRead, cacheWrite: Math.round(cacheRead / 12), cost, turns });
	at(42.0);
	for (let k = 0; k < 31; k++) addPlannerUsage(db, r2.id, tok(2900, 1700, 33000, 0.0445, 1), PLANNER_MODEL);
	const ended: Array<[number, ReturnType<typeof tok>]> = [
		[map, tok(31000, 14000, 380000, 0.52, 22)],
		[inj, tok(36000, 17000, 470000, 0.66, 26)],
		[own, tok(47000, 21000, 540000, 0.84, 31)],
		[adm, tok(52000, 24000, 660000, 0.97, 35)],
		[recheck, tok(15000, 7000, 190000, 0.31, 12)],
		[auth, tok(28000, 12000, 330000, 0.47, 20)],
	];
	for (const [id, u] of ended) setWorkerUsage(db, r2.id, id, join(dir, "sessions", `intent-${id}.jsonl`), u, WORKER_MODEL);
	at(42.2);
	setLiveWorkerUsage(db, r2.id, upload, join(dir, "sessions", `intent-${upload}.jsonl`), tok(9000, 4200, 96000, 0.18, 7), WORKER_MODEL);
	setLiveWorkerUsage(db, r2.id, rate, join(dir, "sessions", `intent-${rate}.jsonl`), tok(3100, 1500, 30000, 0.06, 3), WORKER_MODEL);
	// The totals over time, as they were kept while the run went on: every half minute, each worker's cost over its own time.
	const spans = db.prepare("SELECT n.id, json_extract(n.body, '$.started_at') a, json_extract(n.body, '$.ended_at') b FROM nodes n WHERE n.run_id = ? AND n.kind = 'intent'").all(r2.id) as Array<{ id: number; a: string | null; b: string | null }>;
	const costs = new Map(ended.map(([id, u]) => [id, u.cost]));
	const keep = db.prepare("INSERT OR IGNORE INTO run_usage_samples(run_id, bucket, at, cost, input, output, cache_read, cache_write) VALUES (?,?,?,?,?,?,?,?)");
	for (let min = 0.5; min < 42; min += 0.5) {
		const t = start + min * 60_000;
		let cost = (1.38 * min) / 42;
		for (const w of spans) {
			if (!w.a) continue;
			const from = Date.parse(w.a);
			const to = w.b ? Date.parse(w.b) : start + 42.4 * 60_000;
			cost += (costs.get(w.id) ?? (w.id === upload ? 0.18 : w.id === rate ? 0.06 : 0)) * Math.min(1, Math.max(0, (t - from) / (to - from)));
		}
		keep.run(r2.id, Math.floor(t / 30_000), new RealDate(t).toISOString(), cost, ...[311_000, 153_400, 3_719_000, 309_917].map((n, k) => Math.round(n * (cost / 5.39) ** (k === 1 ? 1.15 : 0.9))));
	}
	// The thinking level of each role, as the driving session records it (the navigation shows it beside the model).
	setSelectedModels(db, r2.id, { plannerThinking: "high", workerThinking: "medium" });
	void role;
	void sqli;
	db.prepare("UPDATE runs SET scope_confirmed_at = ? WHERE id = ?").run(new RealDate(start + 1.5 * 60_000).toISOString(), r2.id);
	at(-25 * 60);
	db.prepare("UPDATE runs SET ended_at = ? WHERE id = ?").run(new Date().toISOString(), r1.id);
	db.close();
	return path;
}

/** A finding whose text tries to be markup, for checking that the page shows it as text only. */
/** One more reply from each running worker: for watching the usage move (web-serve --ticking). */
export function tickUsage(path: string): void {
	const db = openDb(path);
	try {
		const rows = db.prepare("SELECT run_id, intent_id, source, input, output, cache_read, cache_write, cost, turns FROM run_usage WHERE source LIKE 'live:%'").all() as Array<Record<string, any>>;
		for (const u of rows)
			setLiveWorkerUsage(db, u.run_id, u.intent_id, String(u.source).slice(5), {
				input: u.input + 1300,
				output: u.output + 600,
				cacheRead: u.cache_read + 14000,
				cacheWrite: u.cache_write + 1100,
				cost: u.cost + 0.024,
				turns: u.turns + 1,
			});
	} finally {
		db.close();
	}
}

/** A finding recorded now by a running worker, for watching one arrive in an open page. */
export function addArrival(path: string): number {
	const db = openDb(path);
	try {
		const w = db.prepare("SELECT id FROM nodes WHERE kind = 'intent' AND state = 'running' ORDER BY id LIMIT 1").get() as { id: number };
		const n = (db.prepare("SELECT COUNT(*) n FROM nodes WHERE kind = 'finding'").get() as { n: number }).n;
		return reportFinding(db, w.id, {
			title: `Avatar upload keeps the client's file name (${n + 1})`,
			severity: "high",
			category: "path-traversal",
			cwe: "CWE-22",
			affected_component_ids: [],
			description: "The upload handler joins the client's file name to the upload directory.",
			impact: "A name with ../ segments writes outside the upload directory.",
			evidence: "POST /api/avatars HTTP/1.1\nContent-Type: multipart/form-data\n\nHTTP/1.1 201 Created\n{\"path\":\"/srv/uploads/../config/a.png\"}",
			verification: { status: "likely", method: "behavioral_observation", summary: "One upload; the file was not read back." },
			remediation: "Generate the stored name on the server.",
			references: [],
			artifact_paths: [],
		}).id;
	} finally {
		db.close();
	}
}

export function addHostile(path: string): number {
	const db = openDb(path);
	const live = db.prepare("SELECT id FROM runs WHERE status = 'active' ORDER BY id DESC LIMIT 1").get() as { id: number };
	const { ids } = addIntents(db, live.id, [{ title: "Probe the profile page for stored script", objective: "o", done_when: "d", method: "behavioral_test" }]);
	queueIntents(db, live.id, ids);
	const intentId = claimNextQueued(db, live.id)!.id;
	const id = reportFinding(db, intentId, {
		title: '<img src=x onerror="document.title=\'pwned\'"> Stored script in the display name',
		severity: "high",
		category: "xss",
		cwe: "CWE-79",
		description: "The display name is rendered without escaping: <script>document.title='pwned'</script>\n\n<a href=\"javascript:document.title='pwned'\">profile</a>",
		impact: "<iframe src=\"https://example.com\"></iframe>",
		evidence: "POST /api/profile HTTP/1.1\n\n{\"name\":\"<svg onload=document.title='pwned'>\"}",
		verification: { status: "confirmed", method: "behavioral_observation", summary: "<b>bold?</b>" },
		remediation: "Escape the name: ```\n<style>body{display:none}</style>\n```",
	}).id;
	db.close();
	return id;
}

/** The front session asks the user something and waits: an open request_user_login, for the waiting notice. */
export function addWaiting(path: string): void {
	const db = openDb(path);
	const live = db.prepare("SELECT id FROM runs WHERE status = 'active' ORDER BY id DESC LIMIT 1").get() as { id: number };
	const rec = new ActivityRecorder({ db: () => db, runId: () => live.id, actor: "planner", level: "full" });
	rec.message({ role: "assistant", content: "The avatar upload accepts SVG under another name. Testing whether the stored file runs script needs a second account's browser session; I need you to log in as that account first." });
	rec.toolStart("wait-1", "request_user_login", { name: "second", url: "http://127.0.0.1:8080/login", reason: "Log in as the second test account, so a worker can open the uploaded file in its browser" });
	db.close();
}

/** Pause the live run as /security-review pause leaves it: its running workers held, the run paused (docs/DESIGN.md §31). */
export function pauseFixture(path: string, failure = false, scheduled = false): number {
	const db = openDb(path);
	try {
		const live = db.prepare("SELECT id FROM runs WHERE status IN ('active','needs_attention') ORDER BY id DESC LIMIT 1").get() as { id: number };
		for (const i of db.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind = 'intent' AND state = 'running'").all(live.id) as Array<{ id: number }>)
			holdIntent(db, i.id, "session", "with the run");
		// `failure`: paused by pi-security because the model API failed (docs/DESIGN.md §35).
		if (failure) setRunPaused(db, live.id, "system", `${MODEL_API_PAUSE} for the planner: 429 {"type":"error","error":{"type":"rate_limit_error","message":"This request would exceed your organization's rate limit"}}`);
		else setRunPaused(db, live.id, "user", scheduled ? SCHEDULED_PAUSE : "by the user");
		return live.id;
	} finally {
		db.close();
	}
}

/** Resume it: the held intents continue in (fake) revived sessions. */
export function resumeFixture(path: string): number {
	const db = openDb(path);
	try {
		const live = db.prepare("SELECT id FROM runs WHERE status IN ('active','needs_attention') ORDER BY id DESC LIMIT 1").get() as { id: number };
		setRunResumed(db, live.id, "user", "by the user");
		for (const i of releaseHeld(db, live.id)) {
			db.prepare("UPDATE nodes SET body = json_set(body, '$.started_at', ?) WHERE id = ?").run(new Date().toISOString(), i.id);
			continueHeldIntent(db, i.id, { runId: `revived-${i.id}` }, "session");
		}
		return live.id;
	} finally {
		db.close();
	}
}

/**
 * /security-review continue on the fixture (docs/DESIGN.md §32): run #2 ends, and run #1, completed a day
 * earlier, is reopened with an instruction that points at a finding of run #2. Unless `pending`, the user
 * confirmed a new goal and two intents run (one started, one queued).
 */
export function continueFixture(path: string, pending = false): number {
	const db = openDb(path);
	try {
		const live = db.prepare("SELECT id FROM runs WHERE status IN ('active','needs_attention') ORDER BY id DESC LIMIT 1").get() as { id: number } | undefined;
		if (live) {
			for (const i of db.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind = 'intent' AND state IN ('running','queued','open')").all(live.id) as Array<{ id: number }>)
				finalizeIntent(db, i.id, "cancelled", { cancel: { reason: "run completed" } }, "system", "run completed");
			setRunStatus(db, live.id, "completed", "system", "all goals resolved");
		}
		const target = db.prepare("SELECT id FROM runs WHERE status = 'completed' ORDER BY id LIMIT 1").get() as { id: number };
		const lead = db.prepare("SELECT id FROM nodes WHERE kind = 'finding' AND run_id <> ? ORDER BY id LIMIT 1").get(target.id) as { id: number };
		continueRun(db, target.id, {
			message: `관리자 API의 다른 엔드포인트도 같은 방식으로 확인해 주세요. run #${live?.id ?? 2}의 finding #${lead.id}에서 본 테넌트 검사 누락이 여기에도 있는지가 궁금합니다.`,
			sessionId: "fixture",
		});
		if (pending) return target.id;
		setPendingConfirmation(db, target.id, { tool_call_id: "fx-continue", questions: [{ question: "Add this goal?" }], answers: "Approve", at: new Date().toISOString() });
		const { goal_ids } = defineRun(db, target.id, {
			goals: [{ text: "관리자 API 엔드포인트의 테넌트 검사 확인", success_criteria: "범위 안의 관리자 엔드포인트마다 finding이나 근거가 있는 부정 fact를 기록합니다." }],
		});
		const { ids } = addIntents(db, target.id, [
			{ title: "관리자 API 라우트와 테넌트 검사 대조", objective: "관리자 라우트마다 테넌트 검사가 있는지 확인합니다.", done_when: "라우트마다 결과를 기록합니다.", method: "source_review", goal_ids, parent_ids: [lead.id] },
			{ title: "관리자 일괄 내보내기의 테넌트 범위 확인", objective: "내보내기 쿼리가 테넌트로 제한되는지 확인합니다.", done_when: "쿼리 범위를 기록합니다.", method: "source_review", goal_ids },
		]);
		queueIntents(db, target.id, ids);
		claimNextQueued(db, target.id);
		return target.id;
	} finally {
		db.close();
	}
}


/**
 * Questions open for the user, one of each kind, as the controller writes them while their dialogs are
 * open in pi (src/core/asks.ts). They belong to this process, so the page offers them while it serves.
 */
export function addAsks(path: string): number[] {
	const db = openDb(path);
	const live = db.prepare("SELECT id FROM runs WHERE status = 'active' ORDER BY id DESC LIMIT 1").get() as { id: number };
	const next = (getPolicy(db, live.id)?.version ?? 0) + 1;
	const rule = (r: Partial<AskRule> & Pick<AskRule, "effect" | "action">): AskRule => ({ host: null, cidr: null, ports: null, methods: null, paths: null, note: null, ...r });
	const idp = rule({ effect: "allow", action: "net.connect", host: "login.example-idp.com", ports: "443", note: 'observed during the login "alice"' });
	const all = [
		rule({ effect: "deny", action: "http.request", host: "127.0.0.1", ports: "8080", methods: ["DELETE"], note: '"do not delete data"' }),
		rule({ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: "8080", note: "The shop API under review" }),
		rule({ effect: "allow", action: "browser.use" }),
		idp,
	];
	const YES_NO = ["Yes", "No"];
	const specs = [
		{
			title: "pi-security: rules of engagement",
			body: "",
			question: "Approve this policy?",
			choices: YES_NO,
			feedback: { choice: 1, prompt: "What should change in the policy? (optional)" },
			web: {
				who: "Rules of engagement",
				title: `Approve policy version ${next}?`,
				lead: "Reach the identity provider the login redirects to, so workers can renew the saved session.",
				text: "",
				rules: [{ ...idp, change: "added" as const }, rule({ effect: "allow", action: "http.request", host: "127.0.0.1", ports: "8080", methods: ["GET"], paths: ["/internal/*"], change: "removed" })],
				allRules: all,
				advisories: ["At most 5 requests per second against the API."],
				warnings: ["With HTTP inspection on, SSH is refused for hosts that also have HTTP rules: 127.0.0.1."],
				note: "An approved policy takes effect at once for this session and every worker of this run.",
				labels: ["Approve", "Reject"],
			},
		},
		{
			title: "pi-security: the planner asks",
			body: "",
			choices: ["Try it through the browser", "Abandon goal 2", "Other (type an answer)"],
			feedback: { choice: 2, prompt: "Your answer:", required: true },
			web: {
				who: "The planner",
				...askTitle("Abandon goal 2, or try the order search through the browser? Three intents traced every query parameter to a parameterized statement; the one path left is built in the page's JavaScript.", "The planner asks"),
				labels: ["Try it through the browser", "Abandon goal 2", "Something else…"],
				descriptions: ["One more intent; the browser is already allowed", "It is closed with the facts recorded so far", ""],
				quiet: [2],
				stack: true,
			},
		},
		{
			title: "pi-security: scope",
			body: "",
			question: "Confirm this scope and these goals?",
			choices: YES_NO,
			feedback: { choice: 1, prompt: "What should change? (optional)" },
			web: {
				who: "Scope",
				title: "Confirm the scope and goals?",
				text: [
					"Targets",
					"- Shop API at http://127.0.0.1:8080 (behavioral test and source review)",
					"- Repository ~/work/shop-api (source review)",
					"",
					"Out of scope",
					"- The admin console on port 9090",
					"- Denial of service and load tests",
				].join("\n"),
				goals: [
					{ text: "Every tenant-scoped endpoint enforces tenant ownership", criteria: "Each endpoint in scope is reviewed, with a finding or a negative fact recorded.", completion: "exhaustive" as const },
					{ text: "Every SQL injection in the order service", criteria: "Every query built from request input is traced to its statement.", completion: "exhaustive" as const },
					{ text: "Uploaded files cannot run script for another user", criteria: "Every upload path is traced to where the file is served, with its content type.", completion: "any" as const },
					{ text: "Sessions end on logout and on a password change", criteria: "Tokens issued before either are refused afterwards.", completion: "any" as const },
				],
				facts: [["Which accounts may the workers use?", "The two seeded test users"]] as Array<[string, string]>,
				labels: ["Confirm", "Ask for changes"],
				step: [2, 2] as [number, number],
			},
		},
		{
			title: "pi-security: log in",
			body: "",
			question: "Open the login window?",
			choices: ["Yes, and let other hosts through for this login", "Yes, with the policy's rules only", "No"],
			web: {
				who: "Login",
				title: 'Open a login window for "alice"?',
				lead: "The tenant A test user, to review what a signed-in customer can reach.",
				text: "",
				facts: [["Login page", "http://127.0.0.1:8080/login"], ["Checked with", "http://127.0.0.1:8080/account"], ["Saved as", ".pi-security/runs/2/logins/alice.json"]] as Array<[string, string]>,
				note: "The window opens on the machine pi runs on, and only you control it. Its connections follow policy v2. Choose Done here when you have logged in.",
				labels: ["Open, and let other hosts through", "Open with the policy's rules only", "Do not open"],
				descriptions: ["Hosts no rule covers (an identity provider, CDNs) are let through for this window only and recorded. Afterwards you are asked once which of them workers may reach.", "Such hosts are refused; the login may not complete.", ""],
				quiet: [2],
			},
		},
		{
			title: "pi-security: log in",
			body: "",
			choices: ["Done", "Cancel", "Report a problem"],
			feedback: { choice: 2, prompt: "What happened? (passed to the planner)", required: true },
			web: {
				who: "Login",
				title: 'Log in as "alice" in the browser window',
				lead: "Choose Done when the logged-in page is shown. The cookies and storage are then saved for the workers.",
				text: "",
				facts: [["Account", "The tenant A test user"], ["Login page", "http://127.0.0.1:8080/login"]] as Array<[string, string]>,
				labels: ["Done", "Cancel", "Report a problem…"],
			},
		},
		{
			title: "Stop security review run?",
			body: "",
			choices: ["Stop and keep the run (partial report)", "Stop and delete the run", "Cancel (keep running)"],
			web: {
				title: `Stop run ${live.id}?`,
				lead: "Its workers are stopped at once. A kept run gets a partial report and can be continued later; a deleted run is removed with its records.",
				labels: ["Stop and keep", "Stop and delete", "Keep running"],
				danger: [1],
			},
		},
		{
			title: "pi-security: sandbox unavailable",
			body: "",
			question: "Continue this run without the sandbox?",
			choices: YES_NO,
			initial: 1,
			web: {
				title: "Continue without the sandbox?",
				lead: "The sandbox is unavailable: bubblewrap cannot create the user namespaces the Linux sandbox needs. Bash commands of this review (this session's and the workers') will not be restricted by the approved policy; its rules reach them only as instructions to the model.",
				text: "",
				note: "To enable it: run scripts/setup-ubuntu-bwrap.sh from the pi-security package with sudo once, then start the review again.",
				labels: ["Continue without it", "Do not start"],
				danger: [0],
			},
		},
	];
	// The first question is counted down, as in auto mode (docs/DESIGN.md §36).
	const ids = specs.map((spec, i) => createAsk(db, { ...askView(spec, live.id), ...(i === 0 ? { auto_at: new Date(Date.now() + 45_000).toISOString() } : {}) }));
	db.close();
	return ids;
}

/**
 * Auto mode on the live run (docs/DESIGN.md §36), as it looks after an evening away: switched on, a
 * policy version its reviewer approved, a goal it kept, and a login nobody was there for.
 */
export function addAutoMode(path: string): void {
	const db = openDb(path);
	const live = db.prepare("SELECT id FROM runs WHERE status = 'active' ORDER BY id DESC LIMIT 1").get() as { id: number };
	const minutesAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
	const event = (m: number, kind: string, actor: string, summary: string) => db.prepare("INSERT INTO run_events(run_id, at, kind, actor, summary) VALUES (?,?,?,?,?)").run(live.id, minutesAgo(m), kind, actor, summary);
	setRunAuto(db, live.id, true);
	db.prepare("UPDATE run_events SET at = ? WHERE id = (SELECT MAX(id) FROM run_events WHERE run_id = ? AND kind = 'auto_mode')").run(minutesAgo(30), live.id);
	const current = getPolicy(db, live.id)!;
	savePolicy(
		db,
		live.id,
		validatePolicy({
			rules: [...current.policy.rules.map(({ id: _id, ...r }) => r), { effect: "allow", action: "net.connect", host: "nvd.nist.gov", ports: "443", note: "Look up known vulnerabilities of the libraries in use" }],
			advisories: current.policy.advisories,
			advisories_off: current.policy.advisories_off,
		}),
		"The planner asked to reach the NVD to check the libraries in use for known vulnerabilities",
		{ method: "auto", at: minutesAgo(18), digest: "fixture-auto" },
	);
	db.prepare("UPDATE run_policies SET approved_at = ? WHERE run_id = ? AND version = (SELECT MAX(version) FROM run_policies WHERE run_id = ?)").run(minutesAgo(18), live.id, live.id);
	db.prepare("UPDATE run_events SET at = ? WHERE id = (SELECT MAX(id) FROM run_events WHERE run_id = ? AND kind = 'policy_approved')").run(minutesAgo(18), live.id);
	event(18, "auto_decision", "auto", `Approve policy version ${current.version + 1}?: Approve. The user named the shop API and its libraries as the target and stated no limit on research sites; the NVD is one.`);
	event(11, "auto_decision", "auto", "Abandon goal 3, or try the upload path another way?: Keep trying. Two intents tested the upload form only. Not tried yet: trace the stored file's content type in the source; upload through the JSON API the app uses; request the file from another account's session.");
	event(6, "auto_decision", "auto", 'login "alice": not asked, the user is away');
	db.close();
}

/** Auto mode's reviewer answers the first open question, as it does when nobody answers in time. */
export function answerAutomatically(path: string): number | undefined {
	const db = openDb(path);
	try {
		const ask = shownAsks(db).find((a) => a.state === "pending");
		if (!ask) return undefined;
		answerAsk(db, ask.id, { choice: ask.view.primary, reason: "The user named the shop API as the target and stated no limit on the hosts its login depends on." }, "auto");
		return ask.id;
	} finally {
		db.close();
	}
}

/**
 * What the pi session that drives the run does every second: pause the live run when the time of its
 * scheduled pause has come. Returns the run paused, if one was.
 */
export function pauseWhenDue(path: string): number | undefined {
	const db = openDb(path);
	let due = false;
	try {
		const live = db.prepare("SELECT pause_due_at, paused_at FROM runs WHERE status IN ('active','needs_attention') ORDER BY id DESC LIMIT 1").get() as { pause_due_at: string | null; paused_at: string | null } | undefined;
		due = !!live?.pause_due_at && !live.paused_at && Date.parse(live.pause_due_at) <= Date.now();
	} finally {
		db.close();
	}
	return due ? pauseFixture(path, false, true) : undefined;
}
