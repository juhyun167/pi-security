// The Overview's API (src/web/api.ts): the summary of a run and its Activity conversation with cursors.
import assert from "node:assert/strict";
import { test } from "node:test";
import { ACTIVITY_LIMITS, ActivityRecorder, insertActivity, LEGACY_SAY_LIMIT } from "../src/core/activity.ts";
import { addIntents, claimNextQueued, queueIntents, recordFacts, reportFinding, setRunStatus, upsertComponents } from "../src/core/store.ts";
import { answerRequest, cancelRequest, createRequest } from "../src/core/rounds.ts";
import { addPlannerUsage, messageModel, setLiveWorkerUsage, setSelectedModels, setWorkerUsage } from "../src/core/runs.ts";
import { activity, ApiError, overview, runStatus } from "../src/web/api.ts";
import { seqOf } from "../src/core/refs.ts";
import { activeRun, tempDb } from "./helpers.ts";

const finding = {
	title: "Order lookup has no owner check",
	severity: "high" as const,
	category: "idor",
	description: "d",
	impact: "i",
	evidence: "curl -s http://127.0.0.1:8080/api/orders/2",
	verification: { status: "confirmed" as const, method: "behavioral_observation" as const, summary: "s" },
	remediation: "r",
};

function setup() {
	const t = tempDb();
	const { run, intentId } = activeRun(t.db, t.dir);
	const { ids } = upsertComponents(
		t.db,
		run.id,
		`worker:${intentId}`,
		t.dir,
		[
			{ ref: "order", kind: "web.endpoint", locator: "GET http://127.0.0.1:8080/api/orders/{id}" },
			{ ref: "handler", kind: "code.function", locator: "src/orders.js#load" },
		],
		[{ from: "order", to: "handler", rel: "implemented_by" }],
	);
	const fid = reportFinding(t.db, intentId, { ...finding, affected_component_ids: [ids.order!] }).id;
	recordFacts(t.db, intentId, [{ title: "Order 2 is readable by B", evidence: "curl …", confidence: "observed", component_ids: [ids.order!] }]);
	const { ids: next } = addIntents(t.db, run.id, [{ title: "Check invoices", objective: "o", done_when: "d", method: "behavioral_test", component_ids: [ids.handler!] }]);
	queueIntents(t.db, run.id, next);
	claimNextQueued(t.db, run.id);
	// The API shows records by their numbers in the run (docs/DESIGN.md §33).
	const n = (id: number) => seqOf(t.db, id)!;
	return { t, run, intentId, ids, fid, second: next[0]!, n };
}

test("the overview carries the run's goals, intents, findings over time, and a component map", () => {
	const { t, run, intentId, ids, fid, second, n } = setup();
	try {
		const o = overview(t.db, run.id);
		assert.equal(o.goals.length, 2);
		assert.deepEqual(
			o.goals.map((g) => g.completion),
			["any", "any"],
		);
		assert.deepEqual(
			o.intents.map((i) => [i.id, i.state]),
			[
				[n(intentId), "running"],
				[n(second), "running"],
			],
		);
		assert.ok(o.intents.every((i) => i.started_at));
		assert.equal(o.facts.total, 1);
		assert.deepEqual(o.findings.times.map((f) => [f.id, f.severity, f.intent]), [[n(fid), "high", n(intentId)]]);
		assert.equal(o.findings.confirmed, 1);
		const byId = new Map(o.components.nodes.map((n) => [n.id, n]));
		const order = byId.get(ids.order!)!;
		assert.equal(order.severity, "high", "the worst finding against it");
		assert.equal(order.facts, 1);
		// The origin is the endpoint's parent; the relation is kept; a running intent's target is active.
		assert.equal(byId.get(order.parent_id!)!.kind, "web.origin");
		assert.deepEqual(o.components.edges, [{ src: ids.order, dst: ids.handler, rel: "implemented_by" }]);
		assert.equal(byId.get(ids.handler!)!.active, true);
		assert.equal(o.activity.recorded, false);
	} finally {
		t.cleanup();
	}
});

test("the run's status names the models of the planner's latest reply and of the workers running now", async () => {
	const { t, run, intentId, second } = setup();
	const u = { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, cost: 0.1, turns: 1 };
	try {
		assert.deepEqual(runStatus(t.db, run.id).models, { planner: null, front: null, workers: [], thinking: { planner: null, workers: [] } }, "nothing before the first reply");
		assert.equal(messageModel({ role: "assistant", provider: "anthropic", model: "claude-opus-4-5" }), "anthropic/claude-opus-4-5");
		assert.equal(messageModel({ role: "assistant", model: "local-model" }), "local-model");
		assert.equal(messageModel({ role: "user", provider: "anthropic", model: "x" }), undefined);
		addPlannerUsage(t.db, run.id, u, "anthropic/claude-opus-4-5");
		// A reply that does not say its model keeps the one recorded.
		addPlannerUsage(t.db, run.id, u);
		setLiveWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", u, "anthropic/claude-sonnet-4-5");
		setLiveWorkerUsage(t.db, run.id, second, "/s/b.jsonl", u, "openai/gpt-5");
		let m = runStatus(t.db, run.id).models;
		assert.equal(m.planner, "anthropic/claude-opus-4-5");
		assert.deepEqual([...m.workers].sort(), ["anthropic/claude-sonnet-4-5", "openai/gpt-5"]);
		// The planner changes its model: the latest reply counts.
		addPlannerUsage(t.db, run.id, u, "anthropic/claude-sonnet-4-5");
		// One worker ends without a model in its session file: the one it reported while running is kept.
		setWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", u);
		m = runStatus(t.db, run.id).models;
		assert.equal(m.planner, "anthropic/claude-sonnet-4-5");
		assert.deepEqual(m.workers, ["openai/gpt-5"], "only the worker still running");
		// No worker runs: the last one to reply is shown.
		setWorkerUsage(t.db, run.id, second, "/s/b.jsonl", u, "openai/gpt-5");
		assert.equal(runStatus(t.db, run.id).models.workers.length, 1);
		assert.equal((t.db.prepare("SELECT model FROM run_usage WHERE source = 'worker:/s/a.jsonl'").get() as { model: string }).model, "anthropic/claude-sonnet-4-5");
		// A model chosen after the latest reply is shown at once: the next reply comes from it.
		const later = () => new Promise((r) => setTimeout(r, 3));
		await later();
		assert.equal(setSelectedModels(t.db, run.id, { planner: "anthropic/claude-opus-5", worker: "claude-haiku-5" }), true);
		assert.equal(setSelectedModels(t.db, run.id, { planner: "anthropic/claude-opus-5", worker: "claude-haiku-5" }), false, "the same choice is not a change");
		m = runStatus(t.db, run.id).models;
		assert.deepEqual([m.planner, m.workers], ["anthropic/claude-opus-5", ["claude-haiku-5"]]);
		// Replies after the choice are what is shown again; a running worker always is.
		await later();
		addPlannerUsage(t.db, run.id, u, "anthropic/claude-opus-5:high");
		setLiveWorkerUsage(t.db, run.id, intentId, "/s/c.jsonl", u, "anthropic/claude-haiku-5");
		setSelectedModels(t.db, run.id, { planner: "anthropic/claude-opus-5", worker: "claude-haiku-5" });
		m = runStatus(t.db, run.id).models;
		assert.deepEqual([m.planner, m.workers], ["anthropic/claude-opus-5:high", ["anthropic/claude-haiku-5"]]);
		// An ended run shows what replied, not what was chosen for replies that never came.
		await later();
		setSelectedModels(t.db, run.id, { planner: "anthropic/claude-next" });
		assert.equal(runStatus(t.db, run.id).models.planner, "anthropic/claude-next");
		setRunStatus(t.db, run.id, "aborted", "user", "test");
		assert.equal(runStatus(t.db, run.id).models.planner, "anthropic/claude-opus-5:high");
	} finally {
		t.cleanup();
	}
});

test("the overview's usage: totals, where they went, and running workers counted live (or listed at zero before their first reply)", () => {
	const { t, run, intentId, second, n } = setup();
	try {
		let u = overview(t.db, run.id).usage;
		assert.equal(u.recorded, false);
		assert.deepEqual(
			u.shares.map((s) => [s.intent_id, s.live, s.cost]),
			[
				[n(intentId), true, 0],
				[n(second), true, 0],
			],
			"every running worker is listed, at zero",
		);
		addPlannerUsage(t.db, run.id, { input: 10, output: 10, cacheRead: 0, cacheWrite: 0, cost: 0.4, turns: 1 });
		setLiveWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", { input: 50, output: 5, cacheRead: 100, cacheWrite: 0, cost: 0.9, turns: 4 });
		u = overview(t.db, run.id).usage;
		assert.equal(u.live, 2);
		assert.equal(Math.round(u.total.cost * 10), 13);
		assert.deepEqual(
			u.shares.map((s) => [s.actor, s.intent_id, s.live, s.title]),
			[
				["worker", n(intentId), true, "Review tenant checks in org handlers"],
				["planner", null, false, null],
				["worker", n(second), true, "Check invoices"],
			],
		);
		assert.ok(u.updated_at);
		// The worker ends; its final record replaces the live count.
		setWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", { input: 60, output: 6, cacheRead: 100, cacheWrite: 0, cost: 1, turns: 5 });
		u = overview(t.db, run.id).usage;
		assert.equal(u.shares.find((s) => s.intent_id === n(intentId))!.live, false);
		assert.equal(Math.round(u.total.cost * 10), 14);
	} finally {
		t.cleanup();
	}
});

test("the activity merges tool calls, messages, and record events in time order, and pages with cursors", () => {
	const { t, run, intentId, n } = setup();
	try {
		const rec = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, level: "full" });
		rec.message({ role: "assistant", content: "Reading order 2 as B." });
		rec.toolStart("c1", "bash", { command: "curl -s http://127.0.0.1:8080/api/orders/2" });
		const first = activity(t.db, run.id, {});
		assert.equal(first.recorded, true);
		const keys = first.items.map((i) => i.key);
		assert.ok(keys.some((k) => k.startsWith("e")) && keys.some((k) => k.startsWith("a")), "events and activity together");
		assert.ok(first.items.every((x, i) => i === 0 || first.items[i - 1]!.at <= x.at), "in time order");
		assert.ok(!first.items.some((i) => i.kind === "intent_outcome"));
		const fact = first.items.find((i) => i.kind === "fact_recorded")!;
		assert.deepEqual([fact.actor, fact.intent_id], ["worker", n(intentId)], "a worker's event belongs to its intent");
		const call = first.items.find((i) => i.tool === "bash")!;
		assert.equal(call.state, "running");

		// The call ends: asking since the cursor returns it again, with the same key and its new state.
		rec.toolEnd("c1", "bash", { content: [{ type: "text", text: "{}" }] }, false, 300);
		const since = activity(t.db, run.id, { since: first.cursor });
		assert.deepEqual(
			since.items.map((i) => [i.key, i.state]),
			[[call.key, "ok"]],
		);
		assert.equal(activity(t.db, run.id, { since: since.cursor }).items.length, 0);

		// Older pages, before the first item shown.
		const all = activity(t.db, run.id, {});
		const third = all.items[2]!;
		const before = activity(t.db, run.id, { before: `${third.at}|${third.source === "event" ? "e" : "a"}|${third.id}` });
		assert.deepEqual(
			before.items.map((i) => i.key),
			all.items.slice(0, 2).map((i) => i.key),
		);
		assert.throws(() => activity(t.db, run.id, { since: "x" }), ApiError);
		assert.throws(() => activity(t.db, run.id, { before: "'; DROP TABLE runs" }), ApiError);
	} finally {
		t.cleanup();
	}
});

test("a record written before the activity table existed still gives a conversation from its events", () => {
	const { t, run } = setup();
	try {
		t.db.exec("DROP TABLE run_activity");
		const page = activity(t.db, run.id, {});
		assert.equal(page.recorded, false);
		assert.ok(page.items.length > 0);
		assert.equal(page.cursor.split(".")[0], "0");
		assert.equal(overview(t.db, run.id).activity.recorded, false);
	} finally {
		t.cleanup();
	}
});

test("the run's status lists the calls that wait for the user while they are open", () => {
	const { t, run, intentId, n } = setup();
	try {
		const planner = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "planner", level: "full" });
		const worker = new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, level: "full" });
		planner.toolStart("q", "ask_user_question", { questions: [{ question: "Test the payment endpoints?" }] });
		worker.toolStart("l", "request_user_login", { name: "alice", url: "http://127.0.0.1:8080/login", reason: "the admin pages need a real login" });
		worker.toolStart("b", "bash", { command: "sleep 5" });
		const waiting = runStatus(t.db, run.id).waiting;
		assert.deepEqual(
			waiting.map((w) => [w.tool, w.actor, w.intent_id, w.summary]),
			[
				["ask_user_question", "planner", null, "Test the payment endpoints?"],
				["request_user_login", "worker", n(intentId), "alice, http://127.0.0.1:8080/login, the admin pages need a real login"],
			],
		);
		planner.toolEnd("q", "ask_user_question", { content: [{ type: "text", text: "No" }] }, false, 9000);
		assert.deepEqual(runStatus(t.db, run.id).waiting.map((w) => w.tool), ["request_user_login"]);
		worker.close();
		assert.deepEqual(runStatus(t.db, run.id).waiting, [], "a call left open by an agent that ended waits for no one");
		// A planner round does not wait for its requests: its call has ended, the request itself waits for the user.
		planner.toolStart("d", "request_user_decision", { question: "Go on without the login?" });
		planner.toolEnd("d", "request_user_decision", { content: [{ type: "text", text: "pending" }] }, false, 5);
		const decision = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "Go on without the login?", body: "b" });
		const policy = createRequest(t.db, { runId: run.id, kind: "policy", askedBy: "planner", title: "policy version 2: reach the API", body: "b" });
		const login = createRequest(t.db, { runId: run.id, kind: "login", askedBy: "planner", title: 'login "alice" at https://app.test/login', body: "b" });
		createRequest(t.db, { runId: run.id, kind: "questions", askedBy: "front", title: "scope", body: "b" });
		assert.deepEqual(
			runStatus(t.db, run.id).waiting.map((w) => [w.id, w.tool, w.actor, w.summary]),
			[
				[-decision.id, "request_user_decision", "planner", "Go on without the login?"],
				[-policy.id, "request_policy_approval", "planner", "policy version 2: reach the API"],
				[-login.id, "request_user_login", "planner", 'login "alice" at https://app.test/login'],
			],
			"the front session's own question is an open call of its own, not listed twice",
		);
		answerRequest(t.db, decision.id, { choice: "Yes" }, "dialog");
		cancelRequest(t.db, policy.id, "closed");
		assert.deepEqual(runStatus(t.db, run.id).waiting.map((w) => w.id), [-login.id]);
		setRunStatus(t.db, run.id, "aborted", "user", "test");
		assert.deepEqual(runStatus(t.db, run.id).waiting, [], "nothing waits in a run that ended");
	} finally {
		t.cleanup();
	}
});

test("the overview sums findings for the reviewer: confidence, weakness types, the most severe, coverage, attention", () => {
	const { t, run, intentId, ids, fid, n } = setup();
	try {
		const likely = reportFinding(t.db, intentId, {
			...finding,
			title: "Invoices of other customers can be downloaded",
			cwe: "CWE-639",
			verification: { status: "likely", method: "behavioral_observation", summary: "s" },
			affected_component_ids: [ids.order!],
		}).id;
		const o = overview(t.db, run.id);
		assert.deepEqual(o.confidence.high, { confirmed: 1, likely: 1, disputed: 0 });
		assert.equal(o.weakness[0]!.category, "idor");
		assert.equal(o.weakness[0]!.family, "access-control");
		const cwe = o.weakness[0]!.cwes.find((c) => c.cwe === "CWE-639")!;
		assert.equal(cwe.name, "Authorization Bypass Through User-Controlled Key", "the name comes from the CWE catalog");
		assert.deepEqual(cwe.severities, ["high"]);
		assert.ok(o.weakness[0]!.cwes.some((c) => c.cwe === null), "a finding without a CWE is counted under its category");
		assert.deepEqual(o.top.map((f) => f.id).sort(), [n(fid), n(likely)].sort());
		assert.ok(o.attention.some((a) => a.finding === n(likely) && /likely, not confirmed/.test(a.text)), "an unconfirmed high finding needs a look");
		assert.ok(o.attention.every((x, i) => i === 0 || o.attention[i - 1]!.at >= x.at), "newest first");
		assert.equal(o.coverage.mapped, o.components.nodes.length);
		assert.ok(o.coverage.examined >= 1 && o.coverage.with_findings >= 1);
		const order = o.components.nodes.find((n) => n.id === ids.order)!;
		// The tree sums findings up its branches, so every component lists its own, worst first.
		for (const n of o.components.nodes) {
			assert.equal(n.findings[0]?.id ?? null, n.finding?.id ?? null);
			assert.equal(new Set(n.findings.map((f) => f.id)).size, n.findings.length, "a finding is listed once");
		}
		assert.equal(order.finding?.severity, "high");
		assert.equal(o.intents.find((i) => i.id === n(intentId))!.findings?.count, 2);
		const card = activity(t.db, run.id, {}).items.find((i) => i.kind === "finding_reported" && i.node_id === n(likely))!;
		assert.deepEqual([card.finding?.cwe, card.finding?.verification_status], ["CWE-639", "likely"], "a finding in the conversation carries what its card shows");
	} finally {
		t.cleanup();
	}
});

test("a message cut when it was recorded says so; a whole one, up to the raised limit, does not", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const said = (detail: string) => insertActivity(t.db, { run_id: run.id, intent_id: intentId, actor: "worker", kind: "say", summary: "", detail });
		said(`${"a".repeat(LEGACY_SAY_LIMIT - 1)}…`);
		said("b".repeat(LEGACY_SAY_LIMIT + 500));
		said("short…");
		const says = activity(t.db, run.id, {}).items.filter((i) => i.kind === "say");
		assert.deepEqual(
			says.map((i) => i.clipped ?? false),
			[true, false, false],
		);
		assert.equal(says[1]!.detail!.length, LEGACY_SAY_LIMIT + 500, "a message longer than the old limit is kept whole");
		assert.ok(ACTIVITY_LIMITS.say > LEGACY_SAY_LIMIT);
	} finally {
		t.cleanup();
	}
});
