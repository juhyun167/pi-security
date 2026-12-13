// Three aids for long reviews: a worker's wrap-up before its time limit, workers reading what other
// workers ran and saw, and the components a run has not examined yet.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { armWrapUp, readBinding } from "../src/child/worker-ext.ts";
import { loadConfig } from "../src/config.ts";
import { ActivityRecorder, excerpt, searchWorkerActivity } from "../src/core/activity.ts";
import type { Db } from "../src/core/db.ts";
import { renderOverviewText } from "../src/core/overview.ts";
import { addIntents, claimNextQueued, completeIntent, componentCoverage, finalizeIntent, listComponents, queueIntents, recordFacts, upsertComponents } from "../src/core/store.ts";
import { WRAP_UP_BASH_SECONDS, WrapUp, wrapUpSeconds } from "../src/core/wrap-up.ts";
import { invokeTool, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { workerPrompt, workerWrapUpMessage } from "../src/prompts.ts";
import { activeRun, tempDb } from "./helpers.ts";

// ── wrap-up ─────────────────────────────────────────────────────

test("the wrap-up window is the setting, at most half of the worker's time, and 0 turns it off", () => {
	assert.equal(wrapUpSeconds(30, 3), 180);
	assert.equal(wrapUpSeconds(5, 3), 150);
	assert.equal(wrapUpSeconds(30, 0), 0);

	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	try {
		assert.equal(loadConfig(dir, undefined).config.workerWrapUpMinutes, 3);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerWrapUpMinutes: 0 }));
		assert.equal(loadConfig(dir, undefined).config.workerWrapUpMinutes, 0);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerWrapUpMinutes: 31 }));
		assert.match(loadConfig(dir, undefined).warnings.join("\n"), /workerWrapUpMinutes must be an integer between 0 and 30/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}

	const base = { runId: 1, intentId: 2, db: "/d", artifactDir: "/a" };
	const read = (b: Record<string, unknown>) => readBinding(JSON.stringify({ "pi-security/1": { ...base, ...b } }))!;
	assert.deepEqual([read({ timeoutSeconds: 1800, wrapUpSeconds: 180 }).timeoutSeconds, read({ timeoutSeconds: 1800, wrapUpSeconds: 180 }).wrapUpSeconds], [1800, 180]);
	assert.equal(read({}).wrapUpSeconds, undefined, "a worker launched without the fields has no wrap-up");
});

test("before its time limit a worker's commands end in time, then it is told once and long tools are refused", () => {
	let now = 1_000_000;
	const w = new WrapUp({ timeoutSeconds: 1800, wrapUpSeconds: 180, marginSeconds: 15, now: () => now });
	const slow = (name: string) => name === "browser" || name.startsWith("ida_");
	assert.ok(w.enabled);
	// The worker's clock starts after its host's: with a margin the wrap-up is planned that much earlier.
	assert.equal(w.msUntilStart(), (1800 - 15 - 180) * 1000);
	assert.equal(w.active(), false);
	assert.equal(w.bashCap(300), 300, "far from the wrap-up a command keeps its limit");
	assert.equal(w.refusal("browser", slow), undefined);

	// A command started close to the wrap-up ends when it begins, so the worker can still be told.
	now += (1800 - 15 - 180 - 60) * 1000;
	assert.equal(w.bashCap(300), 60);
	now += 58_000;
	assert.equal(w.bashCap(300), 10, "never below ten seconds");

	now += 2_000;
	assert.equal(w.active(), true);
	assert.equal(w.msUntilStart(), 0);
	assert.equal(w.minutesLeft(), 3);
	assert.equal(w.bashCap(300), WRAP_UP_BASH_SECONDS);
	assert.equal(w.bashCap(20), 20);
	assert.match(w.refusal("ida_execute_python", slow)!, /ida_execute_python is no longer available: this worker is stopped in about 3 min\. Record what you have now/);
	assert.equal(w.refusal("record_facts", slow), undefined, "recording is never refused");
	assert.equal(w.refusal("read", slow), undefined);

	// Without a window, or with one as long as the time itself, nothing changes.
	for (const off of [new WrapUp({ timeoutSeconds: 1800, wrapUpSeconds: 0 }), new WrapUp({}), new WrapUp({ timeoutSeconds: 60, wrapUpSeconds: 60 })]) {
		assert.equal(off.enabled, false);
		assert.equal(off.active(), false);
		assert.equal(off.bashCap(300), 300);
		assert.equal(off.refusal("browser", slow), undefined);
	}
	// The host may begin it itself (its timer fired).
	const told = new WrapUp({ timeoutSeconds: 1800, wrapUpSeconds: 180 });
	told.begin();
	assert.equal(told.active(), true);

	const message = workerWrapUpMessage(3);
	assert.match(message, /^\[pi-security\] Your time limit stops this worker in about 3 min\./);
	for (const tool of ["record_facts", "report_finding", "complete_intent"]) assert.match(message, new RegExp(`\\b${tool}\\b`));
	assert.match(message, /otherwise exhausted.*every step that remains as a lead/s);
	assert.match(message, new RegExp(`a bash command ends after ${WRAP_UP_BASH_SECONDS} s`));
});

test("the worker is told when the wrap-up begins, once, and not when it has already finished", async () => {
	const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
	// A window that begins at once: the time limit less the margin is the window itself.
	const due = () => new WrapUp({ timeoutSeconds: 200, wrapUpSeconds: 185, marginSeconds: 15 });
	const sent: Array<{ text: string; options: unknown }> = [];
	const pi = { sendUserMessage: (text: unknown, options?: unknown) => void sent.push({ text: String(text), options }) };
	const told: number[] = [];

	const w = due();
	armWrapUp(pi as never, w, { finished: () => false, told: (m) => told.push(m) });
	await sleep(30);
	assert.equal(sent.length, 1);
	assert.match(sent[0]!.text, /^\[pi-security\] Your time limit stops this worker in about 3 min/);
	assert.deepEqual(sent[0]!.options, { deliverAs: "steer" }, "queued behind the tool call in progress");
	assert.deepEqual(told, [3]);
	assert.equal(w.active(), true);

	// The intent is complete: nothing is sent, but long tools stay refused.
	const done = due();
	armWrapUp(pi as never, done, { finished: () => true });
	await sleep(30);
	assert.equal(sent.length, 1);
	assert.equal(done.active(), true);

	// Cancelled when the worker ends first; never armed without a window.
	const ended = due();
	armWrapUp(pi as never, ended, { finished: () => false })();
	armWrapUp(pi as never, new WrapUp({ timeoutSeconds: 1800, wrapUpSeconds: 0 }), { finished: () => false });
	// A message that cannot be sent never disturbs the worker.
	armWrapUp({ sendUserMessage: () => { throw new Error("not streaming"); } } as never, due(), { finished: () => false });
	await sleep(30);
	assert.equal(sent.length, 1);
});

// ── what the other workers did ──────────────────────────────────

/** A second running intent of the run. */
function start(db: Db, runId: number, title: string, components: number[] = []): number {
	const { ids } = addIntents(db, runId, [{ title, objective: "o", done_when: "recorded", method: "behavioral_test", component_ids: components }]);
	queueIntents(db, runId, ids);
	return claimNextQueued(db, runId)!.id;
}

const tool = (name: string) => WORKER_TOOLS.find((t) => t.name === name)!;

test("a worker finds and reads what the other workers of its run ran and saw", () => {
	const t = tempDb();
	try {
		const { run, intentId: first } = activeRun(t.db, t.dir);
		const second = start(t.db, run.id, "Probe the export endpoint");
		const rec = (intentId: number) => new ActivityRecorder({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, level: "full" });
		const a = rec(first);
		a.toolStart("c1", "bash", { command: "curl -s http://localhost:8080/api/orders?sort=name%27" });
		a.toolEnd("c1", "bash", { content: [{ type: "text", text: 'HTTP/1.1 500\n{"error":"SQLITE_ERROR: unrecognized token near ORDER BY name\'"}' }] }, false, 120);
		a.toolStart("c2", "bash", { command: "curl -s -H 'Authorization: Bearer abcdefghijklmnop' http://localhost:8080/api/me" });
		a.toolEnd("c2", "bash", { content: [{ type: "text", text: '{"id":7,"role":"customer"}' }] }, false, 80);
		a.message({ role: "assistant", content: [{ type: "text", text: "The sort parameter reaches ORDER BY unescaped; the hidden parameter debug=1 prints the query." }] });
		const b = rec(second);
		b.toolStart("d1", "bash", { command: "curl -s http://localhost:8080/api/export?sort=id" });
		b.toolEnd("d1", "bash", { content: [{ type: "text", text: "id,total\n1,10" }] }, false, 60);

		const ctx: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId: second };
		const call = (name: string, args: unknown) => {
			const r = invokeTool(tool(name), ctx, args);
			assert.equal(r.isError, false, r.text);
			return JSON.parse(r.text);
		};
		// An observation nobody recorded as a fact is found by its text, in the call or in the output, in any case.
		const hit = call("search_worker_activity", { q: "sqlite_error" });
		assert.equal(hit.total, 1);
		assert.deepEqual([hit.hits[0].intent, hit.hits[0].tool, hit.hits[0].state], ["intent #1", "bash", "ok"]);
		assert.match(hit.hits[0].match, /SQLITE_ERROR: unrecognized token/);
		assert.match(hit.note, /leads, not evidence/);
		// What a worker said is searched too, and the worker's own steps are left out.
		assert.equal(call("search_worker_activity", { q: "debug=1" }).hits[0].intent, "intent #1");
		assert.equal(call("search_worker_activity", { q: "api/export" }).total, 0, "its own step");
		assert.equal(call("search_worker_activity", { q: "api/export", intent_id: 2 }).total, 1, "unless it names itself");
		// LIKE wildcards in the text are matched as written.
		assert.equal(call("search_worker_activity", { q: "%27" }).total, 1);
		assert.equal(call("search_worker_activity", { q: "o_d" }).total, 0);
		// Credentials are masked when the step is recorded, so they cannot be found or read.
		assert.equal(call("search_worker_activity", { q: "abcdefghijklmnop" }).total, 0);

		// Which workers left steps, one worker's steps in order, then a step in full.
		const index = call("get_worker_activity", {});
		assert.deepEqual(index.workers.map((w: { intent: string; steps: number; yours?: boolean }) => [w.intent, w.steps, !!w.yours]), [["intent #1", 3, false], ["intent #2", 1, true]]);
		const steps = call("get_worker_activity", { intent_id: 1 });
		assert.equal(steps.total_steps, 3);
		assert.deepEqual(steps.steps.map((s: { tool?: string; says?: string }) => s.tool ?? "says"), ["bash", "bash", "says"]);
		assert.equal(steps.steps[0].output, undefined, "a list carries no output");
		assert.match(steps.steps[1].call, /Authorization: \*\*\*/);
		const paged = call("get_worker_activity", { intent_id: 1, limit: 2 });
		assert.equal(paged.next_after_step, paged.steps[1].step);
		assert.equal(call("get_worker_activity", { intent_id: 1, after_step: paged.next_after_step }).steps.length, 1);
		const full = call("get_worker_activity", { intent_id: 1, step_ids: [steps.steps[0].step] });
		assert.match(full.steps[0].output, /SQLITE_ERROR/);
		assert.equal(full.steps[0].duration_ms, 120);
		assert.match(invokeTool(tool("get_worker_activity"), ctx, { step_ids: [1] }).text, /step_ids needs intent_id/);

		// Steps of another run are never found.
		assert.equal(searchWorkerActivity(t.db, run.id + 1, { q: "sqlite_error" }).total, 0);
		// Nothing recorded by others: said, with the setting that switches the record off.
		const lone: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId: first };
		t.db.prepare("DELETE FROM run_activity WHERE intent_id = ?").run(second);
		assert.match(JSON.parse(invokeTool(tool("search_worker_activity"), lone, { q: "anything" }).text).note, /No other worker of this run has left steps yet.*activityLog/);

		assert.match(workerPrompt(), /look with search_worker_activity/);
		assert.equal(excerpt(`${"a".repeat(400)} needle ${"b".repeat(400)}`, "NEEDLE").includes("needle"), true);
		assert.ok(excerpt(`${"a".repeat(400)} needle ${"b".repeat(400)}`, "needle").length <= 242);
	} finally {
		t.cleanup();
	}
});

// ── components a run has not examined ───────────────────────────

test("the components a run has not examined are counted, listed, and shown to the planner", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const { ids } = upsertComponents(t.db, run.id, "w", t.dir, [
			{ ref: "orders", kind: "web.endpoint", locator: "GET http://localhost:8080/api/orders" },
			{ ref: "export", kind: "web.endpoint", locator: "GET http://localhost:8080/api/export" },
			{ ref: "admin", kind: "web.endpoint", locator: "GET http://localhost:8080/api/admin" },
			{ ref: "login", kind: "web.endpoint", locator: "POST http://localhost:8080/api/login" },
			{ ref: "repo", kind: "code.repository", locator: t.dir },
		]);
		const names = (coverage: "untested" | "in_progress" | "examined") => listComponents(t.db, { runId: run.id, coverage, limit: 100 }).components.map((c) => c.name).sort();
		const endpoints = (coverage: "untested" | "in_progress" | "examined") => listComponents(t.db, { runId: run.id, coverage, kind: "web.endpoint" }).components.length;
		// Nothing is recorded yet: every component is untested, the origin above the endpoints included.
		const total = componentCoverage(t.db, run.id).total;
		assert.deepEqual(componentCoverage(t.db, run.id), { total, untested: total, in_progress: 0, examined: 0 });
		assert.equal(endpoints("untested"), 4);

		// A fact names one endpoint; an intent in progress targets another; a finished one a third.
		recordFacts(t.db, intentId, [{ title: "The order list filters by owner", evidence: "orders.js:10", confidence: "observed", component_ids: [ids.orders!] }]);
		start(t.db, run.id, "Probe the export endpoint", [ids.export!]);
		const done = start(t.db, run.id, "Review the admin route", [ids.admin!]);
		completeIntent(t.db, done, { outcome: "done", summary: "nothing found" });
		finalizeIntent(t.db, done, "done", {}, "system", "ok");
		assert.equal(endpoints("examined"), 2);
		assert.equal(endpoints("in_progress"), 1);
		assert.equal(endpoints("untested"), 1);
		assert.deepEqual(listComponents(t.db, { runId: run.id, coverage: "untested", kind: "web.endpoint" }).components.map((c) => c.id), [ids.login]);
		// The origin holds examined endpoints: it is not listed as untested, and the repository still is.
		assert.ok(!names("untested").some((n) => n === "http://localhost:8080"), names("untested").join(", "));
		const coverage = componentCoverage(t.db, run.id);
		assert.deepEqual([coverage.examined, coverage.in_progress], [2, 1]);
		assert.ok(coverage.untested >= 2 && coverage.untested < total - 3);

		// An intent that failed on a component leaves it untested.
		const failed = start(t.db, run.id, "Test the login", [ids.login!]);
		assert.equal(endpoints("untested"), 0);
		finalizeIntent(t.db, failed, "failed", {}, "system", "worker stopped");
		assert.equal(endpoints("untested"), 1);

		// The planner is told in every round, and the tool lists them with the counts.
		assert.match(renderOverviewText(t.db, run.id), new RegExp(`Components: ${total} in this run · examined 2 · in progress 1 · untested ${coverage.untested} \\(list_components with coverage "untested" lists them\\)`));
		const ctx: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId };
		const listed = JSON.parse(invokeTool(tool("list_components"), ctx, { coverage: "untested", kind: "web.endpoint" }).text);
		assert.deepEqual(listed.components.map((c: { id: number }) => c.id), [ids.login]);
		assert.deepEqual(listed.coverage, componentCoverage(t.db, run.id));
		assert.match(invokeTool(tool("list_components"), ctx, { coverage: "untested", all_runs: true }).text, /coverage is read per run/);
		assert.equal(JSON.parse(invokeTool(tool("list_components"), ctx, {}).text).coverage, undefined);

		assert.throws(() => listComponents(t.db, { runId: run.id, coverage: "all" as never }), /coverage must be one of untested, in_progress, examined/);
	} finally {
		t.cleanup();
	}
});

test("a run without components has no components line", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		assert.doesNotMatch(renderOverviewText(t.db, run.id), /Components:/);
	} finally {
		t.cleanup();
	}
});
