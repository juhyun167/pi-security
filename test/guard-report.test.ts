import assert from "node:assert/strict";
import { test } from "node:test";
import { renderCheckpoint, renderWakeChanges } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import { completeIntent, finalizeIntent, proveGoal, recordFacts, reportFinding, setRunStatus } from "../src/core/store.ts";
import { CLEARED_MARKER, guardContext, intendedTool, KEEP_RECENT_TOOL_RESULTS, WAKE_TYPE } from "../src/orchestrator/context-guard.ts";
import { activeRun, tempDb } from "./helpers.ts";

test("context guard: stale wakes, worker notices, and old tool results", () => {
	const wake = (n: number) => ({ role: "custom", customType: WAKE_TYPE, content: `full state ${n}`, details: { runId: 1, changes: `- change ${n}` } });
	const tool = (n: number) => ({ role: "toolResult", toolName: "read", content: [{ type: "text", text: `file ${n}` }] });
	const messages = [
		{ role: "user", content: "start" },
		wake(1),
		{ role: "custom", customType: "subagent-notify", content: "done", details: { runs: [{ agent: "security-worker", runId: "r1" }] } },
		{ role: "custom", customType: "subagent-notify", content: "other", details: { runs: [{ agent: "reviewer", runId: "r9" }] } },
		...Array.from({ length: KEEP_RECENT_TOOL_RESULTS + 2 }, (_, i) => tool(i)),
		wake(2),
	];
	const out = guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set() })!;
	assert.ok(out);
	assert.equal(out.filter((m) => m.customType === "subagent-notify").length, 1, "only the non-security notice remains");
	const wakes = out.filter((m) => m.customType === WAKE_TYPE);
	assert.match(wakes[0]!.content, /superseded[\s\S]*change 1/);
	assert.equal(wakes[1]!.content, "full state 2");
	const cleared = out.filter((m) => m.role === "toolResult" && m.content[0].text === CLEARED_MARKER);
	assert.equal(cleared.length, 2);
	assert.equal(guardContext(out, { hideWorkerNotifications: true, workerRunIds: new Set() }), undefined, "idempotent: no further change");
});

test("report, wake changes, and checkpoint render from the DB", () => {
	const t = tempDb();
	try {
		const { run, goalIds, intentId } = activeRun(t.db, t.dir);
		const f = recordFacts(t.db, intentId, [{ title: "Org handler lacks tenant check", evidence: "src/org.ts:42", confidence: "observed" }]);
		const finding = reportFinding(t.db, intentId, {
			title: "Missing tenant check",
			severity: "high",
			category: "broken-access-control",
			description: "Members of any org can be listed.",
			impact: "Cross-tenant data exposure.",
			evidence: "src/org.ts:42 query without org filter",
			verification: { status: "confirmed", method: "source_review", summary: "Traced request to query." },
			remediation: "Filter by the caller's org. Add a regression test.",
		});
		completeIntent(t.db, intentId, { outcome: "done", summary: "one finding", leads: [{ title: "check export endpoint", evidence: "src/export.ts:10 same query pattern" }] });
		finalizeIntent(t.db, intentId, "done", {}, "system", "ok");
		const changes = renderWakeChanges(t.db, [intentId], []);
		assert.match(changes, /fact #\d+, finding #\d+ \(high\)/);
		assert.match(changes, /L1\. check export endpoint · evidence: src\/export\.ts:10/);
		assert.match(changes, /parent_ids \["intent #\d+"\]/);
		proveGoal(t.db, run.id, goalIds[0]!, [finding.id, f.ids[0]!], "reviewed");
		const checkpoint = renderCheckpoint(t.db, run.id);
		assert.match(checkpoint, /Request \(verbatim\): Review the admin API/);
		assert.match(checkpoint, /success criteria: token issuance reviewed/);
		setRunStatus(t.db, run.id, "completed", "system", "all goals resolved");
		const en = renderReport(t.db, run.id, { runDir: t.dir, language: "en", version: "test" });
		for (const heading of ["# Security Review Report: Run #", "## 1. Executive summary", "### Findings at a glance", "## 2. Scope and method", "## 3. Findings", "## 4. Coverage", "### Open items", "## Appendix A"])
			assert.ok(en.includes(heading), `missing ${heading}`);
		assert.match(en, /\*\*1 High\*\*/);
		assert.match(en, /Finding #\d+ Missing tenant check: Filter by the caller's org\./);
		assert.match(en, /Lead from intent #\d+ not followed up: check export endpoint \(src\/export\.ts:10/);
		const ko = renderReport(t.db, run.id, { runDir: t.dir, language: "ko" });
		assert.match(ko, /## 1\. 요약/);
	} finally {
		t.cleanup();
	}
});

test("firstSentence skips abbreviations and code spans", async () => {
	const { firstSentence } = await import("../src/core/report.ts");
	assert.equal(firstSentence("Add an owner predicate to the query, e.g. `WHERE owner_id = ?`. Then add a test."), "Add an owner predicate to the query, e.g. `WHERE owner_id = ?`.");
	assert.equal(firstSentence("Use `a.b` here. Second."), "Use `a.b` here.");
	assert.equal(firstSentence("No period at all"), "No period at all");
});

test("outside planner mode only worker notices are hidden", () => {
	const messages = [
		{ role: "custom", customType: "subagent-notify", content: "x", details: { runs: [{ agent: "security-worker" }] } },
		...Array.from({ length: 8 }, (_, i) => ({ role: "toolResult", toolName: "read", content: [{ type: "text", text: `f${i}` }] })),
	];
	const out = guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), plannerMode: false })!;
	assert.equal(out.length, 8);
	assert.ok(out.every((m) => m.content[0].text !== CLEARED_MARKER), "tool results untouched outside planner mode");
});

// docs/DESIGN.md §22: a request must never end with an assistant message because a notice was dropped.
test("context guard keeps a worker notice when dropping it would leave nothing after an assistant reply", () => {
	const notice = (n: number) => ({ role: "custom", customType: "subagent-notify", content: `done ${n}`, details: { runs: [{ agent: "security-worker", runId: `r${n}` }] } });
	const user = { role: "user", content: "go" };
	const reply = (text: string) => ({ role: "assistant", content: [{ type: "text", text }], stopReason: "stop" });
	const call = { role: "assistant", content: [{ type: "toolCall", id: "c", name: "bash", arguments: {} }], stopReason: "toolUse" };
	const result = { role: "toolResult", toolCallId: "c", toolName: "write", content: [{ type: "text", text: "ok" }] };
	const system = { role: "system", content: "patch" };
	const guard = (messages: any[]) => guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), plannerMode: false }) ?? messages;
	const endsWithInput = (messages: any[]) => ["user", "custom", "toolResult"].includes(messages.filter((m) => m.role !== "system").at(-1)?.role);

	// After a tool result the notice is not needed.
	assert.deepEqual(guard([user, call, result, notice(1)]), [user, call, result]);
	// After a final reply, the last notice stays; earlier ones go.
	assert.deepEqual(guard([user, reply("a"), notice(1), notice(2)]), [user, reply("a"), notice(2)]);
	assert.deepEqual(guard([user, reply("a"), notice(1), system]), [user, reply("a"), notice(1), system]);
	// The same notice stays once the reply to it is in the history, so the history never changes shape.
	assert.deepEqual(guard([user, reply("a"), notice(1), reply("b")]), [user, reply("a"), notice(1), reply("b")]);
	// Another input next to it makes it unnecessary.
	assert.deepEqual(guard([user, reply("a"), notice(1), { role: "custom", customType: "pi-security:wake", content: "w" }]).length, 3);
	assert.deepEqual(guard([user, reply("a"), notice(1), user]), [user, reply("a"), user]);

	for (const history of [
		[user, reply("a"), notice(1)],
		[user, reply("a"), notice(1), notice(2), notice(3)],
		[user, call, result, notice(1)],
		[user, reply("a"), system, notice(1), system],
		[user, reply("a"), notice(1), reply("b"), notice(2)],
	])
		assert.ok(endsWithInput(guard(history)), JSON.stringify(history.map((m: any) => m.role)));
});

test("a call to a tool misnamed only by the prefix gets the declared name in its result", () => {
	const declared = new Set(["request_user_login", "dispatch_intents", "mcp__pi_security__add_intents", "bash"]);
	assert.equal(intendedTool("mcp__pi_security__request_user_login", declared), "request_user_login");
	assert.equal(intendedTool("add_intents", declared), "mcp__pi_security__add_intents");
	assert.equal(intendedTool("mcp__pi_security__bash_x", declared), undefined);
	assert.equal(intendedTool("dispatch_intents", declared), undefined, "a declared name is not misnamed");
	const notFound = (name: string) => ({ role: "toolResult", toolCallId: name, toolName: name, isError: true, content: [{ type: "text", text: `Tool ${name} not found` }] });
	const messages: any[] = [
		{ role: "user", content: "go" },
		{ role: "assistant", content: [] },
		notFound("mcp__pi_security__request_user_login"),
		notFound("add_intents"),
		notFound("no_such_tool"),
		{ role: "toolResult", toolName: "request_user_login", isError: true, content: [{ type: "text", text: "the user declined" }] },
	];
	const out = guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), plannerMode: true, declaredTools: declared })!;
	assert.match(out[2].content[1].text, /The tool is named request_user_login \(control tools have no prefix\); call request_user_login/);
	assert.match(out[3].content[1].text, /The tool is named mcp__pi_security__add_intents \(record tools have the prefix\)/);
	assert.equal(out[4], messages[4], "unknown names stay as pi answered");
	assert.equal(out[5], messages[5], "other errors stay");
	assert.equal(messages[2].content.length, 1, "the session history is not modified");
	assert.deepEqual(guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), plannerMode: true, declaredTools: declared }), out, "the same history gives the same result");
	assert.equal(guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), plannerMode: true }), undefined, "nothing without the declared tools");
});
