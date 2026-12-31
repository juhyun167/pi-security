import assert from "node:assert/strict";
import { test } from "node:test";
import { renderCheckpoint, renderWakeChanges } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import { completeIntent, finalizeIntent, proveGoal, recordFacts, reportFinding, setRunStatus } from "../src/core/store.ts";
import { guardContext, intendedTool } from "../src/orchestrator/context-guard.ts";

/** A message of pi-security in the front session's conversation (the run needs attention, the run ended). */
const OWN_TYPE = "pi-security:attention";
import { activeRun, tempDb } from "./helpers.ts";

test("context guard: worker notices are dropped; pi-security's messages and tool results stay as they were sent", () => {
	const wake = (n: number) => ({ role: "custom", customType: OWN_TYPE, content: `state ${n}`, details: { runId: 1, changes: `- change ${n}` } });
	const tool = (n: number) => ({ role: "toolResult", toolName: "read", content: [{ type: "text", text: `file ${n}` }] });
	const messages = [
		{ role: "user", content: "start" },
		wake(1),
		{ role: "custom", customType: "subagent-notify", content: "done", details: { runs: [{ agent: "security-worker", runId: "r1" }] } },
		{ role: "custom", customType: "subagent-notify", content: "other", details: { runs: [{ agent: "reviewer", runId: "r9" }] } },
		...Array.from({ length: 12 }, (_, i) => tool(i)),
		wake(2),
	];
	const out = guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set() })!;
	assert.ok(out);
	assert.equal(out.filter((m) => m.customType === "subagent-notify").length, 1, "only the non-security notice remains");
	assert.deepEqual(out.filter((m) => m.customType === OWN_TYPE), [messages[1], messages.at(-1)], "earlier messages are not rewritten");
	assert.deepEqual(out.filter((m) => m.role === "toolResult"), messages.filter((m) => m.role === "toolResult"), "earlier tool results are not cleared");
	assert.equal(guardContext(out, { hideWorkerNotifications: true, workerRunIds: new Set() }), undefined, "idempotent: no further change");
});

// docs/DESIGN.md §8.4: the provider caches a request by its prefix, so what a request contained must
// be the beginning of every later request, whatever is appended and whichever tools are declared then.
test("context guard: each request's messages are a prefix of the next request's", () => {
	const notice = (n: number) => ({ role: "custom", customType: "subagent-notify", content: `done ${n}`, details: { runs: [{ agent: "security-worker", runId: `r${n}` }] } });
	const wake = (n: number) => ({ role: "custom", customType: OWN_TYPE, content: `state ${n} ${"x".repeat(50)}`, details: { runId: 1, changes: `- change ${n}` } });
	const call = (id: string, name: string) => ({ role: "assistant", content: [{ type: "toolCall", id, name, arguments: {} }], stopReason: "toolUse" });
	const result = (id: string, name: string, text: string, isError = false) => ({ role: "toolResult", toolCallId: id, toolName: name, isError, content: [{ type: "text", text }] });
	const reply = (text: string) => ({ role: "assistant", content: [{ type: "text", text }], stopReason: "stop" });
	const history: any[] = [{ role: "user", content: "go" }];
	// Each step appends messages and ends where a request is sent (the last message is an input).
	const steps: any[][] = [
		[],
		[call("a", "mcp__pi_security__run_overview"), result("a", "mcp__pi_security__run_overview", "overview 1")],
		[call("b", "add_intents"), result("b", "add_intents", "Tool add_intents not found", true)],
		[reply("dispatched"), notice(1), wake(1)],
		...Array.from({ length: 8 }, (_, i) => [call(`r${i}`, "read"), result(`r${i}`, "read", `file ${i}`)]),
		[reply("waiting"), notice(2), wake(2)],
		[call("c", "bash"), result("c", "bash", "out")],
		[reply("waiting"), notice(3), wake(3)],
		// The run ended: the planner's tools are no longer declared.
		[reply("done"), { role: "custom", customType: "pi-security:final", content: "report written" }],
	];
	const declared = new Set(["mcp__pi_security__add_intents", "mcp__pi_security__run_overview", "read", "bash"]);
	const toolNotes = new Map<string, string>();
	let previous: any[] | undefined;
	steps.forEach((step, n) => {
		history.push(...step);
		const live = n < steps.length - 1;
		const sent = guardContext(history, { hideWorkerNotifications: true, workerRunIds: new Set(), ...(live ? { declaredTools: declared } : {}), toolNotes }) ?? history;
		if (previous) assert.deepEqual(sent.slice(0, previous.length), previous, `request ${n} begins with request ${n - 1}`);
		previous = sent.map((m) => structuredClone(m));
	});
	assert.match(previous!.find((m) => m.toolCallId === "b").content[1].text, /The tool is named mcp__pi_security__add_intents/, "the note stays after the tools are no longer declared");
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
		assert.match(changes, /name them in leads, as "intent #\d+ L1"/);
		// The intent serves goal 1 and leaves a lead open, which keeps goal 1 from being proved; goal 2 is not held back by it.
		assert.throws(() => proveGoal(t.db, run.id, goalIds[0]!, [finding.id, f.ids[0]!], "reviewed"), /leads of its intents are neither followed up nor dismissed \(intent #\d+ L1\)/);
		proveGoal(t.db, run.id, goalIds[1]!, [finding.id, f.ids[0]!], "reviewed");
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

// docs/DESIGN.md §22: a request must never end with an assistant message because a notice was dropped.
test("context guard keeps a worker notice when dropping it would leave nothing after an assistant reply", () => {
	const notice = (n: number) => ({ role: "custom", customType: "subagent-notify", content: `done ${n}`, details: { runs: [{ agent: "security-worker", runId: `r${n}` }] } });
	const user = { role: "user", content: "go" };
	const reply = (text: string) => ({ role: "assistant", content: [{ type: "text", text }], stopReason: "stop" });
	const call = { role: "assistant", content: [{ type: "toolCall", id: "c", name: "bash", arguments: {} }], stopReason: "toolUse" };
	const result = { role: "toolResult", toolCallId: "c", toolName: "write", content: [{ type: "text", text: "ok" }] };
	const system = { role: "system", content: "patch" };
	const guard = (messages: any[]) => guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set() }) ?? messages;
	const endsWithInput = (messages: any[]) => ["user", "custom", "toolResult"].includes(messages.filter((m) => m.role !== "system").at(-1)?.role);

	// After a tool result the notice is not needed.
	assert.deepEqual(guard([user, call, result, notice(1)]), [user, call, result]);
	// After a final reply, the last notice stays; earlier ones go.
	assert.deepEqual(guard([user, reply("a"), notice(1), notice(2)]), [user, reply("a"), notice(2)]);
	assert.deepEqual(guard([user, reply("a"), notice(1), system]), [user, reply("a"), notice(1), system]);
	// The same notice stays once the reply to it is in the history, so the history never changes shape.
	assert.deepEqual(guard([user, reply("a"), notice(1), reply("b")]), [user, reply("a"), notice(1), reply("b")]);
	// Another input next to it makes it unnecessary.
	assert.deepEqual(guard([user, reply("a"), notice(1), { role: "custom", customType: OWN_TYPE, content: "w" }]).length, 3);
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

// Seen in a real run: a worker's notice started a turn of the front session, which pi-security stopped
// before any model request. The session then holds the notice and an aborted, empty reply. pi does not
// send that reply, so the notice has no reply to stay for: neither reaches the model in a later turn.
test("context guard: a notice whose turn was stopped at once leaves nothing in the model's input", () => {
	const user = { role: "user", content: "start" };
	const started = { role: "assistant", content: [{ type: "text", text: "The review has started." }], stopReason: "stop" };
	const notice = (n: number) => ({ role: "custom", customType: "subagent-notify", content: `worker ${n}: found the weakness`, details: { runs: [{ agent: "security-worker", runId: `r${n}` }] } });
	const aborted = { role: "assistant", content: [], stopReason: "aborted", errorMessage: "This operation was aborted" };
	const final = { role: "custom", customType: OWN_TYPE, content: "the run is completed" };
	// The first notice started a turn (stopped); the second was only appended.
	const history = [user, started, notice(1), aborted, notice(2), final];
	const out = guardContext(history, { hideWorkerNotifications: true, workerRunIds: new Set() })!;
	assert.deepEqual(out, [user, started, aborted, final]);
	assert.ok(!JSON.stringify(out).includes("found the weakness"), "what the workers reported reaches the front session only through the record");
	// The same while the run is still in progress and the user asks something.
	assert.deepEqual(guardContext([user, started, notice(1), aborted, user], { hideWorkerNotifications: true, workerRunIds: new Set() }), [user, started, aborted, user]);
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
	const out = guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), declaredTools: declared })!;
	assert.match(out[2].content[1].text, /The tool is named request_user_login \(control tools have no prefix\); call request_user_login/);
	assert.match(out[3].content[1].text, /The tool is named mcp__pi_security__add_intents \(record tools have the prefix\)/);
	assert.equal(out[4], messages[4], "unknown names stay as pi answered");
	assert.equal(out[5], messages[5], "other errors stay");
	assert.equal(messages[2].content.length, 1, "the session history is not modified");
	assert.deepEqual(guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set(), declaredTools: declared }), out, "the same history gives the same result");
	assert.equal(guardContext(messages, { hideWorkerNotifications: true, workerRunIds: new Set() }), undefined, "nothing without the declared tools");
});
