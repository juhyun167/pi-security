// Pure rules: worker failure diagnosis, tool readiness and selection, wake queue, notice detection,
// subagent control matching, bash timeout cap, and config bounds.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { capBashTimeout, readBinding } from "../src/child/worker-ext.ts";
import { loadConfig } from "../src/config.ts";
import { controlEventOf, isWorkerNotice } from "../src/orchestrator/context-guard.ts";
import { matchesWorkerRun, plannerToolsReady, selectTools, subagentControlTarget } from "../src/orchestrator/policy.ts";
import { diagnoseEarlyEnd, diagnoseWorker, failureWords, isInfrastructureFailure, isModelApiFailure } from "../src/orchestrator/worker-diagnosis.ts";

const at = (min: number, sec = 0) => new Date(Date.UTC(2026, 0, 1, 0, min, sec)).toISOString();
const call = (min: number, name = "bash") => ({ type: "message", timestamp: at(min), message: { role: "assistant", stopReason: "toolUse", content: [{ type: "toolCall", name }] } });
const result = (min: number, sec = 0) => ({ type: "message", timestamp: at(min, sec), message: { role: "toolResult", content: [] } });
const aborted = (min: number) => ({ type: "message", timestamp: at(min), message: { role: "assistant", stopReason: "aborted", content: [] } });

function session(entries: object[]): { file: string; done: () => void } {
	const dir = mkdtempSync(join(tmpdir(), "pisec-diag-"));
	const file = join(dir, "session.jsonl");
	writeFileSync(file, `${entries.map((e) => JSON.stringify(e)).join("\n")}\n`);
	return { file, done: () => rmSync(dir, { recursive: true, force: true }) };
}

test("diagnoseWorker separates infrastructure failures from workers that ran out of time", () => {
	const cases: Array<[string, object[], Record<string, unknown>, string]> = [
		// The pattern from the field: last tool result, then 31 minutes without a model response.
		["provider_stall", [call(0), result(0, 5), call(1, "record_facts"), result(1, 2), aborted(32)], { summary: "Subagent timed out after 1800000ms." }, "provider_stall"],
		[
			"provider_error",
			[call(0), result(0, 5), { type: "message", timestamp: at(15), message: { role: "assistant", stopReason: "error", errorMessage: "terminated: read ECONNRESET", content: [] } }],
			{ summary: "failed" },
			"provider_error",
		],
		[
			"model_error: the model call failed, but not as a passing fault",
			[call(0), result(0, 5), { type: "message", timestamp: at(2), message: { role: "assistant", stopReason: "error", errorMessage: "401 authentication_error: invalid x-api-key", content: [] } }],
			{ summary: "failed" },
			"model_error",
		],
		["tool_hang", [call(0), result(0, 5), call(1)], { summary: "Subagent timed out", endedAt: Date.parse(at(31)) }, "tool_hang"],
		["timeout_working", [call(0), result(0, 5), call(29), result(29, 50), aborted(30)], { summary: "Subagent timed out after 1800000ms." }, "timeout_working"],
		["crash", [call(0), result(0, 5)], { summary: "worker exited with code 1", endedAt: Date.parse(at(1)) }, "crash"],
	];
	for (const [label, entries, input, cause] of cases) {
		const s = session(entries);
		try {
			const d = diagnoseWorker(s.file, input as never);
			assert.equal(d.cause, cause, label);
			assert.ok(d.detail.length > 10, label);
		} finally {
			s.done();
		}
	}
	const stall = session([call(0), result(0, 5), call(1, "record_facts"), result(1, 2), aborted(32)]);
	try {
		const d = diagnoseWorker(stall.file, { summary: "timed out" });
		assert.equal(d.tool_calls, 2);
		assert.equal(d.record_calls, 1);
		assert.equal(d.silent_seconds, 30 * 60 + 58);
		assert.equal(d.last_activity_at, at(1, 2));
	} finally {
		stall.done();
	}
	assert.equal(diagnoseWorker("/nonexistent/session.jsonl", { summary: "x" }).cause, "unknown");
	assert.ok(isInfrastructureFailure("provider_stall") && isInfrastructureFailure("tool_hang") && !isInfrastructureFailure("timeout_working"));
	// What pauses the run (docs/DESIGN.md §35): failures of the model API, not of a tool or of the worker.
	assert.deepEqual(
		(["provider_error", "provider_stall", "model_error", "model_refusal", "tool_hang", "timeout_working", "ended_early", "crash", "unknown"] as const).filter(isModelApiFailure),
		["provider_error", "provider_stall", "model_error"],
	);
	assert.equal(failureWords({ cause: "provider_error", last_error: "429  rate limit\nexceeded" }), "429 rate limit exceeded");
	assert.equal(failureWords({ cause: "provider_error", last_error: "x".repeat(300) }).length, 140);
	assert.equal(failureWords({ cause: "provider_stall", silent_seconds: 1858 }), "no response for 1858s");
});

test("a request the model declined is told from a failure of the model API, by the provider's stop reason", () => {
	const ending = (message: Record<string, unknown>) => {
		const s = session([call(0), result(0, 5), { type: "message", timestamp: at(1), message: { role: "assistant", stopReason: "error", content: [], ...message } }]);
		try {
			return diagnoseWorker(s.file, { summary: "failed" });
		} finally {
			s.done();
		}
	};
	// As pi records them: Anthropic, OpenAI (chat and responses), Google, Bedrock.
	for (const rawStopReason of ["refusal", "content_filter", "incomplete.content_filter", "SAFETY", "PROHIBITED_CONTENT", "guardrail_intervened", "content_filtered"])
		assert.equal(ending({ rawStopReason, errorMessage: "any words, a network of 500 of them" }).cause, "model_refusal", rawStopReason);
	// Without the reason, by pi's own message.
	for (const errorMessage of ["The model refused to complete the request", "Provider finish_reason: content_filter", "Google prompt blocked: OTHER"])
		assert.equal(ending({ errorMessage }).cause, "model_refusal", errorMessage);
	// A refused key or connection is the API's failure, not a declined request.
	assert.equal(ending({ errorMessage: "401 authentication_error: invalid x-api-key" }).cause, "model_error");
	assert.equal(ending({ errorMessage: "connect ECONNREFUSED 10.0.0.1:443" }).cause, "provider_error");
	assert.equal(ending({ rawStopReason: "network_error", errorMessage: "Provider finish_reason: network_error" }).cause, "provider_error");

	const d = ending({ rawStopReason: "refusal", errorMessage: "flagged" });
	assert.match(d.detail, /^The model declined a request of this worker \("flagged"\)\. Work before that: 1 tool call\(s\), 0 record call\(s\)\.$/);
	assert.equal(failureWords(d), "flagged");
	assert.ok(!isInfrastructureFailure("model_refusal"), "the same request would be declined again");
});

test("a worker that ends without complete_intent is diagnosed as ended early, with or without its session file", () => {
	const s = session([call(0), result(0, 5), call(1, "record_facts"), result(1, 2)]);
	try {
		const d = diagnoseEarlyEnd(s.file);
		assert.deepEqual([d.cause, d.tool_calls, d.record_calls], ["ended_early", 2, 1]);
		assert.match(d.detail, /^The worker ended without complete_intent\. Work before that: 2 tool call\(s\), 1 record call\(s\)\./);
	} finally {
		s.done();
	}
	assert.equal(diagnoseEarlyEnd(undefined).cause, "ended_early");
});

test("a worker has two hours by default, and workerTimeoutMinutes sets 5 to 240 minutes", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	try {
		assert.equal(loadConfig(dir, undefined).config.workerTimeoutMinutes, 120);
		for (const n of [5, 30, 240]) {
			writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerTimeoutMinutes: n }));
			assert.equal(loadConfig(dir, undefined).config.workerTimeoutMinutes, n);
		}
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerTimeoutMinutes: 241 }));
		const bad = loadConfig(dir, undefined);
		assert.equal(bad.config.workerTimeoutMinutes, 120);
		assert.match(bad.warnings.join("\n"), /workerTimeoutMinutes must be an integer between 5 and 240; using 120/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("32 workers by default and at most; maxWorkers sets fewer", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	try {
		assert.equal(loadConfig(dir, undefined).config.maxWorkers, 32);
		for (const n of [1, 4, 32]) {
			writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ maxWorkers: n }));
			assert.equal(loadConfig(dir, undefined).config.maxWorkers, n);
		}
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ maxWorkers: 33 }));
		const bad = loadConfig(dir, undefined);
		assert.equal(bad.config.maxWorkers, 32);
		assert.match(bad.warnings.join("\n"), /maxWorkers must be an integer between 1 and 32; using 32/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("sandbox is on unless the configuration turns it off", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	const project = mkdtempSync(join(tmpdir(), "pisec-cfg-p-"));
	try {
		assert.equal(loadConfig(dir, undefined).config.sandbox, true);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ sandbox: false }));
		assert.equal(loadConfig(dir, undefined).config.sandbox, false);
		writeFileSync(join(project, "pi-security.json"), JSON.stringify({ sandbox: true }));
		assert.equal(loadConfig(dir, project).config.sandbox, true, "the project setting overrides the global one");
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ sandbox: "off" }));
		const bad = loadConfig(dir, undefined);
		assert.equal(bad.config.sandbox, true);
		assert.match(bad.warnings.join("\n"), /sandbox must be true or false/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		rmSync(project, { recursive: true, force: true });
	}
});

test("pauseOnProviderError is on unless the configuration turns it off", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	try {
		assert.equal(loadConfig(dir, undefined).config.pauseOnProviderError, true);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ pauseOnProviderError: false }));
		assert.equal(loadConfig(dir, undefined).config.pauseOnProviderError, false);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ pauseOnProviderError: "no" }));
		const bad = loadConfig(dir, undefined);
		assert.equal(bad.config.pauseOnProviderError, true);
		assert.match(bad.warnings.join("\n"), /pauseOnProviderError must be true or false/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("planner tools are ready only when every tool is listed and not hidden", () => {
	const names = ["mcp__x__a", "mcp__x__b"];
	assert.equal(plannerToolsReady([{ name: "mcp__x__a", exposure: "hidden" }, { name: "mcp__x__b", exposure: "hidden" }], names), false);
	assert.equal(plannerToolsReady([{ name: "mcp__x__a", exposure: "direct" }], names), false);
	assert.equal(plannerToolsReady([{ name: "mcp__x__a", exposure: "direct" }, { name: "mcp__x__b", exposure: "direct" }], names), true);
});

test("selectTools adds pi-security tools in planner mode and removes them otherwise", () => {
	const tools = [
		{ name: "read" },
		{ name: "edit" },
		{ name: "write" },
		{ name: "ask_user_question" },
		{ name: "mcp__pi_security__a", exposure: "direct" },
		{ name: "mcp__pi_security__b", exposure: "hidden" },
		{ name: "dispatch_intents" },
	];
	const base = { tools, ownTools: ["mcp__pi_security__a", "mcp__pi_security__b", "dispatch_intents"], ownPrefix: "mcp__pi_security__", extraPlannerTools: ["ask_user_question"], plannerDenied: ["edit", "write"] };
	const on = selectTools({ ...base, selected: ["read", "edit", "write"], planner: true, removed: [] });
	assert.deepEqual(on.selected, ["read", "mcp__pi_security__a", "dispatch_intents", "ask_user_question"], "hidden tools are not added");
	assert.deepEqual(on.removed, ["edit", "write"]);
	const off = selectTools({ ...base, selected: on.selected, planner: false, removed: on.removed });
	assert.deepEqual(off.selected, ["read", "ask_user_question", "edit", "write"]);
	assert.deepEqual(off.removed, []);
});

test("worker notices include pi-subagents attention notices for security workers", () => {
	const runs = new Set(["run-1"]);
	assert.ok(isWorkerNotice({ role: "custom", customType: "subagent-notify", details: { runs: [{ agent: "security-worker" }] } }));
	assert.ok(!isWorkerNotice({ role: "custom", customType: "subagent-notify", details: { runs: [{ agent: "security-worker" }, { agent: "reviewer" }] } }));
	assert.ok(isWorkerNotice({ role: "custom", customType: "subagent_control_notice", details: { event: { type: "needs_attention", runId: "run-1" } } }, runs));
	assert.ok(isWorkerNotice({ customType: "subagent_control_notice", details: { event: { agent: "security-worker" } } }), "before_agent_start messages may lack role");
	assert.ok(!isWorkerNotice({ role: "custom", customType: "subagent_control_notice", details: { event: { runId: "other", agent: "reviewer" } } }, runs));
	assert.equal(controlEventOf({ event: { type: "needs_attention", runId: "r" } })?.runId, "r");
	assert.equal(controlEventOf({ details: { event: { type: "needs_attention", runId: "r" } } })?.runId, "r");
	assert.equal(controlEventOf({ event: { type: "active_long_running", runId: "r" } }), undefined);
});

test("subagent control calls are matched to worker runs by id or prefix", () => {
	assert.deepEqual(subagentControlTarget({ action: "steer", id: "abc12345", message: "x" }), { action: "steer", id: "abc12345" });
	assert.deepEqual(subagentControlTarget({ action: "resume", options: { runId: "abc" } }), { action: "resume", id: "abc" });
	assert.equal(subagentControlTarget({ action: "status", id: "abc12345" }), undefined);
	assert.equal(subagentControlTarget({ agent: "reviewer", task: "t" }), undefined);
	const ids = ["a2cbba62-a1c7-431d-af4c-06bb5d68b7f2"];
	assert.ok(matchesWorkerRun("a2cbba62", ids));
	assert.ok(matchesWorkerRun(ids[0]!, ids));
	assert.ok(!matchesWorkerRun("a2c", ids), "too short to be unambiguous");
	assert.ok(!matchesWorkerRun("b2cbba62", ids));
});

test("bash timeout is capped and defaults to the cap", () => {
	assert.equal(capBashTimeout(undefined, 300), 300);
	assert.equal(capBashTimeout(30, 300), 30);
	assert.equal(capBashTimeout(900, 300), 300);
	assert.equal(capBashTimeout(-1, 300), 300);
	const raw = JSON.stringify({ "pi-security/1": { runId: 1, intentId: 2, db: "/d", artifactDir: "/a" } });
	assert.equal(readBinding(raw)?.bashTimeoutSeconds, 300);
	assert.equal(readBinding(JSON.stringify({ "pi-security/1": { runId: 1, intentId: 2, db: "/d", artifactDir: "/a", bashTimeoutSeconds: 120 } }))?.bashTimeoutSeconds, 120);
});

test("workerBashTimeoutSeconds is validated", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	const prev = process.env.PI_SECURITY_CONFIG;
	try {
		delete process.env.PI_SECURITY_CONFIG;
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerBashTimeoutSeconds: 10 }));
		const bad = loadConfig(dir, undefined);
		assert.equal(bad.config.workerBashTimeoutSeconds, 300);
		assert.match(bad.warnings.join(" "), /workerBashTimeoutSeconds/);
		writeFileSync(join(dir, "pi-security.json"), JSON.stringify({ workerBashTimeoutSeconds: 600 }));
		assert.equal(loadConfig(dir, undefined).config.workerBashTimeoutSeconds, 600);
	} finally {
		if (prev !== undefined) process.env.PI_SECURITY_CONFIG = prev;
		rmSync(dir, { recursive: true, force: true });
	}
});

test("selectTools declares only the current phase's own tools", () => {
	const tools = ["read", "edit", "write", "ask_user_question", "mcp__pi_security__run_overview", "mcp__pi_security__add_intents", "dispatch_intents"].map((name) => ({ name, exposure: "direct" }));
	const base = { tools, ownTools: ["mcp__pi_security__run_overview", "mcp__pi_security__add_intents", "dispatch_intents"], ownPrefix: "mcp__pi_security__", extraPlannerTools: ["ask_user_question"], plannerDenied: ["edit", "write"], removed: [] };
	// A previous run left execution tools selected; a new run starts in the scoping phase.
	const scoping = selectTools({ ...base, selected: ["read", "mcp__pi_security__add_intents", "dispatch_intents"], planner: true, phaseTools: ["mcp__pi_security__run_overview"] });
	assert.deepEqual(scoping.selected, ["read", "mcp__pi_security__run_overview", "ask_user_question"]);
	const active = selectTools({ ...base, selected: scoping.selected, planner: true });
	assert.deepEqual(active.selected.sort(), ["ask_user_question", "dispatch_intents", "mcp__pi_security__add_intents", "mcp__pi_security__run_overview", "read"]);
});

test("outputLanguage: auto by default, a code or a language name, and a warning for anything else", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	const prev = process.env.PI_SECURITY_CONFIG;
	try {
		delete process.env.PI_SECURITY_CONFIG;
		const set = (value: unknown) => {
			writeFileSync(join(dir, "pi-security.json"), JSON.stringify(value === undefined ? {} : { outputLanguage: value }));
			return loadConfig(dir, undefined);
		};
		assert.equal(set(undefined).config.outputLanguage, "auto");
		assert.equal(set("auto").config.outputLanguage, "auto");
		assert.equal(set("ko").config.outputLanguage, "Korean");
		assert.equal(set("en").config.outputLanguage, "English");
		assert.equal(set("japanese").config.outputLanguage, "Japanese");
		const bad = set("한국어");
		assert.equal(bad.config.outputLanguage, "auto");
		assert.match(bad.warnings.join(" "), /outputLanguage must be "auto" or a language/);
	} finally {
		if (prev !== undefined) process.env.PI_SECURITY_CONFIG = prev;
		rmSync(dir, { recursive: true, force: true });
	}
});
