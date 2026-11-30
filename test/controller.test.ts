// SecurityReviewController driven through a fake pi (test/support/fake-pi.ts): MCP tool readiness,
// per-run tool selection, wake timing, worker notices, attention signals, and worker control tools.
import assert from "node:assert/strict";
import { tunnelPatched } from "../src/sandbox/runtime.ts";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { getEnforcement, getPolicy, listBlocks, recordBlock } from "../src/core/policy-store.ts";
import { seqOf, seqsOf } from "../src/core/refs.ts";
import { runUsage } from "../src/core/runs.ts";
import { abandonGoal, addIntents, createRun, defineRun, listGoals, finalizeIntent, findIntentBySubagentRun, getNodeRow, getRun, getRunLanguage, isPaused, pauseReason, setRunStatus, workingMs } from "../src/core/store.ts";
import { runStatus } from "../src/web/api.ts";
import { BROWSER_CONTROL_TOOLS, CONTROL_TOOLS, FULL_WAKE_EVERY, MCP_TOOL_PREFIX, PLANNER_TOOL_NAMES, SCOPING_TOOLS, SecurityReviewController } from "../src/orchestrator/controller.ts";
import { SecurityPanel } from "../src/ui/panel.ts";
import { approvePolicy, confirm } from "./helpers.ts";
import { FakePi, FakeSandbox, fakeCtx, sleep } from "./support/fake-pi.ts";

let configDir: string;
before(() => {
	configDir = mkdtempSync(join(tmpdir(), "pisec-ctl-cfg-"));
	writeFileSync(join(configDir, "config.json"), JSON.stringify({ wakeDebounceMs: 20, maxWorkers: 2 }));
	process.env.PI_SECURITY_CONFIG = join(configDir, "config.json");
});
after(() => {
	delete process.env.PI_SECURITY_CONFIG;
	rmSync(configDir, { recursive: true, force: true });
});

async function setup(opts: { seedHidden?: boolean; connectDelayMs?: number; sandbox?: FakeSandbox; webExtension?: string; browser?: ConstructorParameters<typeof SecurityReviewController>[1] extends infer O ? (O extends { browser?: infer B } ? B : never) : never; ida?: NonNullable<ConstructorParameters<typeof SecurityReviewController>[1]>["ida"] } = {}) {
	const cwd = mkdtempSync(join(tmpdir(), "pisec-ctl-"));
	const pi = new FakePi();
	pi.mcpToolNames = [...PLANNER_TOOL_NAMES];
	pi.mcpConnectDelayMs = opts.connectDelayMs ?? 30;
	if (opts.seedHidden) pi.seedHiddenMcpTools();
	// Another extension's web tools, as pi-web-access registers them.
	if (opts.webExtension)
		for (const name of ["web_enable", "web_search", "fetch_content", "get_search_content"]) pi.toolInfo.set(name, { name, exposure: "direct", sourceInfo: { path: opts.webExtension } });
	const sandbox = opts.sandbox ?? new FakeSandbox();
	const controller = new SecurityReviewController(pi as any, { sandboxFactory: () => sandbox as any, ...(opts.browser ? { browser: opts.browser } : {}), ...(opts.ida ? { ida: opts.ida } : {}) });
	controller.install();
	const { ctx, notes, aborted } = fakeCtx(cwd);
	await pi.fire("session_start", {}, ctx);
	const command = (args: string) => pi.commands.get("security-review").handler(args, ctx);
	const db = () => (controller as any).db;
	const runId = () => (controller as any).runId as number;
	const cleanup = async () => {
		await pi.fire("session_shutdown", {}, ctx);
		rmSync(cwd, { recursive: true, force: true });
	};
	const promptOpts = (selected = ["read", "bash", "edit", "write"]) => ({ sections: {} as Record<string, string>, selectedTools: [...selected] });
	const startTurn = async (event: Record<string, unknown> = { messageType: "user" }) => {
		const o = promptOpts();
		const result = await pi.fire("before_agent_start", { ...event, systemPromptOptions: o }, ctx);
		return { opts: o, result };
	};
	/** Confirm scope, define the run, add two intents, and dispatch them. Returns intent ids and worker run ids. */
	const activate = async () => {
		await command("Review the sample service");
		confirm(db(), runId());
		defineRun(db(), runId(), { scope: { targets: [{ kind: "repository", locator: cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const { ids } = addIntents(db(), runId(), [
			{ title: "Map the service", objective: "o1", done_when: "map recorded", method: "source_review" },
			{ title: "Check access control", objective: "o2", done_when: "checks recorded", method: "source_review" },
		]);
		await pi.tools.get("dispatch_intents").execute("call-1", { intent_ids: seqsOf(db(), ids) });
		const rids = ids.map((id: number) => getNodeRow(db(), id)!.body.subagent.runId as string);
		return { ids, rids };
	};
	const complete = async (rid: string, payload: Record<string, unknown> = {}) => {
		pi.events.emit("subagent:async-complete", { id: rid, success: true, state: "complete", summary: "finished", ...payload });
		await sleep(10);
	};
	return { pi, controller, ctx, notes, aborted, command, db, runId, cleanup, startTurn, activate, complete, cwd, sandbox };
}

test("startRun waits until planner tools are reachable, not merely listed as hidden", async () => {
	const t = await setup({ seedHidden: true, connectDelayMs: 150 });
	try {
		assert.ok(t.pi.getAllTools().some((x) => x.name === PLANNER_TOOL_NAMES[0]), "stale hidden entries are listed");
		const startedAt = Date.now();
		await t.command("Review the sample service");
		assert.ok(Date.now() - startedAt >= 140, "waited for the server to connect");
		assert.equal(t.pi.userMessages.length, 1, "kickoff sent after tools became reachable");
		const { opts } = await t.startTurn();
		for (const name of [...SCOPING_TOOLS, "ask_user_question"]) assert.ok(opts.selectedTools.includes(name), `${name} selected`);
		for (const name of [`${MCP_TOOL_PREFIX}add_intents`, "dispatch_intents", "steer_intent", "resume_intent"])
			assert.ok(!opts.selectedTools.includes(name), `${name} waits for the execution phase`);
		assert.ok(!opts.selectedTools.includes("edit") && !opts.selectedTools.includes("write"), "planner cannot edit");
		assert.ok(opts.sections.security_review_planner, "planner section set");
	} finally {
		await t.cleanup();
	}
});

test("the MCP server stays registered across runs; tools are hidden between runs and ready for the next run", async () => {
	const t = await setup();
	try {
		await t.command("first review");
		await t.command("stop");
		assert.equal(t.pi.mcpUnregistrations, 0, "never unregistered");
		const { opts } = await t.startTurn();
		assert.ok(!opts.selectedTools.some((n) => n.startsWith(MCP_TOOL_PREFIX) || n === "dispatch_intents"), "pi-security tools dropped outside a run");
		assert.ok(opts.selectedTools.includes("edit") && opts.selectedTools.includes("write"), "edit and write restored");
		assert.equal(opts.sections.security_review_planner, undefined);
		await t.command("second review");
		assert.equal(t.pi.mcpRegistrations, 1, "registered once per session");
		assert.equal(t.pi.userMessages.length, 2);
		const second = await t.startTurn();
		assert.ok(SCOPING_TOOLS.every((n) => second.opts.selectedTools.includes(n)), "second run declares the tools on its first request");
	} finally {
		await t.cleanup();
	}
});

test("dispatch_intents with ids that are not intents names the open intents", async () => {
	const t = await setup();
	try {
		const { ids } = await t.activate();
		const more = addIntents(t.db(), t.runId(), [{ title: "Third", objective: "o3", done_when: "d", method: "source_review" }]);
		await assert.rejects(t.pi.tools.get("dispatch_intents").execute("c", { intent_ids: [seqOf(t.db(), ids[0]!)! + 1000] }), new RegExp(`Open intents: intent #${seqOf(t.db(), more.ids[0]!)}\\. Use the numbers add_intents returned`));
	} finally {
		await t.cleanup();
	}
});

// docs/DESIGN.md §8.4: a wake is never rewritten after it is sent, and repeats only what changed.
test("the first wake carries the whole run state, later ones the changed sections, and a compaction starts over", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		assert.equal(readFileSync(join(t.cwd, ".pi-security", "runs", String(t.runId()), "request.md"), "utf8"), "Review the sample service", "the request is kept verbatim for tools that cut it");
		await t.complete(rids[0]!);
		await sleep(60);
		const first = t.pi.wakes().at(-1)!.message;
		assert.match(first.content, /\nRun state:\nStatus: active\nScope: /);
		assert.match(first.content, /Rules of engagement: policy v1/);
		assert.equal(first.details.full, true);
		const firstText = first.content;

		const more = addIntents(t.db(), t.runId(), [{ title: "Third direction", objective: "o3", done_when: "d", method: "source_review" }]);
		await t.complete(rids[1]!);
		await sleep(60);
		const second = t.pi.wakes().at(-1)!.message;
		assert.notEqual(second, first);
		assert.equal(second.details.full, false);
		assert.match(second.content, /\nRun state \(changed sections only\):\nIntents: /);
		assert.match(second.content, new RegExp(`open    intent #${seqOf(t.db(), more.ids[0]!)} Third direction`));
		assert.doesNotMatch(second.content, /Rules of engagement: policy|Goals:|Scope:/);
		assert.match(second.content, /Unchanged since the latest earlier message that shows them: Status, Scope, Rules of engagement, Goals/);
		assert.ok(second.details.sections.includes("intents") && !second.details.sections.includes("roe"));

		// What is sent to the model keeps both wakes as they were delivered.
		// The system messages (prompt and tool declarations, and their later changes) stay in place too.
		const notice = { role: "custom", customType: "subagent-notify", content: "done", details: { runs: [{ agent: "security-worker", runId: rids[1] }] } };
		const system = [{ role: "system", content: "", sections: { preamble: "p" } }, { role: "system", content: "", sections: { security_review_planner: "active" } }];
		const history = [system[0], { role: "user", content: "go" }, system[1], { role: "custom", ...first }, { role: "assistant", content: [{ type: "text", text: "ok" }] }, notice, { role: "custom", ...second }];
		const sent = (await t.pi.fire("context_with_system", { messages: history }, t.ctx))?.messages ?? history;
		assert.deepEqual(sent, history.filter((m) => m !== notice), "only the worker notice is left out");
		assert.equal(sent[3].content, firstText);
		assert.equal(t.pi.handlers.get("context"), undefined, "no context handler: pi would merge the system messages when it changes the list");

		// After a compaction the earlier wakes may be gone from the context.
		await t.pi.fire("session_compact", {}, t.ctx);
		await t.pi.tools.get("dispatch_intents").execute("call-2", { intent_ids: seqsOf(t.db(), more.ids) });
		await t.complete(getNodeRow(t.db(), more.ids[0]!)!.body.subagent.runId as string);
		await sleep(60);
		const third = t.pi.wakes().at(-1)!.message;
		assert.notEqual(third, second);
		assert.equal(third.details.full, true);
		assert.match(third.content, /\nRun state:\nStatus: active/);
		assert.match(third.content, /Rules of engagement: policy v1/);

		// A wake right after it repeats nothing; the whole state returns after FULL_WAKE_EVERY wakes.
		(t.controller as any).sendWake(true);
		assert.equal(t.pi.wakes().at(-1)!.message.details.full, false);
		(t.controller as any).wakesSinceFull = FULL_WAKE_EVERY - 1;
		(t.controller as any).sendWake(true);
		assert.equal(t.pi.wakes().at(-1)!.message.details.full, true);
		void ids;
	} finally {
		await t.cleanup();
	}
});

test("the planner of a run made before records were numbered per run is told once that the numbers changed", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		// As if the database had been upgraded while this run was live (docs/DESIGN.md §33).
		t.db().prepare("UPDATE meta SET value = ? WHERE key = 'intent_dirs_numbered_from_run'").run(String(t.runId() + 1));
		await t.complete(rids[0]!);
		await sleep(60);
		assert.match(t.pi.wakes().at(-1)!.message.content, /Changes since last wake:\n- Record numbers have changed: each run now numbers its goals, intents, facts, and findings from 1\./);
		const seen = t.pi.wakes().length;
		await t.complete(rids[1]!);
		await sleep(60);
		assert.ok(t.pi.wakes().length > seen);
		assert.doesNotMatch(t.pi.wakes().at(-1)!.message.content, /Record numbers have changed/, "said once");
	} finally {
		await t.cleanup();
	}
});

test("define_run switches the planner from the scoping to the execution phase", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		const scoping = await t.startTurn();
		assert.match(scoping.opts.sections.security_review_planner!, /## Scoping \(current phase\)/);
		assert.doesNotMatch(scoping.opts.sections.security_review_planner!, /On every wake/);
		await t.pi.fire("agent_start");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}define_run`, isError: false });
		const settle = await t.pi.fire("agent_before_settle", { outcome: "completed", entries: [] });
		assert.ok(!settle?.continue, "no stall nudge under the scoping instructions");
		await t.pi.fire("agent_settled");
		const phase = t.pi.sent.filter((s) => s.message.customType === "pi-security:phase");
		assert.equal(phase.length, 1, "the execution phase starts with one message");
		assert.equal(phase[0]!.options.triggerTurn, true);
		const next = await t.startTurn({ messageType: "custom", message: phase[0]!.message });
		assert.match(next.opts.sections.security_review_planner!, /## Execution \(current phase\)/);
		for (const name of [...PLANNER_TOOL_NAMES, ...CONTROL_TOOLS.filter((n) => !BROWSER_CONTROL_TOOLS.includes(n))]) assert.ok(next.opts.selectedTools.includes(name), `${name} selected`);
		for (const name of BROWSER_CONTROL_TOOLS) assert.ok(!next.opts.selectedTools.includes(name), `${name} is declared only while the policy allows the browser`);
		approvePolicy(t.db(), t.runId(), [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
			{ effect: "allow", action: "browser.use" },
		]);
		const browser = await t.startTurn();
		for (const name of BROWSER_CONTROL_TOOLS) assert.ok(browser.opts.selectedTools.includes(name), `${name} selected once the browser is allowed`);
	} finally {
		await t.cleanup();
	}
});

test("wakes are held while the planner is busy and rendered fresh when it settles", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.pi.fire("agent_start");
		await t.complete(rids[0]!);
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0, "no wake while busy");
		// The planner dispatches more work in the same turn; the wake must show it.
		const more = addIntents(t.db(), t.runId(), [{ title: "Third direction", objective: "o3", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("call-2", { intent_ids: seqsOf(t.db(), more.ids) });
		const settle = await t.pi.fire("agent_before_settle", { outcome: "completed", entries: [] });
		assert.equal(settle.continue, true, "the run continues with the wake instead of settling");
		const wake = settle.entries[0];
		assert.equal(wake.customType, "pi-security:wake");
		assert.match(wake.content, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" -> done`));
		assert.match(wake.content, new RegExp(`running intent #${seqOf(t.db(), more.ids[0]!)} Third direction`), "state at delivery time");
		await t.pi.fire("agent_settled");
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0, "nothing left to send after the inline wake");
	} finally {
		await t.cleanup();
	}
});

test("with pausing on model API errors off, a wake pending when the planner run errors is sent after it settles", async () => {
	const t = await setup();
	try {
		(t.controller as any).config.pauseOnProviderError = false;
		const { rids } = await t.activate();
		await t.pi.fire("agent_start");
		await t.complete(rids[0]!);
		await t.pi.fire("agent_before_settle", { outcome: "error", entries: [] });
		await t.pi.fire("agent_settled");
		await sleep(60);
		assert.equal(t.pi.wakes().length, 1);
		assert.equal(t.pi.wakes()[0]!.options.triggerTurn, true);
	} finally {
		await t.cleanup();
	}
});

test("no wake is sent after the run has ended", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		await t.complete(rids[0]!);
		await t.command("stop");
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0);
	} finally {
		await t.cleanup();
	}
});

test("a worker notice that starts a turn becomes the wake turn instead of an aborted run", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.complete(rids[0]!);
		const notice = { role: "custom", customType: "subagent-notify", content: "Background task completed", details: { runs: [{ agent: "security-worker", runId: rids[0] }] } };
		const { opts, result } = await t.startTurn({ messageType: "custom", message: notice });
		assert.equal(t.aborted(), 0);
		assert.equal(result.message.customType, "pi-security:wake");
		assert.match(result.message.content, new RegExp(`intent #${seqOf(t.db(), ids[0]!)}`));
		assert.ok(opts.sections.security_review_planner, "section kept on the notice turn");
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0, "the debounced wake was consumed");
		// A notice with nothing new is aborted, but the planner prompt state is still applied.
		const again = await t.startTurn({ messageType: "custom", message: notice });
		assert.equal(t.aborted(), 1);
		assert.ok(again.opts.sections.security_review_planner);
	} finally {
		await t.cleanup();
	}
});

test("attention signals are recorded and reach the planner through the wake", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		t.pi.events.emit("subagent:control-event", {
			source: "async",
			event: {
				type: "needs_attention",
				runId: rids[1],
				agent: "security-worker",
				reason: "tool_open_threshold",
				message: "security-worker has had tool 'bash' open for 627s",
				ts: Date.now(),
				currentTool: "bash",
				currentToolDurationMs: 627000,
				currentPath: "lockout_attempts.txt",
			},
		});
		await sleep(60);
		const node = getNodeRow(t.db(), ids[1]!)!;
		assert.equal(node.body.attention.tool_seconds, 627);
		const wake = t.pi.wakes().at(-1)!.message.content;
		assert.match(wake, new RegExp(`intent #${seqOf(t.db(), ids[1]!)} "Check access control" is running and needs attention`));
		assert.match(wake, /NEEDS ATTENTION/);
		// The control notice itself is hidden from the planner input.
		const ctxResult = await t.pi.fire("context_with_system", {
			messages: [{ role: "custom", customType: "subagent_control_notice", content: "x", details: { event: { type: "needs_attention", runId: rids[1] } } }],
		});
		assert.deepEqual(ctxResult.messages, []);
	} finally {
		await t.cleanup();
	}
});

test("subagent control calls on security workers are blocked; status and other runs are allowed", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const call = (input: unknown) => t.pi.fire("tool_call", { toolName: "subagent", input });
		const blocked = await call({ action: "steer", id: rids[0]!.slice(0, 8), message: "stop waiting" });
		assert.equal(blocked?.block, true);
		assert.match(blocked.reason, /steer_intent/);
		assert.equal((await call({ action: "resume", options: { id: rids[1] }, message: "go" }))?.block, true);
		assert.equal(await call({ action: "status", id: rids[0] }), undefined);
		assert.equal(await call({ action: "steer", id: "ffffffff-other-run", message: "x" }), undefined);
		assert.equal((await call({ agent: "security-worker", task: "do it" }))?.block, true, "spawning workers directly stays blocked");
	} finally {
		await t.cleanup();
	}
});

test("steer_intent and resume_intent go through pi-subagents RPC and keep the record consistent", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const steer = t.pi.tools.get("steer_intent");
		const steered = await steer.execute("s1", { intent_id: seqOf(t.db(), ids[0]), message: "Stop waiting and complete." });
		assert.equal(steered.details.delivery, "delivered");
		const rpc = t.pi.rpcCalls.find((c) => c.method === "steer")!;
		assert.equal(rpc.params.id, rids[0]);
		assert.match(rpc.params.message, /^\[pi-security planner, intent #\d+\] Stop waiting/);
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.steers.length, 1);

		// A worker that stalled on the model API fails; the wake explains it and resume_intent revives it.
		// (With pauseOnProviderError on, the run would pause instead: docs/DESIGN.md §35.)
		(t.controller as any).config.pauseOnProviderError = false;
		const sessionFile = join(t.cwd, "worker-session.jsonl");
		const ts = (m: number) => new Date(Date.UTC(2026, 0, 1, 0, m)).toISOString();
		writeFileSync(
			sessionFile,
			[
				{ type: "message", timestamp: ts(0), message: { role: "assistant", stopReason: "toolUse", content: [{ type: "toolCall", name: "bash" }] } },
				{ type: "message", timestamp: ts(1), message: { role: "toolResult", content: [] } },
				{ type: "message", timestamp: ts(31), message: { role: "assistant", stopReason: "aborted", content: [] } },
			]
				.map((r) => JSON.stringify(r))
				.join("\n"),
		);
		await t.complete(rids[1]!, { success: false, state: "failed", summary: "Subagent timed out after 1800000ms.", results: [{ sessionFile, error: "timed out" }] });
		await sleep(60);
		const failed = getNodeRow(t.db(), ids[1]!)!;
		assert.equal(failed.state, "failed");
		assert.equal(failed.body.completion.diagnosis.cause, "provider_stall");
		assert.match(t.pi.wakes().at(-1)!.message.content, /Failure cause: provider_stall\..*infrastructure failure.*resume_intent/s);

		await assert.rejects(t.pi.tools.get("resume_intent").execute("r0", { intent_id: seqOf(t.db(), ids[0]), message: "x" }), /only failed or exhausted/);
		const resumed = await t.pi.tools.get("resume_intent").execute("r1", { intent_id: seqOf(t.db(), ids[1]), message: "The model API stalled; continue." });
		assert.equal(resumed.details.state, "running");
		const node = getNodeRow(t.db(), ids[1]!)!;
		assert.equal(node.state, "running");
		assert.notEqual(node.body.subagent.runId, rids[1]);
		assert.equal(node.body.resumes[0].previous_run_id, rids[1]);
		assert.equal(node.body.completion, null);
		// A late completion event from the replaced session does not finalize the resumed intent.
		await t.complete(rids[1]!, { success: false, state: "failed" });
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "running");
		await t.complete(node.body.subagent.runId);
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "done");

		t.pi.rpcFail.add("resume");
		await t.complete(rids[0]!, { success: false, state: "failed" });
		await assert.rejects(t.pi.tools.get("resume_intent").execute("r2", { intent_id: seqOf(t.db(), ids[0]), message: "again" }), /parent_ids \["intent #\d+"\]/);
	} finally {
		await t.cleanup();
	}
});

test("workers get the session's web extension, and web fetches of targets are refused", async () => {
	const web = "/ext/pi-web-access/index.ts";
	const t = await setup({ webExtension: web });
	try {
		for (const name of ["security-worker", "security-worker-browser"]) {
			const def = t.pi.agentDefinitions.get(name);
			assert.ok(def, name);
			for (const tool of ["web_search", "fetch_content", "get_search_content"]) assert.ok(def.tools.includes(tool), `${name} has ${tool}`);
			assert.ok(!def.tools.includes("web_enable"), "the loader tool is not given");
			assert.ok(def.subagentOnlyExtensions.includes(web), `${name} loads the web extension`);
			assert.match(def.systemPrompt, /## Web research/);
		}
		await t.activate();
		const binding = t.pi.rpcCalls.find((c) => c.method === "spawn")!.params.extensionBindings["pi-security/1"];
		assert.deepEqual(binding.web, ["web_search", "fetch_content", "get_search_content"]);
		const { opts } = await t.startTurn();
		assert.match(opts.sections.security_review_planner, /Workers have web research tools/);
		// The planner's own fetches are checked the same way.
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "net.connect", host: "app.example.com" }]);
		const fetch = (input: unknown) => t.pi.fire("tool_call", { toolName: "fetch_content", input }, t.ctx);
		assert.match((await fetch({ url: "https://app.example.com/login" })).reason, /rules of engagement name \(R1\)/);
		assert.match((await fetch({ url: "http://localhost:8585/" })).reason, /local or private address/);
		assert.equal(await fetch({ url: "https://203.0.113.7/advisory" }), undefined);
	} finally {
		await t.cleanup();
	}
});

test("without a web extension, workers get no web tools and the planner is told so", async () => {
	const t = await setup();
	try {
		const def = t.pi.agentDefinitions.get("security-worker");
		assert.ok(!def.tools.includes("web_search"));
		assert.doesNotMatch(def.systemPrompt, /## Web research/);
		await t.activate();
		assert.equal(t.pi.rpcCalls.find((c) => c.method === "spawn")!.params.extensionBindings["pi-security/1"].web, undefined);
		const { opts } = await t.startTurn();
		assert.match(opts.sections.security_review_planner, /Workers have no web tools/);
	} finally {
		await t.cleanup();
	}
});

test("worker binding carries the bash timeout cap", async () => {
	const t = await setup();
	try {
		await t.activate();
		const spawn = t.pi.rpcCalls.find((c) => c.method === "spawn")!;
		assert.equal(spawn.params.extensionBindings["pi-security/1"].bashTimeoutSeconds, 300);
		mkdirSync(join(t.cwd, "x"), { recursive: true });
	} finally {
		await t.cleanup();
	}
});

test("request_policy_approval shows the policy, stores approved versions, and returns rejections with feedback", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		const dialogs: Array<{ title: string; body: string }> = [];
		let answer = false;
		t.ctx.ui.confirm = async (title: string, body: string) => {
			dialogs.push({ title, body });
			return answer;
		};
		t.ctx.ui.input = async () => "also allow port 9090";
		const tool = t.pi.tools.get("request_policy_approval");
		const rules = [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }];
		const rejected = await tool.execute("p1", { rules, reason: "scope from the request" }, undefined, undefined, t.ctx);
		assert.equal(rejected.details.approved, false);
		assert.equal(rejected.details.feedback, "also allow port 9090");
		assert.match(dialogs[0]!.body, /R1 allow net\.connect localhost:8080/);
		assert.match(dialogs[0]!.title, /version 1/);
		assert.equal(getPolicy(t.db(), t.runId()), undefined);

		answer = true;
		const ok = await tool.execute("p2", { rules: [...rules, { effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }], reason: "user asked for 9090" }, undefined, undefined, t.ctx);
		assert.equal(ok.details.approved, true);
		assert.equal(ok.details.version, 1);
		assert.match(ok.details.next, /define_run/);
		const changed = await tool.execute("p3", { rules, reason: "drop 9090" }, undefined, undefined, t.ctx);
		assert.equal(changed.details.version, 2);
		assert.match(dialogs.at(-1)!.body, /Changes from version 1:\n  - allow net\.connect localhost:9090/);
		// The dialog pi-security draws itself: what changed is above the full policy, the question and the
		// choices are below the text, and a rejection takes the feedback in the same dialog.
		const drawn = t.ctx.dialogs.at(-1)!;
		// The window draws it in sections, like the control panel's tabs.
		const order = ["Purpose", "drop 9090", "Version       v2 · replaces v1", "Changes from v1", "- allow net.connect localhost:9090", "Rules", "R1  allow  net.connect  localhost:8080", "default: deny", "Advisories", "Approve this policy?"];
		order.reduce((at, text) => {
			const i = drawn.indexOf(text, at);
			assert.ok(i > at, `"${text}" comes after the previous part`);
			return i;
		}, -1);
		assert.match(drawn, /→ Yes {5}No[^\n]*\n[^\n]*Esc = No/);
		assert.equal(t.ctx.dialogs.length, dialogs.length, "every approval went through the dialog");

		await assert.rejects(tool.execute("p4", { rules: [{ effect: "allow", action: "net.connect", host: "a.com", cidr: "10.0.0.0/8" }], reason: "bad" }, undefined, undefined, t.ctx), /policy is invalid.*exactly one of host or cidr/);
		// A catch-all deny would block the allowed targets too; it is refused before the dialog.
		const shown = dialogs.length;
		await assert.rejects(
			tool.execute("p5", { rules: [...rules, { effect: "deny", action: "net.connect", host: "*" }], reason: "default deny" }, undefined, undefined, t.ctx),
			/denies every connection.*what no rule allows is already denied/,
		);
		assert.equal(dialogs.length, shown, "no dialog for a refused draft");
		const narrow = await tool.execute("p6", { rules: [...rules, { effect: "deny", action: "net.connect", host: "*", ports: "22" }], reason: "no ssh anywhere" }, undefined, undefined, t.ctx);
		assert.equal(narrow.details.approved, true, "a deny limited to ports is kept");
		const { opts } = await t.startTurn();
		assert.ok(opts.selectedTools.includes("request_policy_approval"));
	} finally {
		await t.cleanup();
	}
});

test("an unavailable sandbox needs the user's explicit yes, and the choice reaches workers", async () => {
	const sandbox = new FakeSandbox();
	sandbox.selfTestResult = "self-test: a direct network connection was not blocked";
	const t = await setup({ sandbox });
	try {
		let warning = "";
		t.ctx.ui.confirm = async (_title: string, body: string) => {
			warning = body;
			return false;
		};
		await t.command("Review the sample service");
		assert.match(warning, /^Sandbox unavailable: self-test: a direct network connection was not blocked/);
		assert.match(warning, /will NOT be restricted by the approved policy/);
		assert.match(warning, /Continue this run without the sandbox\?$/);
		assert.equal(t.runId(), undefined, "no run without the sandbox when the user says no");
		assert.match(t.notes.at(-1)!, /run not started: the sandbox is unavailable/);

		t.ctx.ui.confirm = async () => true;
		await t.command("Review the sample service");
		assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "disabled");
		assert.equal((t.controller as any).bashMode().kind, "direct", "the user accepted running without the sandbox");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const { ids } = addIntents(t.db(), t.runId(), [{ title: "a", objective: "o", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("c", { intent_ids: seqsOf(t.db(), ids) });
		const spawn = t.pi.rpcCalls.find((c) => c.method === "spawn")!;
		assert.equal(spawn.params.extensionBindings["pi-security/1"].sandbox, "disabled");
	} finally {
		await t.cleanup();
	}
});

test("\"sandbox\": false starts runs without the sandbox and without asking; workers follow", async () => {
	const t = await setup();
	try {
		(t.controller as any).config.sandbox = false;
		let asked = false;
		t.ctx.ui.confirm = async () => {
			asked = true;
			return false;
		};
		await t.command("Review the sample service");
		assert.equal(asked, false, "no dialog: the setting is the user's decision");
		assert.equal(t.sandbox.started, 0, "the sandbox is not started");
		const enforcement = getEnforcement(t.db(), t.runId())!;
		assert.equal(enforcement.sandbox, "disabled");
		assert.match(enforcement.reason!, /"sandbox": false in pi-security\.json/);
		assert.ok(t.notes.some((n) => /runs WITHOUT the sandbox/.test(n)));
		assert.equal((t.controller as any).bashMode().kind, "direct");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const { ids } = addIntents(t.db(), t.runId(), [{ title: "a", objective: "o", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("c", { intent_ids: seqsOf(t.db(), ids) });
		const spawn = t.pi.rpcCalls.find((c) => c.method === "spawn")!;
		assert.equal(spawn.params.extensionBindings["pi-security/1"].sandbox, "disabled");
	} finally {
		await t.cleanup();
	}
});

test("UI-less sessions and unsupported upstream proxies never start silently without the sandbox", async () => {
	const t = await setup();
	const saved = { ...process.env };
	try {
		for (const k of ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"]) delete process.env[k];
		process.env.ALL_PROXY = "socks5://proxy.corp:1080";
		let warning = "";
		t.ctx.ui.confirm = async (_t: string, body: string) => {
			warning = body;
			return false;
		};
		await t.command("Review the sample service");
		assert.match(warning, /Sandbox unavailable: Upstream proxy not supported: ALL_PROXY=socks5/);
		assert.match(t.notes.at(-1)!, /HTTP-to-SOCKS bridge/);
		delete process.env.ALL_PROXY;
		t.ctx.hasUI = false;
		await t.command("Review the sample service");
		assert.match(t.notes.at(-1)!, /needs an interactive session/);
		assert.equal(t.runId(), undefined);
	} finally {
		process.env = saved;
		await t.cleanup();
	}
});

test("planner bash runs in the sandbox during a run; file tools and the judge follow the policy", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		assert.equal(t.sandbox.started, 1);
		assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "enforced");
		const bash = t.pi.tools.get("bash");
		assert.ok(bash, "bash is replaced by pi-security's sandbox-aware bash");
		assert.equal((t.controller as any).bashMode().kind, "sandbox");
		// Before any approval every connection is refused and recorded.
		const before = await t.sandbox.judge!("localhost", 8080);
		assert.equal(before.allowed, false);
		assert.match(before.reason, /no approved policy/);
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }]);
		assert.equal((await t.sandbox.judge!("127.0.0.1", 8080)).allowed, true);
		assert.equal((await t.sandbox.judge!("127.0.0.1", 22)).allowed, false);
		assert.equal(listBlocks(t.db(), t.runId()).filter((b) => b.actor === "planner").length, 2);
		const mode = (t.controller as any).bashMode();
		// Files are not restricted, except that tools cannot write the review's record files.
		assert.deepEqual(mode.fs.allowWrite, ["/"]);
		assert.deepEqual(mode.fs.denyRead, []);
		assert.ok(mode.fs.denyWrite.some((p: string) => p.endsWith("security.db")));
		assert.equal(await t.pi.fire("tool_call", { toolName: "read", input: { path: "secrets/key.pem" } }, t.ctx), undefined);
		assert.equal(await t.pi.fire("tool_call", { toolName: "write", input: { path: "src/app.js", content: "x" } }, t.ctx), undefined);
		const blocked = await t.pi.fire("tool_call", { toolName: "edit", input: { path: ".pi-security/security.db" } }, t.ctx);
		assert.equal(blocked.block, true);
		assert.match(blocked.reason, /record file/);
		assert.equal(listBlocks(t.db(), t.runId()).length, 2, "record-file refusals are not policy refusals");
		// After the run ends, bash runs as pi's bash again.
		await (t.controller as any).finishRun("aborted", "test", false);
		assert.equal((t.controller as any).bashMode().kind, "direct");
	} finally {
		await t.cleanup();
	}
});

test("a sandbox that cannot start refuses planner commands instead of running them unrestricted", async () => {
	const sandbox = new FakeSandbox();
	const t = await setup({ sandbox });
	try {
		await t.command("Review the sample service");
		// Simulate a later session where the sandbox fails to start for the same enforced run.
		(t.controller as any).sandboxStarted = false;
		(t.controller as any).sandbox = undefined;
		sandbox.startError = "bubblewrap missing";
		await (t.controller as any).enterMode((t.controller as any).run());
		const mode = (t.controller as any).bashMode();
		assert.equal(mode.kind, "refuse");
		assert.match(mode.reason, /bubblewrap missing/);
		assert.ok(t.notes.some((n: string) => /sandbox could not start/.test(n)));
		assert.ok(listBlocks(t.db(), t.runId()).some((b) => b.action === "sandbox"));
	} finally {
		await t.cleanup();
	}
});

test("repeated refusals by a worker flag its intent for the planner", async () => {
	const t = await setup();
	try {
		const { ids } = await t.activate();
		const binding = t.pi.rpcCalls.find((c) => c.method === "spawn")!.params.extensionBindings["pi-security/1"];
		assert.equal(binding.sandbox, "enforced");
		for (let i = 0; i < 5; i++) recordBlock(t.db(), { runId: t.runId(), intentId: ids[0], actor: "worker", action: "net.connect", target: `10.0.0.${i}:22`, reason: "default deny" });
		(t.controller as any).checkRefusals();
		await sleep(60);
		const node = getNodeRow(t.db(), ids[0]!)!;
		assert.equal(node.body.attention.reason, "policy_refusals");
		const wake = t.pi.wakes().at(-1)!.message.content;
		assert.match(wake, /NEEDS ATTENTION|needs attention/);
		assert.match(wake, /Rules of engagement: policy v1/);
	} finally {
		await t.cleanup();
	}
});

// ── HTTP rules, the control panel shortcut, and the Constraints tab ──

test("an http.request policy is approved with the inspection notice and puts bash into inspection mode", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		const dialogs: string[] = [];
		t.ctx.ui.confirm = async (_title: string, body: string) => {
			dialogs.push(body);
			return true;
		};
		const tool = t.pi.tools.get("request_policy_approval");
		const rules = [
			{ effect: "allow", action: "net.connect", host: "a.com" },
			{ effect: "deny", action: "http.request", host: "a.com", paths: ["/b/**"], disabled: true },
		];
		const ok = await tool.execute("p1", { rules, reason: "a.com except /b" }, undefined, undefined, t.ctx);
		assert.equal(ok.details.approved, true);
		assert.match(dialogs[0]!, /R2 deny  http\.request \* a\.com \/b\/\*\*/);
		assert.doesNotMatch(dialogs[0]!, /\[OFF\]/, "a draft cannot switch rules off");
		assert.match(dialogs[0]!, /HTTP inspection is ON for this run/);
		assert.match(dialogs[0]!, /only HTTP, HTTPS, and SSH pass: SSH only to destinations without http\.request rules/);
		// R1 opens every port of a.com, but R2 covers a.com: SSH to it cannot pass (docs/DESIGN.md §28.5).
		if (tunnelPatched()) {
			assert.match(dialogs[0]!, /Warning: R1 allows port 22 of a\.com, but the http\.request rule R2 also covers it/);
			assert.match(ok.details.warnings[0], /^R1 allows port 22 of a\.com/);
		} else assert.match(dialogs[0]!, /Warning: with HTTP inspection on, this installation refuses SSH/);
		// The planner's tunnels are decided by the same policy.
		const tunnel = await t.sandbox.options.tunnelJudge("a.com", 22, Buffer.from("SSH-2.0-x\r\n"));
		assert.equal(tunnel.allowed, false);
		assert.match(tunnel.reason, /http\.request rule R2 covers it/);
		const mode = (t.controller as any).bashMode();
		assert.equal(mode.inspect, true);
		// Until the sandbox inspects requests, the HTTP-ruled host is refused outright.
		assert.equal((await t.sandbox.judge!("a.com", 443)).allowed, false);
		// What the sandboxed bash tool does for one command (src/sandbox/bash.ts).
		await mode.sandbox.exec("echo hi", t.cwd, mode.fs, { onData: () => {} }, async () => ({ exitCode: 0 }), mode.inspect);
		assert.equal(t.sandbox.execs.at(-1)!.inspect, true, "the command asked the sandbox for inspection mode");
		assert.equal((await t.sandbox.judge!("a.com", 443)).allowed, true);
		assert.equal((await t.sandbox.requestJudge!({ host: "a.com", port: 443, method: "GET", target: "/c" })).allowed, true);
		const refused = await t.sandbox.requestJudge!({ host: "a.com", port: 443, method: "GET", target: "/c/../b/x" });
		assert.equal(refused.allowed, false);
		assert.ok(listBlocks(t.db(), t.runId()).some((b) => b.action === "http.request" && b.actor === "planner" && b.rule_id === "R2"));
		const { footerText } = await import("../src/ui/footer.ts");
		assert.match(footerText(t.db(), t.runId(), { phase: "idle" as never, maxWorkers: 2, shortcut: "ctrl+]" }), /policy v1 http/);
	} finally {
		await t.cleanup();
	}
});

test("constraint toggles from the panel create a new version, apply at once, reach the planner, and survive re-proposals", async () => {
	const t = await setup();
	try {
		const { ids } = await t.activate();
		approvePolicy(
			t.db(),
			t.runId(),
			[
				{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
				{ effect: "deny", action: "net.connect", host: "localhost", ports: "9090" },
				{ effect: "allow", action: "net.connect", host: "*", ports: "9090" },
			],
			["Keep request rates low.", "Do not lock out accounts."],
		);
		const version = getPolicy(t.db(), t.runId())!.version;
		assert.equal((await t.sandbox.judge!("127.0.0.1", 9090)).allowed, false);
		const sentBefore = t.pi.wakes().length;
		const result = (t.controller as any).applyConstraintToggles({ rules: { R2: true }, advisories: { "Keep request rates low.": true } });
		assert.equal(result.version, version + 1);
		const pv = getPolicy(t.db(), t.runId())!;
		assert.equal(pv.approval.method, "panel");
		assert.equal(pv.policy.rules[1]!.disabled, true);
		assert.deepEqual(pv.policy.advisories_off, ["Keep request rates low."]);
		assert.equal((await t.sandbox.judge!("127.0.0.1", 9090)).allowed, true, "the switched-off deny no longer applies");
		assert.deepEqual((t.controller as any).applyConstraintToggles({ rules: { R2: true }, advisories: {} }), {}, "no change, no new version");
		await sleep(80);
		const wake = t.pi.wakes().at(-1)!;
		assert.ok(t.pi.wakes().length > sentBefore, "the planner is woken");
		assert.match(wake.message.content, /The user changed the rules of engagement in the control panel \(now policy v\d+\): switched off: R2 deny  net\.connect localhost:9090; switched off: advisory "Keep request rates low\."/);
		assert.match(wake.message.content, /switched off by the user, not applied: R2 deny  net\.connect localhost:9090/);
		assert.doesNotMatch(wake.message.content, /advisory \(not enforced\): Keep request rates low/);
		assert.match(wake.message.content, /advisory \(not enforced\): Do not lock out accounts/);
		// The worker's view carries the same state.
		const { getAssignment } = await import("../src/core/overview.ts");
		const roe = (getAssignment(t.db(), ids[0]!, t.cwd) as any).rules_of_engagement;
		assert.equal(roe.rules.length, 2);
		assert.deepEqual(roe.advisories, ["Do not lock out accounts."]);
		// A later planner proposal with the same rule keeps it off.
		t.ctx.ui.confirm = async () => true;
		const tool = t.pi.tools.get("request_policy_approval");
		await tool.execute(
			"p2",
			{
				rules: [
					{ effect: "deny", action: "net.connect", host: "localhost", ports: "9090" },
					{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080,8081" },
				],
				advisories: ["Keep request rates low."],
				reason: "add port 8081",
			},
			undefined,
			undefined,
			t.ctx,
		);
		const next = getPolicy(t.db(), t.runId())!;
		assert.equal(next.policy.rules[0]!.disabled, true);
		assert.equal(next.policy.rules[1]!.disabled, undefined);
		assert.deepEqual(next.policy.advisories_off, ["Keep request rates low."]);
		// Switching it back on.
		(t.controller as any).applyConstraintToggles({ rules: { R1: false }, advisories: {} });
		assert.equal((await t.sandbox.judge!("127.0.0.1", 9090)).allowed, false);
	} finally {
		await t.cleanup();
	}
});

test("Constraints tab: shows rules and advisories, stages switches with Space, applies with a", async () => {
	const t = await setup();
	try {
		await t.activate();
		approvePolicy(
			t.db(),
			t.runId(),
			[
				{ effect: "allow", action: "net.connect", host: "a.com" },
				{ effect: "deny", action: "http.request", host: "a.com", paths: ["/b/**"], note: "user: stay out of /b" },
			],
			["Keep request rates low."],
		);
		const theme = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
		let renders = 0;
		const applied: unknown[] = [];
		const panel = new SecurityPanel({ requestRender: () => renders++, terminal: { rows: 60 } } as never, theme, t.db, t.runId, "ctrl+]", () => {}, {
			live: () => true,
			apply: (change) => {
				applied.push(change);
				return (t.controller as any).applyConstraintToggles(change);
			},
		});
		try {
			const text = () => panel.render(110).join("\n");
			panel.handleInput("7");
			let out = text();
			assert.match(out, /\[7 Constraints\]/);
			assert.match(out, /Policy v\d+ · sandbox enforced · HTTP inspection on/);
			assert.match(out, /› \[x\]  R1 allow net\.connect a\.com/);
			assert.match(out, /\[x\]  R2 deny  http\.request \* a\.com \/b\/\*\*/);
			assert.match(out, /\[x\]  Keep request rates low\./);
			assert.match(out, /Space on\/off · a apply · u undo/);
			assert.match(out, /Esc\/ctrl\+\] close/);
			// Select R2, look at its details, and switch it off (staged).
			panel.handleInput("j");
			panel.handleInput("\r");
			out = text();
			assert.match(out, /Refuses matching HTTP\(S\) requests to this destination/);
			assert.match(out, /Source: user: stay out of \/b/);
			panel.handleInput(" ");
			out = text();
			assert.match(out, /› \[ \]\* R2 deny  http\.request .*\(off\)/);
			assert.match(out, /1 change\(s\) marked \* are not applied yet/);
			assert.equal(applied.length, 0);
			assert.equal(getPolicy(t.db(), t.runId())!.policy.rules[1]!.disabled, undefined, "nothing changes before apply");
			// Undo, stage again together with the advisory, then apply.
			panel.handleInput("u");
			assert.doesNotMatch(text(), /not applied yet/);
			panel.handleInput(" ");
			panel.handleInput("j");
			panel.handleInput(" ");
			assert.match(text(), /2 change\(s\) marked \*/);
			panel.handleInput("a");
			out = text();
			assert.deepEqual(applied, [{ rules: { R2: true }, advisories: { "Keep request rates low.": true } }]);
			const pv = getPolicy(t.db(), t.runId())!;
			assert.equal(pv.policy.rules[1]!.disabled, true);
			assert.match(out, new RegExp(`Applied as policy v${pv.version}`));
			assert.match(out, /\[ \]  R2 deny  http\.request .*\(off\)/);
			assert.doesNotMatch(out, /HTTP inspection on/, "no active HTTP rule is left");
			assert.doesNotMatch(out, /not applied yet/);
		} finally {
			panel.dispose();
		}
		// Read-only when the panel does not show the live run of this session.
		const readOnly = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 60 } } as never, theme, t.db, t.runId, "ctrl+]", () => {}, { live: () => false, apply: () => ({ error: "x" }) });
		try {
			readOnly.handleInput("7");
			readOnly.handleInput(" ");
			const out = readOnly.render(110).join("\n");
			assert.match(out, /read-only/);
			assert.match(out, /Read-only: constraints can be changed only for the live run of this session/);
		} finally {
			readOnly.dispose();
		}
	} finally {
		await t.cleanup();
	}
});

test("the control panel shortcut defaults to a ctrl key", async () => {
	const t = await setup();
	try {
		assert.ok(t.pi.shortcuts.has("ctrl+]"), `registered: ${[...t.pi.shortcuts.keys()].join(", ")}`);
	} finally {
		await t.cleanup();
	}
});

// ── run management (docs/DESIGN.md §19) ─────────────────────────

/** A worker session file laid out as pi-subagents keeps it: <sessions>/<planner session>/<worker run>/run-0/session.jsonl. */
function workerSession(root: string, rid: string, usage: { input: number; output: number; cost: number }): string {
	const file = join(root, "planner-session", rid, "run-0", "session.jsonl");
	mkdirSync(dirname(file), { recursive: true });
	const message = { role: "assistant", usage: { input: usage.input, output: usage.output, cacheRead: 0, cacheWrite: 0, cost: { total: usage.cost } } };
	writeFileSync(file, [JSON.stringify({ type: "session" }), JSON.stringify({ type: "message", message }), JSON.stringify({ type: "message", message })].join("\n"));
	mkdirSync(join(root, "subagent-artifacts"), { recursive: true });
	writeFileSync(join(root, "subagent-artifacts", `${rid}_security-worker_meta.json`), "{}");
	return file;
}

test("usage is recorded per run: planner replies add up, a worker session counts once even when read again", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const reply = { role: "assistant", usage: { input: 10, output: 5, cacheRead: 100, cacheWrite: 0, cost: { total: 0.01 } } };
		await t.pi.fire("message_end", { message: reply }, t.ctx);
		await t.pi.fire("message_end", { message: reply }, t.ctx);
		await t.pi.fire("message_end", { message: { role: "user", content: "hi" } }, t.ctx);
		const file = workerSession(join(t.cwd, "sessions"), rids[0]!, { input: 1000, output: 200, cost: 0.5 });
		await t.complete(rids[0]!, { results: [{ sessionFile: file }] });
		(t.controller as any).recordWorkerUsage(findIntentBySubagentRun(t.db(), rids[0]!), file);
		const u = runUsage(t.db(), t.runId());
		assert.equal(u.recorded, true);
		assert.deepEqual([u.planner.turns, u.planner.input, u.planner.cacheRead], [2, 20, 200]);
		assert.deepEqual([u.workers.turns, u.workers.input, u.workerSessions], [2, 2000, 1], "a session read twice is not counted twice");
		assert.ok(Math.abs(u.total.cost - 1.02) < 1e-9);
	} finally {
		await t.cleanup();
	}
});

test("stop asks keep, delete, or cancel; delete asks yes/no, then removes the run, its files, and its worker sessions", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const runId = t.runId();
		const sessions = join(t.cwd, "sessions");
		const file = workerSession(sessions, rids[0]!, { input: 1, output: 1, cost: 0 });
		await t.complete(rids[0]!, { results: [{ sessionFile: file }] });
		mkdirSync(join(t.cwd, ".pi-security", "runs", String(runId), "intents", "9"), { recursive: true });
		const titles: string[] = [];
		t.ctx.ui.select = async (title: string, options: string[]) => {
			titles.push(title, ...options);
			return options[2];
		};
		await t.command("stop");
		assert.deepEqual(titles, [`Stop security review run #${runId}?`, "Stop and keep the run (partial report)", "Stop and delete the run", "Cancel (keep running)"]);
		assert.equal(getRun(t.db(), runId)!.status, "active", "cancel keeps it running");
		t.ctx.ui.select = async (_title: string, options: string[]) => options[1];
		let asked = "";
		t.ctx.ui.confirm = async (title: string, body: string) => {
			asked = `${title}\n${body}`;
			return false;
		};
		await t.command("stop");
		assert.match(asked, new RegExp(`Delete run #${runId}\\?\\nRemoves 0 finding\\(s\\), 0 fact\\(s\\), 2 intent\\(s\\)`));
		assert.equal(getRun(t.db(), runId)!.status, "active", "no keeps it running");
		t.ctx.ui.confirm = async () => true;
		await t.command("stop");
		assert.equal(getRun(t.db(), runId), undefined);
		assert.equal(existsSync(join(t.cwd, ".pi-security", "runs", String(runId))), false, "report and artifacts removed");
		assert.equal(existsSync(join(sessions, "planner-session", rids[0]!)), false, "worker session removed");
		assert.deepEqual(readdirSync(join(sessions, "subagent-artifacts")), [], "worker artifacts removed");
		assert.match(t.notes.at(-1)!, new RegExp(`run #${runId} deleted`));
		assert.equal((t.controller as any).runId, undefined);
		await t.command("next review");
		assert.ok(t.runId() > runId, "a new run starts");
	} finally {
		await t.cleanup();
	}
});

test("Runs tab: lists runs with status and usage, opens one in the other tabs, deletes after y, refuses the live run", async () => {
	const t = await setup();
	try {
		await t.activate();
		const first = t.runId();
		await t.pi.fire("message_end", { message: { role: "assistant", usage: { input: 1500, output: 20, cacheRead: 0, cacheWrite: 0, cost: { total: 2.5 } } } }, t.ctx);
		await t.command("stop");
		const old = createRun(t.db(), { request: "old run from an earlier version" });
		setRunStatus(t.db(), old.id, "completed", "system", "done");
		await t.command("second review");
		const second = t.runId();
		const theme = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
		const c = t.controller as any;
		const panel = new SecurityPanel(
			{ requestRender: () => {}, terminal: { rows: 60 } } as never,
			theme,
			t.db,
			t.runId,
			"ctrl+]",
			() => {},
			{
				live: (id) => c.runId === id && c.plannerMode(),
				apply: () => ({}),
				deletion: (id) => c.deletionMessage(id),
				remove: (id) => c.deleteRunFromPanel(id),
			},
			"Runs",
		);
		try {
			const text = () => panel.render(140).join("\n");
			let out = text();
			assert.match(out, /7 Constraints  \[8 Runs\]/);
			assert.match(out, new RegExp(`› #${second}\\s+scoping`));
			assert.match(out, /Usage {4}nothing recorded yet/, "the selected live run has no usage yet");
			panel.handleInput("d");
			assert.match(text(), /running in this session\. Use \/security-review stop/);
			panel.handleInput("\u001b[B");
			out = text();
			assert.match(out, new RegExp(`Run #${old.id} · completed`));
			assert.match(out, /not recorded \(this run predates usage tracking\)/);
			panel.handleInput("\u001b[B");
			out = text();
			assert.match(out, new RegExp(`Run #${first} · aborted · stopped by user`));
			assert.match(out, /Usage {4}in 1\.5k · out 20 · \$2\.50/);
			assert.match(out, /planner in 1\.5k · out 20 · \$2\.50 · 1 replies/);
			assert.match(out, /took \d+m \d\ds/);
			panel.handleInput("\r");
			out = text();
			assert.match(out, new RegExp(`Run #${first} · aborted · .* · viewing`));
			assert.match(out, /\[1 Overview\]/);
			panel.handleInput("8");
			assert.match(text(), new RegExp(`› #${first}\\s+aborted`), "the Runs tab returns to the run being viewed");
			panel.handleInput("d");
			out = text();
			assert.match(out, new RegExp(`Delete run #${first}\\?`));
			assert.match(out, /This cannot be undone/);
			panel.handleInput("n");
			assert.match(text(), new RegExp(`Run #${first} kept`));
			assert.ok(getRun(t.db(), first));
			panel.handleInput("d");
			panel.handleInput("y");
			out = text();
			assert.equal(getRun(t.db(), first), undefined);
			assert.doesNotMatch(out, new RegExp(`#${first}\\s+aborted`));
			assert.match(out, new RegExp(`run #${first} deleted`));
			assert.doesNotMatch(out, /viewing/, "the deleted run is no longer shown in the other tabs");

			// A short terminal: the run detail and the delete prompt stay inside the frame.
			for (const rows of [12, 16, 24]) {
				const small = new SecurityPanel({ requestRender: () => {}, terminal: { rows } } as never, theme, t.db, t.runId, "ctrl+]", () => {}, { live: () => false, apply: () => ({}), deletion: (id) => c.deletionMessage(id), remove: () => ({}) }, "Runs");
				try {
					assert.ok(small.render(80).length <= Math.max(11, Math.floor(rows * 0.85)), `detail at ${rows} rows: ${small.render(80).length} lines`);
					small.handleInput("d");
					const prompt = small.render(80);
					assert.ok(prompt.length <= Math.max(11, Math.floor(rows * 0.85)), `delete prompt at ${rows} rows: ${prompt.length} lines`);
					assert.match(prompt.join("\n"), /Delete run #\d+\?/);
					assert.match(prompt.join("\n"), /Press y to delete it/);
				} finally {
					small.dispose();
				}
			}
		} finally {
			panel.dispose();
		}
	} finally {
		await t.cleanup();
	}
});

test("stop ends the planner's turn and every running worker at once, and lists its choices one per line", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		t.ctx.idle = false;
		t.ctx.ui.select = async (_title: string, options: string[]) => options[2];
		await t.command("stop");
		assert.equal(t.aborted(), 0, "cancel leaves the planner alone");
		const menu = t.ctx.dialogs.at(-1)!.split("\n");
		assert.equal(menu.length, 6);
		assert.match(menu[1]!, /^│  → Stop and keep the run \(partial report\) +│$/);
		assert.match(menu[2]!, /^│ {4}Stop and delete the run +│$/);
		assert.match(menu[3]!, /^│ {4}Cancel \(keep running\) +│$/);
		assert.match(menu[4]!, /↑↓ choose · Enter confirm · Esc = Cancel/);

		t.ctx.ui.select = async (_title: string, options: string[]) => options[0];
		t.pi.rpcCalls.length = 0;
		await t.command("stop");
		assert.equal(t.aborted(), 1, "the turn in progress is aborted");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "stop").map((c) => c.params.id).sort(), [...rids].sort(), "both workers are told to stop");
		for (const id of ids) assert.equal(getNodeRow(t.db(), id)!.state, "cancelled");
		assert.equal(getRun(t.db(), t.runId())!.status, "aborted");
		// A worker that reports after the stop starts nothing.
		await t.complete(rids[0]!);
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0);

		// An idle session has no turn to abort.
		t.ctx.idle = true;
		await t.command("another review");
		await t.command("stop");
		assert.equal(t.aborted(), 1);
	} finally {
		await t.cleanup();
	}
});

test("stopping workers does not wait for one reply before asking the next", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const c = t.controller as any;
		const order: string[] = [];
		c.subagents.stop = async (rid: string) => {
			order.push(`ask ${rid}`);
			await sleep(20);
			order.push(`done ${rid}`);
			return { success: true };
		};
		await t.command("stop");
		assert.deepEqual(order, [`ask ${rids[0]}`, `ask ${rids[1]}`, `done ${rids[0]}`, `done ${rids[1]}`]);
	} finally {
		await t.cleanup();
	}
});

// docs/DESIGN.md §22: what happened in a real run. Workers finished while the planner was replying, and
// pi-subagents queued their notices into that run.
test("a worker notice that joins a planner run is replaced by a fresh wake", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const notice = (rid: string) => ({ role: "custom", customType: "subagent-notify", content: "Background task completed", display: true, details: { runs: [{ agent: "security-worker", runId: rid }] }, timestamp: 5 });
		await t.pi.fire("agent_start", {});
		// The planner creates an intent without knowing that a worker has just finished.
		const added = addIntents(t.db(), t.runId(), [{ title: "Planned on old state", objective: "x", done_when: "y", method: "source_review" }]).ids;
		await t.complete(rids[0]!);
		const first = await t.pi.fire("message_end", { message: notice(rids[0]!) });
		assert.equal(first.message.role, "custom");
		assert.equal(first.message.customType, "pi-security:wake");
		assert.equal(first.message.timestamp, 5);
		assert.match(first.message.content, new RegExp(`intent #${seqOf(t.db(), ids[0]!)}`));
		assert.match(first.message.content, new RegExp(`Not dispatched yet: intent #${seqOf(t.db(), added[0]!)}\\.`));
		assert.match(first.message.content, /cancel the others with stop_intent/);

		// A second notice with nothing new still gives the model something to read.
		const second = await t.pi.fire("message_end", { message: notice(rids[0]!) });
		assert.equal(second.message.customType, "pi-security:notice");
		assert.match(second.message.content, /nothing has changed since the last wake/);

		// Nothing is left for the end of the run or for after it.
		const settle = await t.pi.fire("agent_before_settle", { entries: [], outcome: "completed" });
		assert.equal(settle, undefined);
		await t.pi.fire("agent_settled", {});
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0);

		// Other messages are left alone, and so are notices when hiding is switched off.
		assert.equal(await t.pi.fire("message_end", { message: { role: "custom", customType: "subagent-notify", content: "x", details: { runs: [{ agent: "scout", runId: "other" }] } } }), undefined);
		assert.equal(await t.pi.fire("message_end", { message: { role: "assistant", content: [] } }), undefined);
		(t.controller as any).config.hideWorkerNotifications = false;
		assert.equal(await t.pi.fire("message_end", { message: notice(rids[1]!) }), undefined);
	} finally {
		await t.cleanup();
	}
});

test("the notice that starts a run is answered once, and a notice after the run ended becomes a neutral line", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const notice = { role: "custom", customType: "subagent-notify", content: "Background task completed", details: { runs: [{ agent: "security-worker", runId: rids[0] }] } };
		await t.complete(rids[0]!);
		const { result } = await t.startTurn({ messageType: "custom", message: notice });
		assert.equal(result.message.customType, "pi-security:wake");
		assert.equal(await t.pi.fire("message_end", { message: notice }), undefined, "before_agent_start already added the wake");

		await t.command("stop");
		const late = await t.pi.fire("message_end", { message: { ...notice } });
		assert.equal(late.message.customType, "pi-security:notice");
		assert.match(late.message.content, /run that has ended/);
	} finally {
		await t.cleanup();
	}
});

// docs/DESIGN.md §23: a planner once sent the reason as "\uc810\uac80…", and the approval dialog and the panel showed it that way.
test("request_policy_approval restores written-out unicode escapes before showing and storing the policy", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		t.ctx.ui.confirm = async () => true;
		const tool = t.pi.tools.get("request_policy_approval");
		const rules = [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8585", note: "\\uac80\\ud1a0 \\ub300\\uc0c1 lab" }];
		const ok = await tool.execute("p1", { rules, reason: "CTF lab \\uc810\\uac80(run #1)", advisories: ["\\uc694\\uccad \\uc18d\\ub3c4\\ub97c \\ub0ae\\uac8c"] }, undefined, undefined, t.ctx);
		assert.equal(ok.details.approved, true);
		assert.match(t.ctx.dialogs.at(-1)!, /Purpose {2,}│\n│ {3}CTF lab 점검\(run #1\)/);
		assert.match(t.ctx.dialogs.at(-1)!, /R1  allow  net\.connect  localhost:8585  검토 대상 lab/);
		assert.doesNotMatch(t.ctx.dialogs.at(-1)!, /\\u[0-9a-f]{4}/);
		const saved = getPolicy(t.db(), t.runId())!;
		assert.equal(saved.reason, "CTF lab 점검(run #1)");
		assert.equal(saved.policy.rules[0]!.note, "검토 대상 lab");
		assert.deepEqual(saved.policy.advisories, ["요청 속도를 낮게"]);
	} finally {
		await t.cleanup();
	}
});

// docs/DESIGN.md §25: one language per run, taken from the request unless the setting names one.
test("a run's language comes from the request; the planner is told it after define_run and each worker in its task", async () => {
	const t = await setup();
	try {
		await t.command("샘플 서비스의 접근 통제를 점검해 주세요");
		assert.deepEqual(getRunLanguage(t.db(), t.runId()), { name: "Korean", fixed: false });
		// Scoping: the planner follows the user and is asked to name the language.
		const scoping = await t.startTurn({ messageType: "user", prompt: "x" });
		assert.match(scoping.opts.sections.security_review_planner, /in the language the user writes in, and pass that language's English name as language to define_run/);
		assert.match(scoping.opts.sections.security_review_planner, /Korean style: /, "a Korean request gets the style rules before define_run");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }], language: "Japanese" } as never);
		const active = await t.startTurn({ messageType: "user", prompt: "x" });
		assert.match(active.opts.sections.security_review_planner, /in Japanese, whatever language other text is in/);
		assert.doesNotMatch(active.opts.sections.security_review_planner, /Korean style: /, "the declared language replaces the detected one");
		const { ids } = addIntents(t.db(), t.runId(), [{ title: "アクセス制御の確認", objective: "o", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("c1", { intent_ids: seqsOf(t.db(), ids) });
		const spawn = t.pi.rpcCalls.find((c) => c.method === "spawn")!;
		assert.match(spawn.params.task, /Output language: Japanese\./);
		assert.equal(spawn.params.extensionBindings["pi-security/1"].outputLanguage, undefined, "the worker reads the language from the run");
		await t.command("stop");

		// The setting fixes the language whatever the request and the planner say.
		(t.controller as any).config.outputLanguage = "Korean";
		await t.command("Review the sample service");
		assert.deepEqual(getRunLanguage(t.db(), t.runId()), { name: "Korean", fixed: true });
		const fixed = await t.startTurn({ messageType: "user", prompt: "x" });
		assert.match(fixed.opts.sections.security_review_planner, /in Korean, whatever language other text is in/);
		assert.match(fixed.opts.sections.security_review_planner, /Korean style: /);
	} finally {
		await t.cleanup();
	}
});

test("browser.use: checked before the dialog, shown with its notes, and gives later workers the browser agent and binding", async () => {
	let available = false;
	const tests: boolean[] = [];
	let testResult: string | undefined = "browser self-test: an allowed page did not load";
	const t = await setup({
		browser: {
			availability: () => (available ? { ok: true, version: "test" } : { ok: false, reason: "the headless Chromium is not downloaded" }),
			selfTest: async (_sandbox, inspect) => {
				tests.push(inspect);
				return testResult;
			},
		},
	});
	try {
		await t.command("Review the sample service");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["behavioral_test"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const { ids } = addIntents(t.db(), t.runId(), [{ title: "Map the service", objective: "o1", done_when: "map recorded", method: "behavioral_test" }]);
		await t.pi.tools.get("dispatch_intents").execute("d1", { intent_ids: seqsOf(t.db(), ids) });
		const first = t.pi.rpcCalls.filter((c) => c.method === "spawn");
		assert.equal(first.length, 1);
		assert.ok(first.every((c) => c.params.agent === "security-worker" && !c.params.extensionBindings["pi-security/1"].browser), "no browser before browser.use");
		const tool = t.pi.tools.get("request_policy_approval");
		const rules = [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
			{ effect: "allow", action: "browser.use" },
		];
		await assert.rejects(tool.execute("b1", { rules, reason: "SPA" }, undefined, undefined, t.ctx), /browser\.use cannot be approved: the headless Chromium is not downloaded/);
		available = true;
		await assert.rejects(tool.execute("b2", { rules, reason: "SPA" }, undefined, undefined, t.ctx), /browser\.use cannot be approved: browser self-test/);
		await assert.rejects(tool.execute("b3", { rules: [{ effect: "allow", action: "browser.use", host: "a.com" }], reason: "SPA" }, undefined, undefined, t.ctx), /browser\.use has no destination fields/);
		testResult = undefined;
		const shown = t.ctx.dialogs.length;
		const ok = await tool.execute("b4", { rules, reason: "the admin UI is a single-page app" }, undefined, undefined, t.ctx);
		assert.equal(ok.details.approved, true);
		assert.equal(t.ctx.dialogs.length, shown + 1);
		assert.match(t.ctx.dialogs.at(-1)!, /allow  browser\.use +workers may use a headless browser  new/);
		assert.match(t.ctx.dialogs.at(-1)!, /Browser is allowed for workers/);
		assert.deepEqual(tests, [false, false], "self-test in the proxy mode the policy needs, once per attempt that reached it");
		// Re-approving with the browser still allowed does not test again.
		await tool.execute("b5", { rules: [...rules, { effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }], reason: "9090 too" }, undefined, undefined, t.ctx);
		assert.equal(tests.length, 2);

		const { ids: more } = addIntents(t.db(), t.runId(), [{ title: "Check the SPA", objective: "o3", done_when: "d", method: "behavioral_test" }]);
		await t.pi.tools.get("dispatch_intents").execute("d2", { intent_ids: seqsOf(t.db(), more) });
		const spawn = t.pi.rpcCalls.filter((c) => c.method === "spawn").at(-1)!;
		assert.equal(spawn.params.agent, "security-worker-browser");
		assert.deepEqual(spawn.params.extensionBindings["pi-security/1"].browser, { commandTimeoutSeconds: 60, idleTimeoutSeconds: 600 });
		assert.ok(ids.length);
		// The browser agent's name is taken off attention messages and summaries like the plain worker's.
		const rid = t.pi.rpcCalls.length && findRid(t, more[0]!);
		t.pi.events.emit("subagent:control-event", { source: "async", event: { type: "needs_attention", runId: rid, agent: "security-worker-browser", reason: "tool_open_threshold", message: "security-worker-browser has had tool 'browser' open for 90s", ts: Date.now() } });
		await sleep(40);
		assert.equal(getNodeRow(t.db(), more[0]!)!.body.attention.message, "has had tool 'browser' open for 90s");
		t.pi.events.emit("subagent:async-complete", { id: rid, success: true, state: "complete", summary: "security-worker-browser: checked the app" });
		await sleep(40);
		assert.equal(getNodeRow(t.db(), more[0]!)!.body.completion.summary, "checked the app");
		const turn = await t.startTurn();
		assert.match(turn.opts.sections.security_review_planner!, /Workers can drive a headless browser/);
		assert.ok(turn.opts.selectedTools.includes("request_user_login"));
		// Without the browser installed, the planner is told not to propose it.
		available = false;
		const off = await t.startTurn();
		assert.match(off.opts.sections.security_review_planner!, /No browser is available for workers on this machine \(the headless Chromium is not downloaded\)/);
	} finally {
		await t.cleanup();
	}
});

test("request_user_login refuses without browser.use and when the user declines", async () => {
	const t = await setup({ browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined } });
	try {
		await t.activate();
		const login = t.pi.tools.get("request_user_login");
		await assert.rejects(login.execute("l1", { name: "alice", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx), /does not allow the browser/);
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "browser.use" }]);
		await assert.rejects(login.execute("l2", { name: "../x", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx), /name must be/);
		await assert.rejects(login.execute("l3", { name: "alice", url: "javascript:alert(1)", reason: "MFA" }, undefined, undefined, t.ctx), /url must start with/);
	} finally {
		await t.cleanup();
	}
});

test("request_user_login: the user can let hosts outside the policy through; the planner gets them to request once", async () => {
	const calls: any[] = [];
	const login = async (o: any) => {
		calls.push(o);
		assert.equal(await o.waitForUser(), true);
		return {
			saved: true,
			file: join(o.dir, `${o.name}.json`),
			cookies: [{ domain: "app.test", count: 2 }],
			origins: 1,
			refused: [],
			observed: o.observe ? [{ host: "idp.test", port: 443, count: 4 }, { host: "cdn.test", port: 443, count: 9 }] : [],
			placement: "outside" as const,
		};
	};
	const t = await setup({ browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined, login } });
	try {
		await t.activate();
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "net.connect", host: "app.test" }, { effect: "allow", action: "browser.use" }]);
		const tool = t.pi.tools.get("request_user_login");
		assert.match(tool.description, /observed_hosts/);
		// First choice: let other hosts through for this login.
		const first = (await tool.execute("l1", { name: "alice", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.equal(calls[0].observe, true);
		const dialog = t.ctx.dialogs.find((d: string) => d.includes("Open the login window?"))!;
		assert.match(dialog, /for this window only, such hosts are let/);
		assert.match(dialog, /deny rule names stay refused/);
		assert.deepEqual(first.observed_hosts, [{ host: "idp.test", port: 443, count: 4 }, { host: "cdn.test", port: 443, count: 9 }]);
		assert.match(first.next, /in ONE request_policy_approval call/);
		const event = t.db().prepare("SELECT summary FROM run_events WHERE kind = 'user_login' ORDER BY id DESC LIMIT 1").get() as { summary: string };
		assert.match(event.summary, /let through for this window only \(the user's choice\): idp\.test:443, cdn\.test:443/);
		// Second choice: the policy's rules only.
		const select = t.ctx.ui.select;
		t.ctx.ui.select = async (title: string, options: string[]) => (options.length === 3 ? options[1] : select(title, options));
		const second = (await tool.execute("l2", { name: "bob", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.equal(calls[1].observe, false);
		assert.equal(second.observed_hosts, undefined);
		assert.doesNotMatch(second.next, /request_policy_approval/);
		// Third: no.
		t.ctx.ui.select = async (title: string, options: string[]) => (options.length === 3 ? options[2] : select(title, options));
		const third = (await tool.execute("l3", { name: "carol", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.equal(third.saved, false);
		assert.equal(calls.length, 2);
	} finally {
		await t.cleanup();
	}
});

function findRid(t: { db: () => any }, intentId: number): string {
	return getNodeRow(t.db(), intentId)!.body.subagent.runId as string;
}

test("when the browser worker agent cannot be registered, browser.use is refused instead of silently giving workers no browser", async () => {
	const cwd = mkdtempSync(join(tmpdir(), "pisec-ctl-"));
	const pi = new FakePi();
	pi.mcpToolNames = [...PLANNER_TOOL_NAMES];
	pi.agentFail.add("security-worker-browser");
	const controller = new SecurityReviewController(pi as any, { sandboxFactory: () => new FakeSandbox() as any, browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined } });
	controller.install();
	const { ctx } = fakeCtx(cwd);
	await pi.fire("session_start", {}, ctx);
	try {
		await pi.commands.get("security-review").handler("Review the sample service", ctx);
		await assert.rejects(
			pi.tools.get("request_policy_approval").execute("b1", { rules: [{ effect: "allow", action: "browser.use" }], reason: "SPA" }, undefined, undefined, ctx),
			/browser\.use cannot be approved: the browser worker agent could not be registered with pi-subagents \(security-worker-browser refused by fake\)/,
		);
		const o = { sections: {} as Record<string, string>, selectedTools: ["read", "bash"] };
		await pi.fire("before_agent_start", { messageType: "user", systemPromptOptions: o }, ctx);
		assert.match(o.sections.security_review_planner!, /No browser is available for workers/);
	} finally {
		await pi.fire("session_shutdown", {}, ctx);
		rmSync(cwd, { recursive: true, force: true });
	}
});

test("/security-review web serves this directory's records without a run, and a run starts it too (docs/web-ui/ARCHITECTURE.md §3)", async () => {
	const { currentWebServer } = await import("../src/web/host.ts");
	const t = await setup();
	try {
		await t.command("web");
		const note = t.notes.find((n) => n.includes("web UI started"))!;
		const link = /http:\/\/127\.0\.0\.1:\d+\/#c=[\w-]+/.exec(note)?.[0];
		assert.ok(link, note);
		const origin = link!.split("/#")[0]!;
		const code = link!.split("#c=")[1]!;
		const session = await fetch(`${origin}/api/session`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code }) });
		const { token } = (await session.json()) as { token: string };
		const meta = (await (await fetch(`${origin}/api/meta`, { headers: { authorization: `Bearer ${token}` } })).json()) as { has_records: boolean; default_run: number | null };
		assert.deepEqual([meta.has_records, meta.default_run], [false, null], "no records yet, and no run needed");
		await t.command("web stop");
		assert.equal(currentWebServer(t.cwd), undefined);
		assert.ok(t.notes.some((n) => n.includes("the web UI stopped")));
		await t.command("Review the sample service");
		assert.ok(currentWebServer(t.cwd)?.running, "starting a run starts the web UI");
		assert.equal(t.notes.filter((n) => n.includes("web UI started")).length, 2);
	} finally {
		await t.cleanup();
	}
	const { currentWebServer: after } = await import("../src/web/host.ts");
	assert.equal(after(t.cwd), undefined, "pi quitting stops it");
});

// ── pause and resume (docs/DESIGN.md §31) ─────────────────────────────

test("pause interrupts every worker and holds its intent; nothing runs or wakes the planner until resume", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const third = addIntents(t.db(), t.runId(), [{ title: "Third", objective: "o3", done_when: "d", method: "source_review" }]).ids[0]!;
		await t.pi.tools.get("dispatch_intents").execute("c2", { intent_ids: seqsOf(t.db(), [third]) });
		assert.equal(getNodeRow(t.db(), third)!.state, "queued", "no free slot");
		t.ctx.idle = false;
		t.pi.rpcCalls.length = 0;
		await t.command("pause");
		assert.equal(t.aborted(), 1, "the planner's turn ends");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id).sort(), [...rids].sort(), "interrupted, not stopped");
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "stop").length, 0);
		assert.ok(isPaused(getRun(t.db(), t.runId())), "the run is paused");
		for (const id of ids) {
			const n = getNodeRow(t.db(), id)!;
			assert.equal(n.state, "queued");
			assert.deepEqual([n.body.hold.mode, n.body.hold.run_id], ["session", rids[ids.indexOf(id)]]);
		}
		assert.match(t.notes.at(-1)!, /run #\d+ paused\. 2 workers stopped, their sessions are kept\. \/security-review resume \[message\] continues it\./);
		// The interrupted workers report; that is the pause, not a failure, and nothing starts.
		t.ctx.idle = true;
		for (const rid of rids) await t.complete(rid, { success: false, state: "paused" });
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0, "no wake while paused");
		assert.equal(getNodeRow(t.db(), third)!.state, "queued", "the queue does not move while paused");
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "spawn").length, 0);
		// No planner turn: tools are dropped, and a worker notice starts nothing even when notices are shown.
		const { opts } = await t.startTurn();
		assert.ok(!opts.selectedTools.includes("dispatch_intents"), "the planner is off while paused");
		(t.controller as any).config.hideWorkerNotifications = false;
		await t.startTurn({ messageType: "custom", message: { role: "custom", customType: "subagent-notify", content: "paused", details: { runs: [{ agent: "security-worker", runId: rids[0] }] } } });
		assert.equal(t.aborted(), 2, "the notice's turn is aborted");
		await t.command("new review");
		assert.match(t.notes.at(-1)!, /run #\d+ is paused\. Use \/security-review resume to continue it, or \/security-review stop/, "a paused run is still the directory's run");
		await t.command("pause");
		assert.match(t.notes.at(-1)!, /already paused/);

		// Resume with a message: the sessions are revived first, then the queue moves.
		t.pi.rpcCalls.length = 0;
		await t.command("resume Check the invoice download first.");
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		const revived = t.pi.rpcCalls.filter((c) => c.method === "resume");
		assert.deepEqual(revived.map((c) => c.params.id).sort(), [...rids].sort(), "each worker's own session");
		assert.match(revived[0]!.params.message, /paused the review run and has resumed it\. Continue intent #\d+ where you stopped/);
		for (const id of ids) {
			const n = getNodeRow(t.db(), id)!;
			assert.equal(n.state, "running");
			assert.equal(n.body.hold, null);
			assert.equal(n.body.resumes.at(-1).previous_run_id, rids[ids.indexOf(id)]);
		}
		assert.equal(getNodeRow(t.db(), third)!.state, "queued", "two slots, two continued workers");
		const note = t.pi.sent.filter((m) => m.message.customType === "pi-security:resume").at(-1)!;
		assert.match(note.message.content, /they are not failures/);
		assert.match(note.message.content, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service": continues in its worker's session`));
		assert.match(note.message.content, /The user's message follows/);
		assert.equal(note.options.triggerTurn, false, "the user's message starts the turn");
		assert.equal(t.pi.userMessages.at(-1), "Check the invoice download first.");
		const { opts: after } = await t.startTurn();
		assert.ok(after.selectedTools.includes("dispatch_intents"), "the planner works again");
	} finally {
		await t.cleanup();
	}
});

/** A worker session that ended in a model API error, as pi writes it. */
function failedSession(cwd: string, name: string, errorMessage: string): string {
	const file = join(cwd, `${name}.jsonl`);
	const ts = (m: number) => new Date(Date.UTC(2026, 0, 1, 0, m)).toISOString();
	writeFileSync(
		file,
		[
			{ type: "message", timestamp: ts(0), message: { role: "assistant", stopReason: "toolUse", content: [{ type: "toolCall", name: "bash" }] } },
			{ type: "message", timestamp: ts(1), message: { role: "toolResult", content: [] } },
			{ type: "message", timestamp: ts(2), message: { role: "assistant", stopReason: "error", errorMessage, content: [] } },
		]
			.map((r) => JSON.stringify(r))
			.join("\n"),
	);
	return file;
}

test("a model API error in a worker pauses the run: its intent waits in its session, the others are interrupted, and nothing wakes the planner", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		t.pi.rpcCalls.length = 0;
		const file = failedSession(t.cwd, "w1", "429 rate_limit_error: this request would exceed the rate limit");
		await t.complete(rids[0]!, { success: false, state: "failed", summary: "The model call failed.", results: [{ sessionFile: file, error: "429" }] });
		await sleep(60);
		const run = getRun(t.db(), t.runId())!;
		assert.ok(isPaused(run), "the run is paused");
		const first = getNodeRow(t.db(), ids[0]!)!;
		assert.equal(first.state, "queued", "held, not failed");
		assert.deepEqual([first.body.hold.mode, first.body.hold.run_id, first.body.hold.failure.cause], ["session", rids[0], "provider_error"]);
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id), [rids[1]], "the other worker is interrupted");
		assert.equal(getNodeRow(t.db(), ids[1]!)!.body.hold.mode, "session");
		assert.equal(t.pi.wakes().length, 0, "the planner is not woken");
		const events = (t.db().prepare("SELECT actor, summary FROM run_events WHERE run_id = ? AND kind = 'run_status' ORDER BY id DESC LIMIT 1").get(t.runId()) as { actor: string; summary: string });
		assert.equal(events.actor, "system");
		assert.match(events.summary, /^run paused: the model API failed for the worker of intent #\d+: 429 rate_limit_error/);
		assert.deepEqual([pauseReason(t.db(), t.runId())!.failure, runStatus(t.db(), t.runId()).pause!.failure], [true, true]);
		assert.match(t.notes.at(-1)!, /run #\d+ paused: the model API failed for the worker of intent #\d+: 429 rate_limit_error.*\. 1 worker stopped, its session is kept\. \/security-review resume \[message\] continues it when the cause is gone\./);
		// The interrupted worker reports; a second worker failing the same way while paused is held the same way.
		await t.complete(rids[1]!, { success: false, state: "paused" });
		assert.equal(t.pi.wakes().length, 0);
		// Nothing resumes by itself.
		await sleep(80);
		assert.ok(isPaused(getRun(t.db(), t.runId())));
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "resume" || c.method === "spawn").length, 0);
		// /security-review resume: both continue in their own sessions; the failed one is told why it stopped.
		t.pi.rpcCalls.length = 0;
		await t.command("resume");
		const revived = t.pi.rpcCalls.filter((c) => c.method === "resume");
		assert.deepEqual(revived.map((c) => c.params.id).sort(), [...rids].sort());
		assert.match(revived.find((c) => c.params.id === rids[0])!.params.message, /paused because the model API failed, and the user has resumed it\. Continue intent #\d+ where you stopped/);
		assert.match(revived.find((c) => c.params.id === rids[1])!.params.message, /The user paused the review run and has resumed it/);
		for (const id of ids) assert.equal(getNodeRow(t.db(), id)!.state, "running");
	} finally {
		await t.cleanup();
	}
});

test("workers that fail on the model API at the same moment are all held in their sessions, and the run pauses once", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const a = failedSession(t.cwd, "a", "502 Bad Gateway");
		const b = failedSession(t.cwd, "b", "502 Bad Gateway");
		t.pi.events.emit("subagent:async-complete", { id: rids[0], success: false, state: "failed", summary: "failed", results: [{ sessionFile: a, error: "502" }] });
		t.pi.events.emit("subagent:async-complete", { id: rids[1], success: false, state: "failed", summary: "failed", results: [{ sessionFile: b, error: "502" }] });
		await sleep(80);
		for (const id of ids) {
			const n = getNodeRow(t.db(), id)!;
			assert.equal(n.state, "queued");
			assert.equal(n.body.hold.mode, "session");
		}
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.hold.failure.cause, "provider_error");
		const paused = t.db().prepare("SELECT COUNT(*) n FROM run_events WHERE run_id = ? AND summary LIKE 'run paused:%'").get(t.runId()) as { n: number };
		assert.equal(paused.n, 1, "paused once");
		assert.equal(t.pi.wakes().length, 0);
	} finally {
		await t.cleanup();
	}
});

test("a model API error in the planner pauses the run once pi has given up; what it had not been told is told after resume", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.pi.fire("agent_start", {}, t.ctx);
		// A worker finishes while the planner's request keeps failing.
		await t.complete(rids[0]!);
		await t.pi.fire("message_end", { message: { role: "assistant", stopReason: "error", errorMessage: "502 Bad Gateway", content: [] } }, t.ctx);
		t.pi.rpcCalls.length = 0;
		assert.equal(await t.pi.fire("agent_before_settle", { outcome: "error", entries: [] }, t.ctx), undefined, "the failed run is not continued");
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "not before the run has settled");
		await t.pi.fire("agent_settled", { aborted: false }, t.ctx);
		assert.ok(isPaused(getRun(t.db(), t.runId())));
		assert.equal(pauseReason(t.db(), t.runId())!.reason, "the model API failed for the planner: 502 Bad Gateway");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id), [rids[1]], "the running worker stops");
		assert.equal(t.aborted(), 0, "the planner had already ended");
		assert.match(t.notes.at(-1)!, /paused: the model API failed for the planner: 502 Bad Gateway\. 1 worker stopped/);
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0, "nothing is sent while paused");
		// Resume: the finished worker's result reaches the planner with the turn that follows.
		await t.command("resume");
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		const settle = (await t.pi.fire("agent_before_settle", { outcome: "completed", entries: [] }, t.ctx)) as { entries: Array<{ content: string }>; continue: boolean };
		assert.equal(settle.continue, true);
		assert.match(settle.entries.at(-1)!.content, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" -> done`));
	} finally {
		await t.cleanup();
	}
});

test("a planner reply that failed and was retried with success does not pause the run; nor does an error with pausing off", async () => {
	const t = await setup();
	try {
		await t.activate();
		await t.pi.fire("agent_start", {}, t.ctx);
		await t.pi.fire("message_end", { message: { role: "assistant", stopReason: "error", errorMessage: "429", content: [] } }, t.ctx);
		await t.pi.fire("message_end", { message: { role: "assistant", stopReason: "stop", content: [] } }, t.ctx);
		await t.pi.fire("agent_before_settle", { outcome: "completed", entries: [] }, t.ctx);
		await t.pi.fire("agent_settled", { aborted: false }, t.ctx);
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "the retry succeeded");
		(t.controller as any).config.pauseOnProviderError = false;
		await t.pi.fire("agent_start", {}, t.ctx);
		await t.pi.fire("message_end", { message: { role: "assistant", stopReason: "error", errorMessage: "429", content: [] } }, t.ctx);
		await t.pi.fire("agent_before_settle", { outcome: "error", entries: [] }, t.ctx);
		await t.pi.fire("agent_settled", { aborted: false }, t.ctx);
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "off");
	} finally {
		await t.cleanup();
	}
});

test("a worker that cannot be interrupted is stopped, and a new worker takes its intent over on resume", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		t.pi.rpcFail.add("interrupt");
		await t.command("pause");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "stop").map((c) => c.params.id).sort(), [...rids].sort());
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.hold.mode, "restart");
		assert.match(t.notes.at(-1)!, /2 workers stopped \(0 keep their session\)/);
		t.pi.rpcFail.delete("interrupt");
		t.pi.rpcCalls.length = 0;
		await t.command("resume");
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "resume").length, 0);
		const spawned = t.pi.rpcCalls.filter((c) => c.method === "spawn");
		assert.equal(spawned.length, 2);
		assert.match(spawned[0]!.params.task, /its worker was stopped when the user paused the run\.\nWhat it recorded is in already_recorded/);
		assert.match(getNodeRow(t.db(), ids[0]!)!.body.resumes.at(-1).message, /started again after a pause/);
		const note = t.pi.sent.filter((m) => m.message.customType === "pi-security:resume").at(-1)!;
		assert.match(note.message.content, /started again with a new worker, which reads what was already recorded/);
		assert.equal(note.options.triggerTurn, true, "without a message the note starts the turn");
	} finally {
		await t.cleanup();
	}
});

test("workers stopped from outside pause the run once the planner is not in a turn, and resume continues them", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		// pi-subagents' "stop all" while the planner is replying; the planner is then stopped with Esc.
		await t.pi.fire("agent_start", {}, t.ctx);
		for (const rid of rids) await t.complete(rid, { success: false, state: "stopped", stopped: true });
		await sleep(60);
		for (const id of ids) assert.deepEqual([getNodeRow(t.db(), id)!.state, getNodeRow(t.db(), id)!.body.hold.mode], ["queued", "restart"], "held, not failed");
		assert.equal(t.pi.wakes().length, 0, "the planner is not woken for a stop");
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "not while the planner is in a turn");
		await t.pi.fire("agent_settled", { aborted: true }, t.ctx);
		assert.ok(isPaused(getRun(t.db(), t.runId())), "paused once it settles");
		assert.match(t.notes.at(-1)!, /paused: its workers were stopped/);
		t.pi.rpcCalls.length = 0;
		await t.command("resume");
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "spawn").length, 2, "new workers: stopped sessions cannot be revived");
		for (const id of ids) assert.equal(getNodeRow(t.db(), id)!.state, "running");
	} finally {
		await t.cleanup();
	}
});

test("pause also stops a worker that already reported its outcome; its intent ends with that outcome", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const db = t.db();
		db.prepare("UPDATE nodes SET body = json_set(body, '$.outcome', json('{\"outcome\":\"done\",\"summary\":\"s\"}')) WHERE id = ?").run(ids[1]);
		await t.command("pause");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id).sort(), [...rids].sort(), "both stop");
		assert.equal(getNodeRow(db, ids[1]!)!.state, "running", "not held");
		assert.match(t.notes.at(-1)!, /1 worker stopped, its session is kept\./);
		await t.complete(rids[1]!, { success: false, state: "paused" });
		assert.equal(getNodeRow(db, ids[1]!)!.state, "done", "ends with the outcome it reported");
		await sleep(60);
		assert.equal(t.pi.wakes().length, 0);
	} finally {
		await t.cleanup();
	}
});

test("a stop the planner asked for (stop_intent) still cancels; a worker that finished its intent still completes", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.pi.tools.get("stop_intent").execute("s", { intent_id: seqOf(t.db(), ids[0]), reason: "not needed" });
		await t.complete(rids[0]!, { success: false, state: "stopped", stopped: true });
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "cancelled");
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		await t.complete(rids[1]!);
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "done");
	} finally {
		await t.cleanup();
	}
});

test("resume continues a run whose workers were stopped before pause existed", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		// How such a run was left: its intents failed with the stop, and the planner did not follow them up.
		finalizeIntent(t.db(), ids[0]!, "failed", { completion: { success: false, state: "stopped", summary: "stopped" } }, "system", "stopped");
		finalizeIntent(t.db(), ids[1]!, "failed", { completion: { success: false, state: "failed", summary: "the model API errored" } }, "system", "failed");
		(t.controller as any).runToIntent.clear();
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		t.pi.rpcCalls.length = 0;
		await t.command("resume");
		const spawned = t.pi.rpcCalls.filter((c) => c.method === "spawn");
		assert.equal(spawned.length, 1, "only the intent its stop ended");
		assert.match(spawned[0]!.params.task, new RegExp(`intent #${seqOf(t.db(), ids[0]!)}`));
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "running");
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "failed", "a real failure is left to the planner");
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.resumes.at(-1).previous_run_id, rids[0]);
		assert.ok(t.pi.sent.some((m) => m.message.customType === "pi-security:resume"));
	} finally {
		await t.cleanup();
	}
});

test("stop ends a paused run; the paused time is not run time", async () => {
	const t = await setup();
	try {
		const { ids } = await t.activate();
		await t.command("pause");
		const paused = getRun(t.db(), t.runId())!;
		assert.equal(workingMs(paused, Date.parse(paused.paused_at!) + 60_000), workingMs(paused, Date.parse(paused.paused_at!)), "the clock stops");
		await sleep(30);
		t.ctx.ui.select = async (_title: string, options: string[]) => options[0];
		await t.command("stop");
		const run = getRun(t.db(), t.runId())!;
		assert.equal(run.status, "aborted");
		assert.equal(run.paused_at, null);
		assert.ok(run.paused_ms! >= 25, "the pause is counted as paused time");
		for (const id of ids) assert.equal(getNodeRow(t.db(), id)!.state, "cancelled");
	} finally {
		await t.cleanup();
	}
});

test("a paused run found at session start stays paused; the control panel shortcut starts the web UI", async () => {
	const { currentWebServer } = await import("../src/web/host.ts");
	const t = await setup();
	try {
		await t.activate();
		await t.command("pause");
		const c = t.controller as any;
		c.onShutdown();
		await t.pi.fire("session_start", {}, t.ctx);
		assert.ok(isPaused(getRun(t.db(), t.runId())));
		assert.match(t.notes.at(-1)!, /is paused\. \/security-review resume \[message\] continues it/);
		const { opts } = await t.startTurn();
		assert.ok(!opts.selectedTools.includes("dispatch_intents"));
		assert.equal(currentWebServer(t.cwd)?.running, true, "the run started it");
		await t.command("web stop");
		assert.equal(currentWebServer(t.cwd), undefined);
		await (t.pi.shortcuts.get(c.config.panelShortcut) as any).handler(t.ctx);
		assert.equal(currentWebServer(t.cwd)?.running, true, "opening the panel starts it, quietly");
		assert.ok(!t.notes.at(-1)!.includes("web UI started"));
	} finally {
		await t.cleanup();
	}
});

test("continue reopens the ended run with the user's instruction; stop before the confirmation leaves it as it was", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		for (const rid of rids) await t.complete(rid);
		for (const g of listGoals(t.db(), t.runId())) abandonGoal(t.db(), t.runId(), g.id, "test");
		await (t.controller as any).finishRun("completed", "all goals resolved", false);
		const run = getRun(t.db(), t.runId())!;
		const reportFile = join(t.cwd, run.report_path!);
		const report = readFileSync(reportFile, "utf8");
		assert.match(t.notes.at(-1)!, /completed/);
		await t.command("continue");
		assert.match(t.notes.at(-1)!, /run #\d+ is completed: say what to do next, as in \/security-review continue <message>\./);
		const sent = t.pi.sent.length;
		await t.command("continue Also check the admin API, using finding #3 of run #9");
		assert.equal(getRun(t.db(), run.id)!.status, "scoping");
		// Every earlier goal is resolved, and the run does not end again before the user confirmed what it adds.
		const notes = t.notes.length;
		await (t.controller as any).checkCompletion();
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}run_overview`, isError: false });
		await sleep(20);
		assert.equal(getRun(t.db(), run.id)!.status, "scoping", "not completed again");
		assert.equal(t.notes.length, notes);
		assert.match(t.notes.at(-1)!, /run #\d+ \(completed\) continued in this session\. The planner drafts what your message adds and asks you to confirm it; \/security-review stop before then leaves the run as it was\./);
		const note = t.pi.sent.slice(sent).find((s) => s.message.customType === "pi-security:continue")!;
		assert.equal(note.options.triggerTurn, false, "the user's message starts the turn");
		assert.match(note.message.content, /Run #\d+ was completed and the user continued it\.[\s\S]*Continued by the user \(1x; last from completed\)[\s\S]*The user's message follows/);
		assert.equal(t.pi.userMessages.at(-1), "Also check the admin API, using finding #3 of run #9");
		const { opts } = await t.startTurn();
		assert.match(opts.sections.security_review_planner!, /## Continuing an ended run \(current phase\)/);
		assert.ok(SCOPING_TOOLS.every((n) => opts.selectedTools.includes(n)) && !opts.selectedTools.includes("dispatch_intents"), "nothing runs before the user confirms");
		// A second run cannot start, and resume is for live runs.
		await t.command("Another review");
		assert.match(t.notes.at(-1)!, /still scoping/);
		await t.command("stop");
		const back = getRun(t.db(), run.id)!;
		assert.deepEqual([back.status, back.ended_at, back.report_path], ["completed", run.ended_at, run.report_path]);
		assert.equal(readFileSync(reportFile, "utf8"), report, "the report is unchanged");
		assert.match(t.notes.at(-1)!, /run #\d+ is completed again, as it was before \/security-review continue\. Its report is unchanged\./);
		assert.ok(!(await t.startTurn()).opts.selectedTools.some((n) => n.startsWith(MCP_TOOL_PREFIX)), "planner mode ends");
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "done");
	} finally {
		await t.cleanup();
	}
});

test("a continued run adds the confirmed goals, starts its execution phase, and ends with a report that tells about it", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		for (const rid of rids) await t.complete(rid);
		await (t.controller as any).finishRun("completed", "all goals resolved", false);
		const runId = t.runId();
		await t.command("continue Also check the admin API");
		await t.startTurn();
		await t.pi.fire("agent_start");
		confirm(t.db(), runId);
		defineRun(t.db(), runId, { goals: [{ text: "Admin API authorization", success_criteria: "each admin endpoint reviewed" }] });
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}define_run`, isError: false });
		await t.pi.fire("agent_settled");
		const phase = t.pi.sent.filter((s) => s.message.customType === "pi-security:phase");
		assert.equal(phase.length, 1, "the execution phase starts although earlier intents are done");
		assert.match(phase[0]!.message.content, /Run #\d+ is active again/);
		const next = await t.startTurn({ messageType: "custom", message: phase[0]!.message });
		assert.match(next.opts.sections.security_review_planner!, /## Execution \(current phase\)/);
		await (t.controller as any).finishRun("completed", "all goals resolved", false);
		const report = readFileSync(join(t.cwd, getRun(t.db(), runId)!.report_path!), "utf8");
		assert.match(report, /### Continuations[\s\S]*\| completed \([^)]+\) \| Also check the admin API \| Goal #\d+ \|/);
	} finally {
		await t.cleanup();
	}
});

test("continue is for ended runs: it names the live run, reopens the run chosen in the panel, and a stopped run goes straight back to work", async () => {
	const t = await setup();
	try {
		await t.activate();
		const first = t.runId();
		await (t.controller as any).finishRun("completed", "all goals resolved", false);
		await t.command("Second review");
		const second = t.runId();
		await t.command("continue more");
		assert.match(t.notes.at(-1)!, new RegExp(`run #${second} is scoping\\. /security-review continue reopens a run that has ended; use /security-review pause or stop for run #${second}\\.`));
		await t.command("stop");
		assert.equal(getRun(t.db(), second)!.status, "aborted");
		await t.command("resume");
		assert.match(t.notes.at(-1)!, /no paused or live run to resume\. \/security-review continue <message> reopens a run that has ended\./);
		// Without a choice the latest run is reopened; a run chosen in the Runs tab is reopened instead.
		(t.controller as any).chooseRun(first);
		await t.command("continue");
		assert.match(t.notes.at(-1)!, new RegExp(`run #${first} is completed: say what to do next`));
		(t.controller as any).chooseRun(undefined);
		await t.command("continue");
		assert.equal(getRun(t.db(), second)!.status, "scoping", "stopped before it was scoped: it is scoped again");
		await t.command("stop");

		// A scoped run that was stopped goes back to its open goals without a confirmation.
		const third = createRun(t.db(), { request: "Third review", sessionId: "other" });
		confirm(t.db(), third.id);
		defineRun(t.db(), third.id, { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		setRunStatus(t.db(), third.id, "aborted", "user", "stopped by user");
		(t.controller as any).chooseRun(third.id);
		const sent = t.pi.sent.length;
		await t.command("continue");
		assert.equal(getRun(t.db(), third.id)!.status, "active");
		assert.equal(getRun(t.db(), third.id)!.pi_session_id, (t.controller as any).sessionId, "this session takes it over");
		const note = t.pi.sent.slice(sent).find((s) => s.message.customType === "pi-security:continue")!;
		assert.equal(note.options.triggerTurn, true);
		assert.match(note.message.content, /Run #\d+ was aborted and the user continued it\.[\s\S]*continue toward the open goals/);
		const { opts } = await t.startTurn();
		assert.ok(opts.selectedTools.includes("dispatch_intents"));
	} finally {
		await t.cleanup();
	}
});

const IDA_READY = {
	ok: true as const,
	ida: { dir: "/Applications/IDA.app", from: "ida-config.json", version: "9.5.261026" },
	server: { kind: "project" as const, dir: "/home/u/.idapro/plugins/ida-mcp", version: "20261028.0.3", source: "IDA plugin (hcli)" },
	uv: "/usr/local/bin/uv",
};

test("ida.use: checked and tested before the dialog, shown with what it means, and gives later workers the IDA agent and binding", async () => {
	let available = false;
	const tests: string[] = [];
	let testResult: string | undefined = "IDA self-test: opening a sample image in IDA failed: no license";
	const t = await setup({
		ida: {
			availability: () => (available ? IDA_READY : { ok: false, reason: "IDA was not found (set IDADIR)" }),
			selfTest: async (_a, root) => {
				tests.push(root);
				return testResult;
			},
		},
		browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined },
	});
	try {
		await t.command("Review the firmware");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		const tool = t.pi.tools.get("request_policy_approval");
		assert.match(tool.description, /ida\.use \(effect allow, no other fields\) gives workers IDA Pro/);
		const rules = [{ effect: "allow", action: "ida.use" }];
		await assert.rejects(tool.execute("i1", { rules, reason: "binary" }, undefined, undefined, t.ctx), /ida\.use cannot be approved: IDA was not found/);
		const off = await t.startTurn();
		assert.match(off.opts.sections.security_review_planner!, /IDA is not available for workers on this machine \(IDA was not found \(set IDADIR\)\); do not propose ida\.use/);
		available = true;
		await assert.rejects(tool.execute("i2", { rules, reason: "binary" }, undefined, undefined, t.ctx), /ida\.use cannot be approved: IDA self-test: opening a sample image in IDA failed: no license/);
		testResult = undefined;
		const ok = await tool.execute("i3", { rules, reason: "the service ships a native library" }, undefined, undefined, t.ctx);
		assert.equal(ok.details.approved, true);
		const dialog = t.ctx.dialogs.at(-1)!;
		assert.match(dialog, /IDA is allowed for workers/);
		assert.match(dialog, /runs OUTSIDE the sandbox/);
		const allowed = t.db().prepare("SELECT summary FROM run_events WHERE kind = 'ida_allowed'").get() as { summary: string };
		assert.match(allowed.summary, /^workers will use IDA 9\.5\.261026 at \/Applications\/IDA\.app; ida-mcp 20261028\.0\.3 from \/home\/u\/\.idapro\/plugins\/ida-mcp \(IDA plugin \(hcli\)\)/);
		assert.deepEqual(tests, [join(t.cwd, ".pi-security", "ida"), join(t.cwd, ".pi-security", "ida")], "tested before each dialog until it passed, in this directory's IDA directory");
		await tool.execute("i4", { rules: [...rules, { effect: "allow", action: "net.connect", host: "localhost" }], reason: "more" }, undefined, undefined, t.ctx);
		assert.equal(tests.length, 2, "not tested again once it passed");
		const on = await t.startTurn();
		assert.match(on.opts.sections.security_review_planner!, /Workers can analyze compiled binaries with IDA Pro/);

		const { ids } = addIntents(t.db(), t.runId(), [{ title: "Decompile the license check", objective: "o", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("d1", { intent_ids: seqsOf(t.db(), ids) });
		const spawn = t.pi.rpcCalls.filter((c) => c.method === "spawn").at(-1)!;
		assert.equal(spawn.params.agent, "security-worker-ida");
		assert.deepEqual(spawn.params.extensionBindings["pi-security/1"].ida, { server: IDA_READY.server, uv: IDA_READY.uv, root: join(t.cwd, ".pi-security", "ida"), executeTimeoutSeconds: 120 });
		const agent = t.pi.agentDefinitions.get("security-worker-ida");
		for (const name of ["ida_open_database", "ida_execute_python", "ida_reference"]) assert.ok(agent.tools.includes(name), name);
		assert.match(agent.systemPrompt, /## IDA[\s\S]*runs outside the sandbox/);
		assert.ok(!t.pi.agentDefinitions.get("security-worker").tools.includes("ida_execute_python"), "plain workers have no IDA tools");
		assert.doesNotMatch(t.pi.agentDefinitions.get("security-worker").systemPrompt, /## IDA/);
		// The summary a worker ends with loses the agent's name like the others.
		t.pi.events.emit("subagent:async-complete", { id: findRid(t, ids[0]!), success: true, state: "complete", summary: "security-worker-ida: decompiled it" });
		await sleep(40);
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.completion.summary, "decompiled it");

		// With the browser allowed too, the worker gets both.
		await tool.execute("i5", { rules: [...rules, { effect: "allow", action: "browser.use" }], reason: "and a browser" }, undefined, undefined, t.ctx);
		const { ids: more } = addIntents(t.db(), t.runId(), [{ title: "Both", objective: "o", done_when: "d", method: "source_review" }]);
		await t.pi.tools.get("dispatch_intents").execute("d2", { intent_ids: seqsOf(t.db(), more) });
		const both = t.pi.rpcCalls.filter((c) => c.method === "spawn").at(-1)!;
		assert.equal(both.params.agent, "security-worker-browser-ida");
		assert.ok(both.params.extensionBindings["pi-security/1"].browser && both.params.extensionBindings["pi-security/1"].ida);
	} finally {
		await t.cleanup();
	}
});

test("IDA tools of other integrations are taken from the planner during a run and refused if called", async () => {
	const t = await setup({ ida: { availability: () => IDA_READY, selfTest: async () => undefined } });
	try {
		t.pi.toolInfo.set("mcp__ida__execute_python", { name: "mcp__ida__execute_python", exposure: "direct" });
		t.pi.toolInfo.set("ida_open_database", { name: "ida_open_database", exposure: "direct", sourceInfo: { path: "/pkgs/ida-mcp/ida-mcp.ts" } });
		const before = { sections: {} as Record<string, string>, selectedTools: ["read", "bash", "mcp__ida__execute_python", "ida_open_database", "ida_reference"] };
		await t.pi.fire("before_agent_start", { messageType: "user", systemPromptOptions: before }, t.ctx);
		assert.ok(before.selectedTools.includes("mcp__ida__execute_python"), "untouched outside a run");
		await t.activate();
		const during = await t.startTurn();
		const o = { sections: {} as Record<string, string>, selectedTools: ["read", "bash", "mcp__ida__execute_python", "ida_open_database", "ida_reference"] };
		await t.pi.fire("before_agent_start", { messageType: "user", systemPromptOptions: o }, t.ctx);
		assert.ok(!o.selectedTools.includes("mcp__ida__execute_python") && !o.selectedTools.includes("ida_open_database"));
		assert.ok(o.selectedTools.includes("ida_reference"), "the API reference runs no code");
		assert.ok(during);
		const blocked = await t.pi.fire("tool_call", { toolName: "mcp__ida__execute_python", input: { code: "1" } }, t.ctx);
		assert.equal(blocked.block, true);
		assert.match(blocked.reason, /binaries are analyzed by workers[\s\S]*approve an allow ida\.use rule/);
	} finally {
		await t.cleanup();
	}
});

test("when the IDA worker agent cannot be registered, ida.use is refused instead of giving workers no IDA", async () => {
	const cwd = mkdtempSync(join(tmpdir(), "pisec-ctl-"));
	const pi = new FakePi();
	pi.mcpToolNames = [...PLANNER_TOOL_NAMES];
	pi.agentFail.add("security-worker-ida");
	const controller = new SecurityReviewController(pi as any, { sandboxFactory: () => new FakeSandbox() as any, ida: { availability: () => IDA_READY, selfTest: async () => undefined } });
	controller.install();
	const { ctx } = fakeCtx(cwd);
	await pi.fire("session_start", {}, ctx);
	try {
		await pi.commands.get("security-review").handler("Review the firmware", ctx);
		await assert.rejects(
			pi.tools.get("request_policy_approval").execute("i1", { rules: [{ effect: "allow", action: "ida.use" }], reason: "binary" }, undefined, undefined, ctx),
			/ida\.use cannot be approved: the IDA worker agent could not be registered with pi-subagents \(security-worker-ida refused by fake\)/,
		);
	} finally {
		await pi.fire("session_shutdown", {}, ctx);
		rmSync(cwd, { recursive: true, force: true });
	}
});

test("Runs tab: pi-security's IDA data is shown with its size and deleted after y", async () => {
	const t = await setup();
	try {
		await t.activate();
		const root = join(t.cwd, ".pi-security", "ida");
		assert.equal(t.controller.idaStoreLine(), undefined);
		mkdirSync(join(root, "store", "a".repeat(64)), { recursive: true });
		writeFileSync(join(root, "store", "a".repeat(64), "app"), "x".repeat(2048));
		assert.match(t.controller.idaStoreLine()!, /^1 binary with their IDA databases, 2 KB in \.pi-security\/ida\/ \(shared by all runs\)$/);
		// Workers of a run that allows IDA may be using it.
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "ida.use" }]);
		assert.match(t.controller.removeIdaStore().error!, /has workers that may use IDA/);
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "net.connect", host: "localhost" }]);
		const c = t.controller as any;
		const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 50 } } as never, { fg: (_c: unknown, s: string) => s, bold: (s: string) => s }, t.db, t.runId, "ctrl+]", () => {}, {
			live: () => true,
			apply: () => ({}),
			ida: { summary: () => c.idaStoreLine(), remove: () => c.removeIdaStore() },
		}, "Runs");
		try {
			const text = () => panel.render(140).join("\n");
			assert.match(text(), /IDA {6}1 binary with their IDA databases, 2 KB in \.pi-security\/ida\/ \(shared by all runs\) · i delete/);
			panel.handleInput("i");
			assert.match(text(), /Delete pi-security's IDA data\?[\s\S]*every name and comment workers[\s\S]*Press y to delete it/);
			panel.handleInput("n");
			assert.match(text(), /IDA data kept/);
			assert.ok(existsSync(root));
			panel.handleInput("i");
			panel.handleInput("y");
			assert.match(text(), /deleted \.pi-security\/ida\//);
			assert.doesNotMatch(text(), /i delete/);
		} finally {
			panel.dispose();
		}
		assert.equal(existsSync(root), false);
	} finally {
		await t.cleanup();
	}
});

test("IDA is reaped after workers were stopped from outside, and what an earlier pi session left is reaped at session start", async () => {
	const t = await setup();
	const { spawn } = await import("node:child_process");
	const pids: number[] = [];
	const alive = (pid: number) => {
		try {
			process.kill(pid, 0);
			return true;
		} catch {
			return false;
		}
	};
	const leftover = (cwd: string) => {
		const root = join(cwd, ".pi-security", "ida");
		mkdirSync(join(root, "nexus", "instances"), { recursive: true });
		const ida = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)", join(root, "store", "x", "x.i64")], { detached: true, stdio: "ignore" });
		ida.unref();
		pids.push(ida.pid!);
		writeFileSync(join(root, "nexus", "instances", `${ida.pid}-a.json`), JSON.stringify({ pid: ida.pid, idb_path: join(root, "store", "x", "x.i64") }));
		return ida.pid!;
	};
	try {
		const { rids } = await t.activate();
		const scheduled: Array<[number, string]> = [];
		(t.controller as any).scheduleIdaReap = (ms: number, reason: string) => scheduled.push([ms, reason]);
		// pi-subagents' stop from outside: the intents are held, and IDA is reaped once no worker runs.
		t.pi.events.emit("subagent:async-complete", { id: rids[0], success: false, state: "stopped", stopped: true });
		await sleep(30);
		assert.deepEqual(scheduled, [], "another worker still runs");
		t.pi.events.emit("subagent:async-complete", { id: rids[1], success: false, state: "stopped", stopped: true });
		await sleep(30);
		assert.deepEqual(scheduled, [[5000, "after its workers were stopped"]]);

		// A new pi session in a directory where an earlier one left IDA running, with a paused run.
		const pid = leftover(t.cwd);
		await sleep(200);
		const pi2 = new FakePi();
		pi2.mcpToolNames = [...PLANNER_TOOL_NAMES];
		const second = new SecurityReviewController(pi2 as any, { sandboxFactory: () => new FakeSandbox() as any });
		second.install();
		const { ctx: ctx2 } = fakeCtx(t.cwd);
		await pi2.fire("session_start", {}, ctx2);
		await sleep(700);
		assert.equal(alive(pid), false, "reaped at session start");
		await pi2.fire("session_shutdown", {}, ctx2);
	} finally {
		for (const pid of pids)
			try {
				process.kill(pid, "SIGKILL");
			} catch {}
		await t.cleanup();
	}
});

test("IDA left running after the last worker is ended and recorded; a process that does not name the IDA directory is not", async () => {
	const t = await setup();
	const { spawn } = await import("node:child_process");
	const pids: number[] = [];
	try {
		await t.activate();
		const root = join(t.cwd, ".pi-security", "ida");
		const instances = join(root, "nexus", "instances");
		mkdirSync(instances, { recursive: true });
		const ida = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)", join(root, "store", "x", "x.i64")], { detached: true, stdio: "ignore" });
		ida.unref();
		pids.push(ida.pid!);
		writeFileSync(join(instances, `${ida.pid}-a.json`), JSON.stringify({ pid: ida.pid, idb_path: join(root, "store", "x", "x.i64") }));
		await sleep(200);
		await (t.controller as any).reapIda(t.runId(), "after the last worker ended");
		const alive = (pid: number) => {
			try {
				process.kill(pid, 0);
				return true;
			} catch {
				return false;
			}
		};
		await sleep(200);
		assert.equal(alive(ida.pid!), false);
		const event = t.db().prepare("SELECT summary FROM run_events WHERE kind = 'ida_ended'").get() as { summary: string };
		assert.match(event.summary, new RegExp(`IDA left running after the last worker ended: process ${ida.pid} saved and exited`));
	} finally {
		for (const pid of pids)
			try {
				process.kill(pid, "SIGKILL");
			} catch {}
		await t.cleanup();
	}
});
