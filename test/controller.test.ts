// SecurityReviewController driven through a fake pi (test/support/fake-pi.ts): MCP tool readiness,
// per-run tool selection, wake timing, worker notices, attention signals, and worker control tools.
import assert from "node:assert/strict";
import { tunnelPatched } from "../src/sandbox/runtime.ts";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { after, before, test } from "node:test";
import { getEnforcement, getPolicy, listBlocks, recordBlock } from "../src/core/policy-store.ts";
import { answerAsk, shownAsks } from "../src/core/asks.ts";
import { loadConfig } from "../src/config.ts";
import { renderReport } from "../src/core/report.ts";
import { AUTO_SYSTEM, autoRetryable, parseVerdict } from "../src/orchestrator/auto.ts";
import { runOverview } from "../src/core/overview.ts";
import { seqOf, seqsOf } from "../src/core/refs.ts";
import { runUsage } from "../src/core/runs.ts";
import { abandonGoal, addIntents, completeIntent, recordFacts, createRun, defineRun, listGoals, finalizeIntent, findIntentBySubagentRun, getNodeRow, getRun, getRunLanguage, isPaused, pauseReason, setRunStatus, workingMs } from "../src/core/store.ts";
import type { DigestComplete, FoldParams } from "../src/core/digest.ts";
import { runStatus } from "../src/web/api.ts";
import { plannerToolDeclarations } from "../src/orchestrator/planner-tools.ts";
import { ATTENDING_TOOLS, BROWSER_CONTROL_TOOLS, MCP_TOOL_PREFIX, PLANNER_TOOL_NAMES, SCOPING_TOOLS, SecurityReviewController } from "../src/orchestrator/controller.ts";
import { plannerBridge } from "../src/orchestrator/planner-bridge.ts";
import { SecurityPanel } from "../src/ui/panel.ts";
import { approvePolicy, confirm } from "./helpers.ts";
import { FakePi, FakeSandbox, fakeCtx, sleep } from "./support/fake-pi.ts";

/** The settings a pi-security.json with these values gives. */
function loadConfigFrom(values: Record<string, unknown>) {
	const dir = mkdtempSync(join(tmpdir(), "pisec-cfg-"));
	writeFileSync(join(dir, "pi-security.json"), JSON.stringify(values));
	const saved = process.env.PI_SECURITY_CONFIG;
	delete process.env.PI_SECURITY_CONFIG;
	try {
		return loadConfig(dir, undefined);
	} finally {
		if (saved) process.env.PI_SECURITY_CONFIG = saved;
		rmSync(dir, { recursive: true, force: true });
	}
}
const renderReportFor = (t: { db(): any; runId(): number; cwd: string }) => renderReport(t.db(), t.runId(), { runDir: join(t.cwd, ".pi-security", "runs", String(t.runId())) });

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

async function setup(opts: { seedHidden?: boolean; connectDelayMs?: number; sandbox?: FakeSandbox; webExtension?: string; browser?: ConstructorParameters<typeof SecurityReviewController>[1] extends infer O ? (O extends { browser?: infer B } ? B : never) : never; ida?: NonNullable<ConstructorParameters<typeof SecurityReviewController>[1]>["ida"]; autoJudge?: (system: string, user: string) => Promise<string>; digestComplete?: DigestComplete; digestParams?: Partial<FoldParams> } = {}) {
	const cwd = mkdtempSync(join(tmpdir(), "pisec-ctl-"));
	const pi = new FakePi();
	pi.mcpToolNames = [...PLANNER_TOOL_NAMES];
	pi.mcpConnectDelayMs = opts.connectDelayMs ?? 30;
	if (opts.seedHidden) pi.seedHiddenMcpTools();
	// Another extension's web tools, as pi-web-access registers them.
	if (opts.webExtension)
		for (const name of ["web_enable", "web_search", "fetch_content", "get_search_content"]) pi.toolInfo.set(name, { name, exposure: "direct", sourceInfo: { path: opts.webExtension } });
	const sandbox = opts.sandbox ?? new FakeSandbox();
	const controller = new SecurityReviewController(pi as any, { sandboxFactory: () => sandbox as any, ...(opts.browser ? { browser: opts.browser } : {}), ...(opts.ida ? { ida: opts.ida } : {}), ...(opts.autoJudge ? { autoJudge: opts.autoJudge } : {}), ...(opts.digestComplete ? { digestComplete: opts.digestComplete } : {}), ...(opts.digestParams ? { digestParams: opts.digestParams } : {}) });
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
	/** A tool call of the planner round in progress, as its agent makes it. Returns the parsed result. */
	const planner = async (name: string, args: Record<string, unknown> = {}) => {
		const text = await plannerBridge()!.call(name, args);
		try {
			return JSON.parse(text);
		} catch {
			return text;
		}
	};
	/** Wait until a planner round is in progress (rounds start after the debounce). */
	const roundStarted = async (ms = 400) => {
		for (let waited = 0; waited < ms && !pi.openRound(); waited += 5) await sleep(5);
		assert.ok(pi.openRound(), "a planner round is in progress");
		return String(pi.openRound().task);
	};
	/** End the planner round in progress and let pi-security handle its end. */
	const endRound = async (response: Record<string, unknown> = {}) => {
		assert.ok(pi.endRound(response), "a planner round was in progress");
		await sleep(10);
	};
	/** Have a planner round dispatch intents: the round in progress, or one started for it. The round ends. */
	const dispatch = async (ids: number[]) => {
		if (!pi.openRound()) {
			controller.rounds.trigger({ force: true });
			await roundStarted();
		}
		const result = await planner("dispatch_intents", { intent_ids: seqsOf(db(), ids) });
		await endRound();
		return result;
	};
	/** Start a run and record its confirmed scope, as the front session does with define_run. The planner's first round starts. */
	const define = async (goals = [{ text: "g", success_criteria: "c" }]) => {
		await command("Review the sample service");
		confirm(db(), runId());
		defineRun(db(), runId(), { scope: { targets: [{ kind: "repository", locator: cwd }], modes: ["source_review"] }, goals });
		await pi.fire("tool_execution_end", { toolCallId: "define-1", toolName: `${MCP_TOOL_PREFIX}define_run`, result: {}, isError: false }, ctx);
		return roundStarted();
	};
	/**
	 * Confirm scope, define the run, and let the planner's first round add two intents and dispatch them.
	 * Returns intent ids and worker run ids; no round is in progress afterwards.
	 */
	const activate = async () => {
		await define();
		const { ids } = addIntents(db(), runId(), [
			{ title: "Map the service", objective: "o1", done_when: "map recorded", method: "source_review" },
			{ title: "Check access control", objective: "o2", done_when: "checks recorded", method: "source_review" },
		]);
		await planner("dispatch_intents", { intent_ids: seqsOf(db(), ids) });
		await endRound();
		const rids = ids.map((id: number) => getNodeRow(db(), id)!.body.subagent.runId as string);
		return { ids, rids };
	};
	/** A worker ends. One that ends well has called complete_intent before, as a real one does; endQuietly leaves that out. */
	const complete = async (rid: string, payload: Record<string, unknown> = {}) => {
		const node = findIntentBySubagentRun(db(), rid);
		if (payload.success !== false && node?.state === "running" && !node.body.outcome) completeIntent(db(), node.id, { outcome: "done", summary: "finished" });
		await endQuietly(rid, payload);
	};
	const endQuietly = async (rid: string, payload: Record<string, unknown> = {}) => {
		pi.events.emit("subagent:async-complete", { id: rid, success: true, state: "complete", summary: "finished", ...payload });
		await sleep(10);
	};
	return { pi, controller, ctx, notes, aborted, command, db, runId, cleanup, startTurn, activate, define, dispatch, planner, roundStarted, endRound, complete, endQuietly, cwd, sandbox };
}

test("after a round ends, settled work that stayed cold is folded by the planner's model, and later rounds read the digest", async () => {
	const asked: string[] = [];
	const t = await setup({
		digestComplete: async (system, user) => {
			asked.push(user);
			assert.match(system, /Established:/);
			const fact = /\b(fact #\d+)/.exec(user)![1];
			return { text: `Established:\n- The work recorded what it was asked for (${fact})`, usage: { input: 10, output: 5, cacheRead: 0, cacheWrite: 0, cost: 0.01, turns: 1 }, model: "test/model" };
		},
		digestParams: { delayRounds: 1, minUnfolded: 2, cooldownMs: 0 },
	});
	try {
		const { ids, rids } = await t.activate();
		for (const [i, id] of ids.entries()) recordFacts(t.db(), id, [{ title: `Result ${i + 1} is recorded`, evidence: "e", confidence: "observed" }]);
		for (const rid of rids) await t.complete(rid);
		// Round 2 is told the intents ended; they go cold. Round 3 starts a round later: they are folded after it.
		await t.roundStarted();
		await t.endRound();
		t.controller.rounds.trigger({ force: true });
		const third = await t.roundStarted();
		assert.match(third, /Settled work[^\n]*\n {2}intent #2 \[done\] Check access control -> fact #2\n {2}intent #1 \[done\] Map the service -> fact #1/);
		await t.endRound();
		await sleep(50);
		assert.equal(asked.length, 2, "one body per block");
		t.controller.rounds.trigger({ force: true });
		const fourth = await t.roundStarted();
		assert.match(fourth, /Folded settled work[^\n]*\n {2}digest #2 · 2 records · intents #2 \(1 done\) · facts 1\n[\s\S]*\n {2}digest #1 · 2 records · intents #1 \(1 done\) · facts 1\n {4}Established:\n {4}- The work recorded what it was asked for \(fact #1\)/);
		assert.doesNotMatch(fourth, /Settled work \(/);
		assert.match(String(await t.planner("expand_digest", { digest: 1 }).then((r: any) => JSON.stringify(r))), /"record":"intent #1"/);
		await t.endRound();
		const events = (t.db().prepare("SELECT summary FROM run_events WHERE kind = 'digest_made'").all() as Array<{ summary: string }>).map((e) => e.summary);
		assert.deepEqual(events, ["digest #1: 2 settled records folded (summarized)", "digest #2: 2 settled records folded (summarized)"]);
		const planner = t.db().prepare("SELECT cost FROM run_usage WHERE run_id = ? AND source = 'planner'").get(t.runId()) as { cost: number };
		assert.ok(planner.cost >= 0.02, "the model's cost is counted with the planner's");
	} finally {
		await t.cleanup();
	}
});

test("startRun waits until planner tools are reachable, not merely listed as hidden", async () => {
	const t = await setup({ seedHidden: true, connectDelayMs: 150 });
	try {
		assert.ok(t.pi.getAllTools().some((x) => x.name === PLANNER_TOOL_NAMES[0]), "stale hidden entries are listed");
		const startedAt = Date.now();
		await t.command("Review the sample service");
		assert.ok(Date.now() - startedAt >= 140, "waited for the server to connect");
		assert.equal(t.pi.userMessages.length, 1, "kickoff sent after tools became reachable");
		const { opts } = await t.startTurn();
		for (const name of [...SCOPING_TOOLS, "confirm_scope"]) assert.ok(opts.selectedTools.includes(name), `${name} selected`);
		assert.ok(!opts.selectedTools.includes("ask_user_question"), "other extensions' question tool is not declared");
		for (const name of [`${MCP_TOOL_PREFIX}add_intents`, "dispatch_intents", "steer_intent", "resume_intent"])
			assert.ok(!opts.selectedTools.includes(name), `${name} waits for the execution phase`);
		assert.ok(!opts.selectedTools.includes("edit") && !opts.selectedTools.includes("write"), "planner cannot edit");
		assert.ok(opts.sections.security_review_planner, "planner section set");
	} finally {
		await t.cleanup();
	}
});

test("confirm_scope asks the open questions, then the draft; only a Yes is the confirmation define_run needs", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		const tool = t.pi.tools.get("confirm_scope");
		const input = { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] };
		const draft = "Targets: this repository (source review).\nOut of scope: the mobile app.";
		const goals = [
			{ text: "Every IDOR in the admin API", success_criteria: "each admin endpoint is tested with two accounts", completion: "exhaustive" },
			{ text: "Session tokens are signed", success_criteria: "token issuance is reviewed", completion: "any" },
		];
		const questions = [{ question: "Include the billing service?", options: [{ label: "Yes", description: "review it too" }, { label: "No" }] }];

		// Rejected with feedback: nothing is recorded, and the feedback goes back to the model.
		t.ctx.ui.select = async (_title: string, options: string[]) => options[1];
		t.ctx.ui.confirm = async () => false;
		t.ctx.ui.input = async () => "leave the mobile app out";
		let result = (await tool.execute("c1", { draft, goals, questions }, undefined, undefined, t.ctx)).details;
		assert.equal(result.confirmed, false);
		assert.equal(result.feedback, "leave the mobile app out");
		assert.deepEqual(result.answers, [{ question: "Include the billing service?", answer: "No" }]);
		assert.throws(() => defineRun(t.db(), t.runId(), input), /confirm_scope/);
		const shown = t.ctx.dialogs.at(-1)!.replace(/[\s│]+/g, " ");
		assert.match(shown, /Your answers Include the billing service\? → No/);
		assert.match(shown, /1\. Every IDOR in the admin API\s+Exhaustive · each admin endpoint is tested with two accounts\s+2\. Session tokens are signed\s+Standard · token issuance is reviewed/);
		assert.match(shown, /Exhaustive: every instance is to be found/);

		// A typed answer, then Yes: the confirmation is stored with the draft and the answers.
		t.ctx.ui.select = async (_title: string, options: string[]) => options.at(-1);
		t.ctx.ui.input = async () => "only its invoice endpoints";
		t.ctx.ui.confirm = async () => true;
		result = (await tool.execute("c2", { draft, goals, questions }, undefined, undefined, t.ctx)).details;
		assert.equal(result.confirmed, true);
		assert.deepEqual(result.answers, [{ question: "Include the billing service?", answer: "only its invoice endpoints" }]);
		assert.match(result.next, /request_policy_approval/);
		const stored = JSON.parse(getRun(t.db(), t.runId())!.pending_confirmation!);
		assert.equal(stored.tool_call_id, "c2");
		assert.equal(stored.questions.draft, draft);
		assert.deepEqual(stored.questions.goals.map((g: { completion: string }) => g.completion), ["exhaustive", "any"]);
		assert.match(stored.answers, /only its invoice endpoints/);

		// A later draft the user does not confirm withdraws the earlier confirmation.
		t.ctx.ui.confirm = async () => false;
		t.ctx.ui.input = async () => "";
		result = (await tool.execute("c3", { draft, goals }, undefined, undefined, t.ctx)).details;
		assert.equal(result.confirmed, false);
		assert.equal(getRun(t.db(), t.runId())!.pending_confirmation, null);

		await assert.rejects(tool.execute("c4", { draft, goals, questions: [{ question: "Which?", options: [{ label: "only one" }] }] }, undefined, undefined, t.ctx), /2-4 options/);
		// A first scope lists its goals, each with what it takes to prove it.
		await assert.rejects(tool.execute("c5", { draft }, undefined, undefined, t.ctx), /goals is required/);
		await assert.rejects(tool.execute("c6", { draft, goals: [{ text: "g1", success_criteria: "c1", completion: "all" }] }, undefined, undefined, t.ctx), /goals\[0\]\.completion must be one of any, exhaustive/);
	} finally {
		await t.cleanup();
	}
});

test("a question is open in pi and for the web UI at once; the page's answer closes the dialog in pi", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		// The dialog in pi stays open until something closes it, as with a user who is looking at the web UI.
		let open = 0;
		t.ctx.ui.custom = (factory: any, options: any) =>
			options?.blocked
				? new Promise((resolve) => {
						open++;
						factory({ requestRender: () => {}, terminal: { rows: 40 } }, { fg: (_c: unknown, s: string) => s, bold: (s: string) => s }, undefined, (r: unknown) => {
							open--;
							resolve(r);
						});
					})
				: Promise.resolve(undefined);
		const draft = "Targets: this repository (source review).\nOut of scope: the mobile app.";
		const goals = [
			{ text: "Every IDOR in the admin API", success_criteria: "each admin endpoint is tested with two accounts", completion: "exhaustive" },
			{ text: "Session tokens are signed", success_criteria: "token issuance is reviewed", completion: "any" },
		];
		const waiting = t.pi.tools.get("confirm_scope").execute("c1", { draft, goals }, undefined, undefined, t.ctx);
		await sleep(20);
		const [ask] = shownAsks(t.db());
		assert.ok(ask && open === 1, "asked in both places");
		assert.deepEqual([ask.view.who, ask.view.title, ask.view.text, ask.view.run_id], ["Scope", "Confirm the scope and goals?", draft, t.runId()]);
		assert.deepEqual(ask.view.goals, [
			{ text: "Every IDOR in the admin API", criteria: "each admin endpoint is tested with two accounts", completion: "exhaustive" },
			{ text: "Session tokens are signed", criteria: "token issuance is reviewed", completion: "any" },
		]);
		assert.deepEqual(ask.view.choices.map((c) => c.label), ["Confirm", "Ask for changes"]);
		assert.equal(ask.view.feedback?.required, false);

		assert.ok(answerAsk(t.db(), ask.id, { choice: 1, feedback: "leave the mobile app out" }, "web"));
		const result = (await waiting).details;
		assert.deepEqual([result.confirmed, result.feedback], [false, "leave the mobile app out"]);
		assert.equal(open, 0, "the dialog in pi was closed");
		assert.equal(shownAsks(t.db()).filter((a) => a.state === "pending").length, 0);

		// Answered in pi: the page is told where, and can no longer answer.
		t.ctx.ui.custom = (factory: any, options: any) =>
			new Promise((resolve) => {
				const dialog = factory({ requestRender: () => {}, terminal: { rows: 40 } }, { fg: (_c: unknown, s: string) => s, bold: (s: string) => s }, undefined, resolve);
				if (options?.blocked) setTimeout(() => dialog.handleInput("\r"), 20);
			});
		const again = (await t.pi.tools.get("confirm_scope").execute("c2", { draft, goals }, undefined, undefined, t.ctx)).details;
		assert.equal(again.confirmed, true);
		const last = shownAsks(t.db()).at(-1)!;
		assert.deepEqual([last.state, last.via, last.answer?.label], ["answered", "pi", "Confirm"]);
		assert.equal(answerAsk(t.db(), last.id, { choice: 1 }, "web"), false);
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
		const { ids, rids } = await t.activate();
		await t.complete(rids[0]!);
		await t.roundStarted();
		const more = addIntents(t.db(), t.runId(), [{ title: "Third", objective: "o3", done_when: "d", method: "source_review" }]);
		await assert.rejects(t.planner("dispatch_intents", { intent_ids: [seqOf(t.db(), ids[0]!)! + 1000] }), new RegExp(`Open intents: intent #${seqOf(t.db(), more.ids[0]!)}\\. Use the numbers add_intents returned`));
	} finally {
		await t.cleanup();
	}
});

test("a planner round is a fresh agent run that gets the changes and the whole run state; the front session is not woken", async () => {
	const t = await setup();
	try {
		const first = await t.define();
		assert.equal(readFileSync(join(t.cwd, ".pi-security", "runs", String(t.runId()), "request.md"), "utf8"), "Review the sample service", "the request is kept verbatim for tools that cut it");
		assert.match(first, new RegExp(`^\\[pi-security round 1\\] Run #${t.runId()} · .* · the round is stopped after 10 min\\nThe run is active: the confirmed scope, goals, and policy are recorded\\.`));
		assert.match(first, /\nRun state:\nStatus: active\nScope: /);
		assert.match(first, /The user's request \(verbatim[^\n]*\n<request>\nReview the sample service\n<\/request>/, "every round reads the user's request verbatim");
		assert.match(first, /Rules of engagement: policy v1/);
		const request = t.pi.delegations[0];
		assert.equal(request.agent, "security-planner");
		assert.equal(request.context, "fresh");
		assert.equal(request.result.kind, "text");
		assert.equal(request.thinking, "low", "the session's thinking level, as no plannerThinking is set");
		assert.equal(request.model, undefined, "the agent's model: the session's");
		const agent = t.pi.agentDefinitions.get("security-planner");
		assert.equal(agent.model, "inherit");
		assert.match(agent.systemPrompt, /You work in rounds\. Each round starts fresh/);
		assert.ok(!agent.tools.includes("bash") && !agent.tools.includes("write") && !agent.tools.includes("define_run"), "a round has no bash, no file writes, and cannot define the run");
		for (const name of ["read", "grep", "run_overview", "add_intents", "dispatch_intents", "prove_goal", "add_note", "request_user_decision"]) assert.ok(agent.tools.includes(name), `${name} declared`);
		assert.match(agent.subagentOnlyExtensions[0], /child[\\/]planner-ext\.ts$/);
		assert.ok(existsSync(agent.subagentOnlyExtensions[0]), "a path pi-subagents can load (not a URL path such as /C:/... on Windows)");

		// The round creates and dispatches two intents, and ends.
		const added = await t.planner("add_intents", { intents: [{ title: "Map the service", objective: "o1", done_when: "map recorded", method: "source_review", target_use: "none" }, { title: "Check access control", objective: "o2", done_when: "checks recorded", method: "source_review", target_use: "none" }] });
		const dispatched = await t.planner("dispatch_intents", { intent_ids: added.intent_ids ?? added.ids });
		assert.equal(dispatched.started.length, 2);
		assert.match(dispatched.next, /a later round is told what they recorded/);
		await t.endRound({ usage: { input: 100, output: 10, cacheRead: 0, cacheWrite: 0, cost: 0.001, turns: 1 } });
		assert.equal(t.pi.delegations.length, 1, "nothing changed: no further round");
		const rounds = () => t.db().prepare("SELECT round, outcome, session_id FROM planner_rounds WHERE run_id = ? ORDER BY round").all(t.runId()) as Array<{ round: number; outcome: string | null }>;
		assert.deepEqual(rounds().map((r) => [r.round, r.outcome]), [[1, "ended"]]);
		assert.equal(runUsage(t.db(), t.runId()).planner.cost, 0.001, "the round's usage is the planner's");

		// A worker ends: the next round is told, with the state at that time.
		const intents = t.db().prepare("SELECT id, seq FROM nodes WHERE run_id = ? AND kind = 'intent' ORDER BY id").all(t.runId()) as Array<{ id: number; seq: number }>;
		const rid = getNodeRow(t.db(), intents[0]!.id)!.body.subagent.runId as string;
		await t.complete(rid);
		const second = await t.roundStarted();
		assert.match(second, /^\[pi-security round 2\]/);
		assert.match(second, new RegExp(`Changes since the last round:\\n- intent #${intents[0]!.seq} "Map the service" -> done`));
		assert.match(second, new RegExp(`running intent #${intents[1]!.seq} \\[none\\] Check access control`));
		assert.doesNotMatch(second, /The run is active: the confirmed scope/, "only the first round has that lead");
		// Nothing of this reached the front session's conversation.
		assert.deepEqual(t.pi.sent.filter((s) => s.options?.triggerTurn), []);
		assert.equal(t.pi.userMessages.length, 1, "only the kickoff");
	} finally {
		await t.cleanup();
	}
});

test("define_run starts the planner's rounds and leaves the front session with the tools to attend the run", async () => {
	const t = await setup();
	try {
		await t.command("Review the sample service");
		const scoping = await t.startTurn();
		assert.match(scoping.opts.sections.security_review_planner!, /## Scoping \(current phase\)/);
		assert.doesNotMatch(scoping.opts.sections.security_review_planner!, /While the review runs/);
		for (const name of SCOPING_TOOLS) assert.ok(scoping.opts.selectedTools.includes(name), `${name} selected while scoping`);
		assert.ok(!scoping.opts.selectedTools.includes("add_hint"));
		await t.pi.fire("agent_start");
		confirm(t.db(), t.runId());
		defineRun(t.db(), t.runId(), { scope: { targets: [{ kind: "repository", locator: t.cwd }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		assert.equal(t.pi.delegations.length, 0);
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}define_run`, isError: false });
		await t.roundStarted();
		await t.pi.fire("agent_settled");
		assert.deepEqual(t.pi.sent.filter((s) => s.options?.triggerTurn), [], "the front session is not asked to go on");
		const next = await t.startTurn();
		assert.match(next.opts.sections.security_review_planner!, /## While the review runs \(current phase\)/);
		for (const name of ATTENDING_TOOLS.filter((n) => !BROWSER_CONTROL_TOOLS.includes(n))) assert.ok(next.opts.selectedTools.includes(name), `${name} selected`);
		for (const name of BROWSER_CONTROL_TOOLS) assert.ok(!next.opts.selectedTools.includes(name), `${name} is declared only while the policy allows the browser`);
		// Planning belongs to the rounds: the front session neither declares those tools nor can call them.
		for (const name of ["add_intents", "prove_goal", "abandon_goal", "update_plan", "define_run", "judge_record"]) {
			assert.ok(!next.opts.selectedTools.includes(`${MCP_TOOL_PREFIX}${name}`), `${name} is not declared`);
			const refused = await t.pi.fire("tool_call", { toolName: `${MCP_TOOL_PREFIX}${name}`, input: {} });
			assert.equal(refused?.block, true);
			assert.match(refused.reason, /is not a tool of this session while the planner runs the review: record the user's direction with add_hint/);
		}
		for (const name of ["dispatch_intents", "resume_intent"]) assert.ok(!t.pi.tools.has(name), `${name} is not a tool of the front session`);
		assert.equal((await t.pi.fire("tool_call", { toolName: `${MCP_TOOL_PREFIX}run_overview`, input: {} }))?.block, undefined);
		approvePolicy(t.db(), t.runId(), [
			{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" },
			{ effect: "allow", action: "browser.use" },
		]);
		const browser = await t.startTurn();
		for (const name of BROWSER_CONTROL_TOOLS) assert.ok(browser.opts.selectedTools.includes(name), `${name} selected once the browser is allowed`);
		// The planner agent is pi-security's to start.
		const viaSubagent = await t.pi.fire("tool_call", { toolName: "subagent", input: { agent: "security-planner", task: "plan" } });
		assert.match(viaSubagent.reason, /pi-security starts its planner and workers itself/);
	} finally {
		await t.cleanup();
	}
});

test("what changes during a round is told in the next one, rendered when it starts", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.complete(rids[0]!);
		await t.roundStarted();
		assert.equal(t.pi.delegations.length, 2);
		// The other worker ends while round 2 is in progress, and the round dispatches more work.
		await t.complete(rids[1]!);
		await sleep(60);
		assert.equal(t.pi.delegations.length, 2, "one round at a time");
		const more = addIntents(t.db(), t.runId(), [{ title: "Third direction", objective: "o3", done_when: "d", method: "source_review" }]);
		await t.planner("dispatch_intents", { intent_ids: seqsOf(t.db(), more.ids) });
		await t.endRound();
		const third = await t.roundStarted();
		assert.equal(t.pi.delegations.length, 3);
		assert.match(third, new RegExp(`intent #${seqOf(t.db(), ids[1]!)} "Check access control" -> done`));
		assert.doesNotMatch(third, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" -> done`), "told once, in round 2");
		assert.match(third, new RegExp(`running intent #${seqOf(t.db(), more.ids[0]!)} Third direction`), "state at the start of the round");
	} finally {
		await t.cleanup();
	}
});

test("with pausing on model API errors off, a failed round is tried again later and keeps what it was told", async () => {
	const t = await setup();
	try {
		(t.controller as any).config.pauseOnProviderError = false;
		const { ids, rids } = await t.activate();
		t.pi.delegationFail = "529 overloaded";
		await t.complete(rids[0]!);
		await sleep(80);
		assert.equal(t.pi.delegations.length, 2);
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		assert.ok(t.notes.some((n) => /a planner round of run #\d+ failed \(the model API failed for the planner: 529 overloaded\); it is tried again in 60 s/.test(n)), t.notes.join("\n"));
		assert.equal((t.db().prepare("SELECT outcome FROM planner_rounds WHERE run_id = ? AND round = 2").get(t.runId()) as { outcome: string }).outcome, "failed");
		// The next round (here started by another change) is told what the failed one was told.
		t.pi.delegationFail = undefined;
		await t.complete(rids[1]!);
		const third = await t.roundStarted();
		for (const id of ids) assert.match(third, new RegExp(`intent #${seqOf(t.db(), id)} "[^"]+" -> done`));
	} finally {
		await t.cleanup();
	}
});

test("with pausing off, rounds that keep failing are not tried forever: the run waits for the user, who is told why", async () => {
	const t = await setup();
	try {
		(t.controller as any).config.pauseOnProviderError = false;
		const { rids } = await t.activate();
		t.pi.delegationFail = "429 rate_limit_error";
		const rounds = t.controller.rounds as any;
		// Three failures in a row; the retries are started here instead of waiting a minute for each.
		await t.complete(rids[0]!);
		await sleep(60);
		for (let i = 0; i < 2; i++) {
			rounds.schedule(0);
			await sleep(40);
		}
		assert.equal(t.pi.delegations.length, 4, "the first round and three failed ones");
		assert.equal(getRun(t.db(), t.runId())!.status, "needs_attention");
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "the running worker goes on");
		assert.ok(t.notes.some((n) => /needs your attention: its planner rounds failed several times in a row \(the model API failed for the planner: 429 rate_limit_error\)/.test(n)));
		const told = t.pi.sent.filter((s) => s.message.customType === "pi-security:attention");
		assert.equal(told.length, 1);
		assert.match(told[0]!.message.content, /the planner's rounds failed several times in a row .*no further round is tried.*a direction recorded with add_hint starts the planner again/s);
		await sleep(60);
		assert.equal(t.pi.delegations.length, 4, "nothing is tried by itself");
		// The cause is gone and the user gives a direction: the planner works again and is told what it missed.
		t.pi.delegationFail = undefined;
		await t.pi.tools.get("add_hint").execute("h", { text: "Go on with the review" });
		const round = await t.roundStarted();
		assert.match(round, /"Map the service" -> done/);
		assert.match(round, /- The user gave a direction \(hint #1\): Go on with the review/);
	} finally {
		await t.cleanup();
	}
});

test("no round starts after the run has ended, and the round in progress is stopped", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		await t.complete(rids[0]!);
		await t.roundStarted();
		await t.command("stop");
		await sleep(60);
		assert.equal(t.pi.cancelledDelegations.length, 1, "the round in progress was cancelled");
		assert.equal(t.pi.delegations.length, 2);
		assert.equal((t.db().prepare("SELECT outcome FROM planner_rounds WHERE run_id = ? AND round = 2").get(t.runId()) as { outcome: string }).outcome, "interrupted");
		await assert.rejects(t.planner("run_overview"), /no planner round is in progress; this tool was not run/);
	} finally {
		await t.cleanup();
	}
});

test("when the run ends, the front session is told what the record shows, as it was not told while the planner worked", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const { reportFinding, upsertComponents } = await import("../src/core/store.ts");
		const component = upsertComponents(t.db(), t.runId(), "w", t.cwd, [{ ref: "fn", kind: "code.function", locator: "src/orders.js#getOrder" }]).ids.fn!;
		reportFinding(t.db(), ids[0]!, {
			title: "Orders are readable by any user",
			category: "idor",
			severity: "high",
			description: "d",
			impact: "i",
			evidence: "src/orders.js:12",
			verification: { status: "confirmed", method: "behavioral_observation", summary: "s" },
			remediation: "r",
			affected_component_ids: [component],
		} as never);
		for (const rid of rids) await t.complete(rid);
		await t.roundStarted();
		const goal = listGoals(t.db(), t.runId())[0]!;
		const proved = await t.planner("prove_goal", { goal_id: goal.seq, evidence_ids: ["finding #1"], reason: "the finding answers the goal" });
		assert.equal(proved.open_goals, 0);
		assert.equal(getRun(t.db(), t.runId())!.status, "completed", "the last goal's proof completes the run at once");
		assert.equal(t.pi.cancelledDelegations.length, 0, "the round that resolved the last goal ends by itself");
		await t.endRound();
		const final = t.pi.sent.filter((s) => s.message.customType === "pi-security:final");
		assert.equal(final.length, 1);
		assert.equal(final[0]!.options.triggerTurn, true);
		assert.match(final[0]!.message.content, /Run #\d+ is completed\. The report was written to\n\.pi-security[\\/]runs[\\/]\d+[\\/]report\.md\./);
		assert.match(final[0]!.message.content, /What the review record shows:\nGoals:\n  goal #1 \[met\] g \| the finding answers the goal\nFindings \(1, most severe first\):\n  finding #1 high \(confirmed\) Orders are readable by any user\nIntents: 2 done/);
		await sleep(60);
		assert.equal(t.pi.delegations.length, 2, "no round after the run has ended");
	} finally {
		await t.cleanup();
	}
});

test("a worker notice never starts a turn of the front session", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		await t.complete(rids[0]!);
		const notice = { role: "custom", customType: "subagent-notify", content: "Background task completed", details: { runs: [{ agent: "security-worker", runId: rids[0] }] } };
		const { opts, result } = await t.startTurn({ messageType: "custom", message: notice });
		assert.equal(t.aborted(), 1, "the turn the notice started is stopped before any model request");
		assert.equal(result, undefined);
		assert.ok(opts.sections.security_review_planner, "the prompt state is still applied, so it never flips between runs");
		assert.deepEqual(t.pi.sent.filter((s) => s.options?.triggerTurn), []);
	} finally {
		await t.cleanup();
	}
});

test("attention signals are recorded and reach the planner in its next round", async () => {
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
		const round = await t.roundStarted();
		const node = getNodeRow(t.db(), ids[1]!)!;
		assert.equal(node.body.attention.tool_seconds, 627);
		assert.match(round, new RegExp(`intent #${seqOf(t.db(), ids[1]!)} "Check access control" is running and needs attention`));
		assert.match(round, /NEEDS ATTENTION/);
		// The control notice itself is hidden from the front session's model input.
		const ctxResult = await t.pi.fire("context_with_system", {
			messages: [{ role: "custom", customType: "subagent_control_notice", content: "x", details: { event: { type: "needs_attention", runId: rids[1] } } }],
		});
		assert.deepEqual(ctxResult.messages, []);
	} finally {
		await t.cleanup();
	}
});

test("goals open and nothing in progress: the round runs again with the rule, then the user is told", async () => {
	const t = await setup();
	try {
		await t.define();
		await t.endRound(); // the first round dispatched nothing
		const second = await t.roundStarted();
		assert.equal(t.pi.delegations.length, 2);
		assert.match(second, /Run #\d+ has 1 open goal\(s\) and no queued or running intents, and\nthe last round ended without changing that\./);
		await t.endRound();
		await t.roundStarted();
		assert.equal(t.pi.delegations.length, 3);
		await t.endRound();
		await sleep(60);
		assert.equal(t.pi.delegations.length, 3, "after two such rounds no further one starts");
		assert.equal(getRun(t.db(), t.runId())!.status, "needs_attention");
		assert.ok(t.notes.some((n) => /needs your attention: no work is in progress and 1 goal\(s\) are open/.test(n)));
		const told = t.pi.sent.filter((s) => s.message.customType === "pi-security:attention");
		assert.equal(told.length, 1);
		assert.equal(told[0]!.options.triggerTurn, true);
		assert.match(told[0]!.message.content, /record what they want with add_hint/);
		// The user's direction starts the planner again, and dispatching makes the run active.
		const hint = await t.pi.tools.get("add_hint").execute("h1", { text: "Look at the token refresh flow" });
		assert.equal(hint.details.hint_id, 1);
		const fourth = await t.roundStarted();
		assert.match(fourth, /- The user gave a direction \(hint #1\): Look at the token refresh flow/);
		assert.match(fourth, /User directions \(follow them; they outrank your own plan; only the user withdraws them\):\n- hint #1 /);
		const added = addIntents(t.db(), t.runId(), [{ title: "Token refresh", objective: "o", done_when: "d", method: "source_review" }]);
		await t.planner("dispatch_intents", { intent_ids: seqsOf(t.db(), added.ids) });
		assert.equal(getRun(t.db(), t.runId())!.status, "active");
	} finally {
		await t.cleanup();
	}
});

test("the planner's questions do not wait: the user is asked in a dialog, a later round is told, and a goal is abandoned only with consent", async () => {
	const t = await setup();
	try {
		await t.define([
			{ text: "first goal", success_criteria: "c" },
			{ text: "second goal", success_criteria: "c" },
		]);
		const goals = listGoals(t.db(), t.runId());
		let asked: { title: string; choices: string[] } | undefined;
		let answer = "Keep trying";
		t.ctx.ui.select = async (title: string, choices: string[]) => {
			asked = { title, choices };
			return answer;
		};
		await assert.rejects(t.planner("abandon_goal", { goal_id: goals[0]!.seq, reason: "no direction left", request_id: 99 }), /request #99 is not a decision request of this run/);
		const first = await t.planner("request_user_decision", {
			question: "No reasonable direction remains for goal #1. Abandon it?",
			options: [{ label: "Abandon goal #1" }, { label: "Keep trying", description: "name a direction" }],
			goal_ids: [goals[0]!.seq],
		});
		assert.equal(first.pending, true);
		assert.match(first.next, /Do not wait/);
		await sleep(20);
		assert.match(asked!.title, new RegExp(`the planner of run #${t.runId()} asks`));
		assert.deepEqual(asked!.choices, ["Abandon goal #1", "Keep trying", "Other (type an answer)"]);
		assert.match(t.ctx.dialogs.at(-1)!, /No reasonable direction remains for goal #1\. Abandon it\?/);
		// The answer does not agree to abandoning.
		await assert.rejects(t.planner("abandon_goal", { goal_id: goals[0]!.seq, reason: "r", request_id: first.request_id }), /which does not agree to abandoning; follow the answer instead/);
		answer = "Abandon goal #1";
		const second = await t.planner("request_user_decision", { question: "Still nothing for goal #1. Abandon it now?", options: [{ label: "Abandon goal #1" }, { label: "Keep trying" }], goal_ids: [goals[0]!.seq] });
		await sleep(20);
		// Consent is for the goals the question named.
		await assert.rejects(t.planner("abandon_goal", { goal_id: goals[1]!.seq, reason: "r", request_id: second.request_id }), /did not ask about goal #2/);
		const abandoned = await t.planner("abandon_goal", { goal_id: goals[0]!.seq, reason: "the user agreed", request_id: second.request_id });
		assert.equal(abandoned.open_goals, 1);
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, new RegExp(`- The user answered your request #${first.request_id} \\("No reasonable direction remains[^"]*"\\): Keep trying\\.`));
		assert.match(next, new RegExp(`- The user answered your request #${second.request_id} \\("[^"]*"\\): Abandon goal #1\\.`));
		assert.doesNotMatch(next, /Requests to the user:/, "nothing is pending any more");
		// A question the user closes without an answer is not asked for again.
		t.ctx.ui.select = async () => undefined as never;
		const third = await t.planner("request_user_decision", { question: "Which reading of the request is meant?", options: [{ label: "A" }, { label: "B" }] });
		await sleep(20);
		await t.endRound();
		assert.match(await t.roundStarted(), new RegExp(`Your request #${third.request_id} \\("Which reading[^"]*"\\) was closed by the user without an answer`));
	} finally {
		await t.cleanup();
	}
});

test("the planner drafts a policy without waiting; the user decides in the dialog and a later round is told", async () => {
	const t = await setup();
	try {
		await t.define();
		let confirmAnswer = false;
		t.ctx.ui.confirm = async () => confirmAnswer;
		t.ctx.ui.input = async () => "not the staging host";
		await assert.rejects(t.planner("request_policy_approval", { rules: [{ effect: "deny", action: "net.connect", host: "*" }], reason: "block all" }), /the policy is invalid: .* denies every connection/);
		const draft = await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "staging.example.com", ports: "443" }], reason: "reach the staging API" });
		assert.equal(draft.pending, true);
		await sleep(20);
		assert.match(t.ctx.dialogs.at(-1)!, /rules of engagement for run #\d+ \(version 2\)/);
		assert.equal(getPolicy(t.db(), t.runId())!.version, 1, "a rejected draft changes nothing");
		confirmAnswer = true;
		const again = await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "api.example.com", ports: "443" }], reason: "reach the API" });
		await sleep(20);
		assert.equal(getPolicy(t.db(), t.runId())!.version, 2);
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, new RegExp(`- The user rejected your policy request #${draft.request_id} with this feedback: not the staging host\\. Nothing changed; do not propose the same rules again\\.`));
		assert.match(next, new RegExp(`- The user approved your policy request #${again.request_id}: policy v2 is in force\\.`));
		assert.match(next, /Rules of engagement: policy v2/);
	} finally {
		await t.cleanup();
	}
});

test("hints are the user's and notes the planner's: each is retired only by its owner, and every round reads both", async () => {
	const t = await setup();
	try {
		await t.define();
		await assert.rejects(t.pi.tools.get("add_hint").execute("h0", { text: "x".repeat(2001) }), /at most 2000 are stored/);
		await t.pi.tools.get("add_hint").execute("h1", { text: "Leave the billing service out" });
		const note = await t.planner("add_note", { text: "Skipped the export endpoint: the scope excludes it" });
		await assert.rejects(t.planner("add_note", { retire_note_ids: [1] }), /#1 is a hint, a direction of the user: only the user withdraws it/);
		await assert.rejects(t.pi.tools.get("retire_hint").execute("r0", { hint_id: note.note_id, reason: "the user said so" }), /is a note of the planner/);
		// The front session reads the hints in force, with their numbers, from run_overview.
		assert.deepEqual(runOverview(t.db(), t.runId()).user_hints, [{ id: 1, text: "Leave the billing service out" }]);
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, /Notes:\nUser directions [^\n]*\n- hint #1 \([^)]*\): Leave the billing service out\nNotes of earlier rounds \(this is round 2\), 1 of 12 in use\.[^\n]*\n- note #2 \(round 1\): Skipped the export endpoint/);
		const retired = await t.pi.tools.get("retire_hint").execute("r1", { hint_id: 1, reason: "billing is in scope after all" });
		assert.equal(retired.details.retired, 1);
		const replaced = await t.planner("add_note", { text: "The export endpoint is in scope now", retire_note_ids: [note.note_id] });
		assert.deepEqual(replaced.retired, [note.note_id]);
		await t.endRound();
		const third = await t.roundStarted();
		assert.match(third, /- The user withdrew the direction hint #1 \("Leave the billing service out"\): billing is in scope after all\./);
		assert.doesNotMatch(third, /User directions/);
		assert.match(third, /- note #3 \(round 2\): The export endpoint is in scope now/);
		assert.doesNotMatch(third, /Skipped the export endpoint/);
	} finally {
		await t.cleanup();
	}
});

test("a round that runs too long is stopped; before that its tools tell the planner, and the next round is told what happened", async () => {
	const t = await setup();
	try {
		await t.define();
		const rounds = t.controller.rounds as any;
		assert.doesNotMatch(JSON.stringify(await t.planner("run_overview")), /This round is stopped in under a minute/);
		// As if the round had run for nine and a half of its ten minutes.
		rounds.round.startedAt = Date.now() - 9.5 * 60_000;
		const late = await plannerBridge()!.call("list_facts", {});
		assert.match(late, /\[pi-security\] This round is stopped in under a minute\. Store now what a later round must know/);
		// The deadline: pi-security stops the round.
		rounds.round.cut = true;
		rounds.round.cancel();
		await sleep(30);
		assert.equal((t.db().prepare("SELECT outcome FROM planner_rounds WHERE run_id = ? AND round = 1").get(t.runId()) as { outcome: string }).outcome, "interrupted");
		assert.match(await t.roundStarted(), /- The previous round was stopped after 10 min\. What it did not record is lost; read the run state and continue\./);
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
		// The front session steers on the user's word; the worker is told whose word it is.
		const steered = await t.pi.tools.get("steer_intent").execute("s1", { intent_id: seqOf(t.db(), ids[0]), message: "Stop waiting and complete." });
		assert.equal(steered.details.delivery, "delivered");
		const rpc = t.pi.rpcCalls.find((c) => c.method === "steer")!;
		assert.equal(rpc.params.id, rids[0]);
		assert.match(rpc.params.message, /^\[pi-security planner, intent #\d+\] \(from the user\) Stop waiting/);
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.steers.length, 1);

		// A worker that stalled on the model API fails; the next round explains it and resume_intent revives it.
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
		assert.match(await t.roundStarted(), /Failure cause: provider_stall\..*infrastructure failure.*resume_intent/s);

		// The planner's own steer carries no such mark.
		await t.planner("steer_intent", { intent_id: seqOf(t.db(), ids[0]), message: "Record what you have." });
		assert.match(t.pi.rpcCalls.filter((c) => c.method === "steer").at(-1)!.params.message, /^\[pi-security planner, intent #\d+\] Record what you have\./);
		await assert.rejects(t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[0]), message: "continue" }), /only blocked, exhausted, or failed intents can be resumed/);
		const resumed = await t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[1]), message: "The model API stalled; continue." });
		assert.equal(resumed.state, "running");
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
		await assert.rejects(t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[0]), message: "again" }), /parent_ids \["intent #\d+"\]/);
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
		await t.dispatch(ids);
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
		await t.dispatch(ids);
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
		await t.controller.engine.finishRun("aborted", "test", false);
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
		t.controller.engine.checkRefusals();
		await sleep(60);
		const node = getNodeRow(t.db(), ids[0]!)!;
		assert.equal(node.body.attention.reason, "policy_refusals");
		const round = await t.roundStarted();
		assert.match(round, /NEEDS ATTENTION|needs attention/);
		assert.match(round, /Rules of engagement: policy v1/);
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
		const roundsBefore = t.pi.delegations.length;
		const result = (t.controller as any).applyConstraintToggles({ rules: { R2: true }, advisories: { "Keep request rates low.": true } });
		assert.equal(result.version, version + 1);
		const pv = getPolicy(t.db(), t.runId())!;
		assert.equal(pv.approval.method, "panel");
		assert.equal(pv.policy.rules[1]!.disabled, true);
		assert.deepEqual(pv.policy.advisories_off, ["Keep request rates low."]);
		assert.equal((await t.sandbox.judge!("127.0.0.1", 9090)).allowed, true, "the switched-off deny no longer applies");
		assert.deepEqual((t.controller as any).applyConstraintToggles({ rules: { R2: true }, advisories: {} }), {}, "no change, no new version");
		const round = await t.roundStarted();
		assert.equal(t.pi.delegations.length, roundsBefore + 1, "a planner round starts for it");
		assert.match(round, /The user changed the rules of engagement in the control panel \(now policy v\d+\): switched off: R2 deny  net\.connect localhost:9090; switched off: advisory "Keep request rates low\."/);
		assert.match(round, /switched off by the user, not applied: R2 deny  net\.connect localhost:9090/);
		assert.doesNotMatch(round, /advisory \(not enforced\): Keep request rates low/);
		assert.match(round, /advisory \(not enforced\): Do not lock out accounts/);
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

test("the control panel shortcut defaults to a key pi does not use", async () => {
	const t = await setup();
	try {
		assert.ok(t.pi.shortcuts.has("ctrl+\\"), `registered: ${[...t.pi.shortcuts.keys()].join(", ")}`);
		// pi lets an extension's shortcut win over its own binding of the same key, so a clash would hide pi's.
		// pi exports its keybindings only as types: read the defaults from the installed pi.
		const { KEYBINDINGS } = (await import(new URL("core/keybindings.js", import.meta.resolve("@earendil-works/pi-coding-agent")).href)) as {
			KEYBINDINGS: Record<string, { defaultKeys: string | string[] }>;
		};
		const builtIn = Object.values(KEYBINDINGS).flatMap((k) => (Array.isArray(k.defaultKeys) ? k.defaultKeys : [k.defaultKeys]));
		assert.ok(builtIn.includes("ctrl+]"), "the defaults were read");
		assert.ok(!builtIn.includes("ctrl+\\"), "ctrl+\\ is a built-in keybinding of pi");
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

test("usage is recorded per run: the front session's replies and the planner's rounds add up apart, a worker session counts once even when read again", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		const reply = { role: "assistant", usage: { input: 10, output: 5, cacheRead: 100, cacheWrite: 0, cost: { total: 0.01 } } };
		await t.pi.fire("message_end", { message: reply }, t.ctx);
		await t.pi.fire("message_end", { message: reply }, t.ctx);
		await t.pi.fire("message_end", { message: { role: "user", content: "hi" } }, t.ctx);
		const file = workerSession(join(t.cwd, "sessions"), rids[0]!, { input: 1000, output: 200, cost: 0.5 });
		await t.complete(rids[0]!, { results: [{ sessionFile: file }] });
		t.controller.engine.recordWorkerUsage(findIntentBySubagentRun(t.db(), rids[0]!), file);
		// The worker's end started a planner round; pi-subagents reports what the round used when it ends.
		await t.roundStarted();
		await t.endRound({ model: "anthropic/claude-sonnet-5-5", usage: { input: 300, output: 40, cacheRead: 0, cacheWrite: 0, cost: 0.2, turns: 3 } });
		const u = runUsage(t.db(), t.runId());
		assert.equal(u.recorded, true);
		assert.deepEqual([u.front.turns, u.front.input, u.front.cacheRead], [2, 20, 200]);
		assert.deepEqual([u.planner.turns, u.planner.input, u.planner.cost], [3, 300, 0.2]);
		assert.deepEqual([u.workers.turns, u.workers.input, u.workerSessions], [2, 2000, 1], "a session read twice is not counted twice");
		assert.ok(Math.abs(u.total.cost - 1.22) < 1e-9);
		assert.equal(runStatus(t.db(), t.runId()).models.planner, "anthropic/claude-sonnet-5-5");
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
			assert.match(out, /front session in 1\.5k · out 20 · \$2\.50 · 1 replies/);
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
		const roundsBefore = t.pi.delegations.length;
		await t.complete(rids[0]!);
		await sleep(60);
		assert.equal(t.pi.delegations.length, roundsBefore);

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
		c.engine.subagents.stop = async (rid: string) => {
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

// docs/DESIGN.md §22: pi-subagents queues its notices about workers into a turn of the front session that is in progress.
test("a worker notice that joins a turn of the front session is replaced by one neutral line, and the planner's round is told instead", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const notice = (rid: string) => ({ role: "custom", customType: "subagent-notify", content: "Background task completed", display: true, details: { runs: [{ agent: "security-worker", runId: rid }] }, timestamp: 5 });
		await t.pi.fire("agent_start", {});
		await t.complete(rids[0]!);
		const first = await t.pi.fire("message_end", { message: notice(rids[0]!) });
		assert.equal(first.message.role, "custom");
		assert.equal(first.message.customType, "pi-security:notice");
		assert.equal(first.message.timestamp, 5);
		assert.equal(first.message.display, false);
		assert.match(first.message.content, /A worker of the security review reported to the planner\. Nothing needs to be done about it here/);
		assert.doesNotMatch(first.message.content, /Background task completed/);
		// What the worker did goes to the planner's round, whatever the front session is doing.
		assert.match(await t.roundStarted(), new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" -> done`));
		await t.pi.fire("agent_settled", {});

		// The notice that started a turn was answered by stopping that turn; it is not replaced a second time.
		const starting = notice(rids[1]!);
		await t.startTurn({ messageType: "custom", message: starting });
		assert.equal(t.aborted(), 1);
		assert.equal(await t.pi.fire("message_end", { message: starting }), undefined);

		// Other messages are left alone, and so are notices when hiding is switched off.
		assert.equal(await t.pi.fire("message_end", { message: { role: "custom", customType: "subagent-notify", content: "x", details: { runs: [{ agent: "scout", runId: "other" }] } } }), undefined);
		assert.equal(await t.pi.fire("message_end", { message: { role: "assistant", content: [] } }), undefined);
		// A worker stopped at the end of the run reports late: the same neutral line.
		await t.command("stop");
		assert.equal((await t.pi.fire("message_end", { message: notice(rids[1]!) })).message.customType, "pi-security:notice");
		(t.controller as any).config.hideWorkerNotifications = false;
		assert.equal(await t.pi.fire("message_end", { message: notice(rids[1]!) }), undefined);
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
		await t.dispatch(ids);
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
		await t.dispatch(ids);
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
		await t.dispatch(more);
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
		t.ctx.ui.select = async (title: string, options: string[]) => (options.length === 3 && /log in for run/.test(title) ? options[1] : select(title, options));
		const second = (await tool.execute("l2", { name: "bob", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.equal(calls[1].observe, false);
		assert.equal(second.observed_hosts, undefined);
		assert.doesNotMatch(second.next, /request_policy_approval/);
		// Third: no.
		t.ctx.ui.select = async (title: string, options: string[]) => (options.length === 3 && /log in for run/.test(title) ? options[2] : select(title, options));
		const third = (await tool.execute("l3", { name: "carol", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.equal(third.saved, false);
		assert.equal(calls.length, 2);
	} finally {
		await t.cleanup();
	}
});

test("the planner asks for a login itself: pi-security opens the window, checks the session, and a later round is told", async () => {
	const calls: any[] = [];
	// What the window shows on the page only a logged-in user can open, per attempt.
	const pages = ["https://app.test/member/register", "https://app.test/inbox"];
	const login = async (o: any) => {
		calls.push(o);
		let check: any;
		for (;;) {
			const answer = await o.waitForUser();
			if (answer !== true) return { saved: false, cookies: [], origins: 0, refused: [], observed: [], placement: "outside" as const, note: answer?.message ? `the user reported a problem and the login was not completed: "${answer.message}"` : "the user cancelled the login" };
			if (!o.checkUrl) break;
			const final = pages.shift() ?? "https://app.test/member/register";
			check = { url: o.checkUrl, final_url: final, title: "page", passed: final === o.checkUrl };
			if (check.passed) break;
			const next = await o.onCheckFailed(check);
			if (next === "retry") continue;
			if (next === "cancel") return { saved: false, check, cookies: [], origins: 0, refused: [], observed: [], placement: "outside" as const, note: "the user cancelled the login after the logged-in check failed" };
			break;
		}
		return { saved: true, ...(check ? { check } : {}), file: join(o.dir, `${o.name}.json`), cookies: [{ domain: "app.test", count: 2 }], origins: 1, refused: [], observed: [], placement: "outside" as const };
	};
	const t = await setup({ browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined, login } });
	try {
		await t.define();
		const names = plannerToolDeclarations().map((d) => d.name);
		assert.ok(names.includes("request_user_login"), "a round has the tool");
		await assert.rejects(t.planner("request_user_login", { name: "alice", url: "https://app.test/login", reason: "account A" }), /the policy does not allow the browser/);
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "net.connect", host: "app.test" }, { effect: "allow", action: "browser.use" }]);
		await assert.rejects(t.planner("request_user_login", { name: "a b", url: "https://app.test/login", reason: "account A" }), /name must be 1-40 letters/);
		await assert.rejects(t.planner("request_user_login", { name: "alice", url: "https://app.test/login", reason: "account A", check_url: "/inbox" }), /check_url must start with http/);
		// The check fails first (the sign-up page): the user goes back to the window, and the second Done passes.
		const select = t.ctx.ui.select;
		t.ctx.ui.select = async (title: string, options: string[]) => (/does not look logged in/.test(title) ? options[0] : select(title, options));
		const asked = await t.planner("request_user_login", { name: "alice", url: "https://app.test/login", reason: "account A, the attacker", check_url: "https://app.test/inbox" });
		assert.equal(asked.pending, true);
		await sleep(40);
		assert.equal(calls.length, 1, "the window was opened without any model passing the request on");
		assert.equal(calls[0].checkUrl, "https://app.test/inbox");
		assert.ok(t.ctx.dialogs.some((d: string) => d.includes("Open the login window?") && d.includes("account A, the attacker")));
		const failed = t.ctx.dialogs.find((d: string) => d.includes("does not look logged in"))!;
		assert.match(failed, /https:\/\/app\.test\/inbox\) ended at[\s│]+https:\/\/app\.test\/member\/register/);
		assert.match(failed, /Back to the window/);
		// While the window is open, the dialogs repeat what was asked: the user may not remember which account.
		const waiting = t.ctx.dialogs.find((d: string) => d.includes('log in as "alice"'))!;
		assert.match(waiting, /Account and purpose: account A, the attacker/);
		assert.match(waiting, /Login page: https:\/\/app\.test\/login/);
		assert.match(waiting, /Check page: https:\/\/app\.test\/inbox \(opened after Done\)/);
		assert.match(waiting, /Saved as: alice \([^)]*alice\.json\)/);
		assert.match(failed, /Account and purpose: account A, the attacker/);
		const request = t.db().prepare("SELECT kind, state, answer FROM user_requests WHERE id = ?").get(asked.request_id) as { kind: string; state: string; answer: string };
		assert.deepEqual([request.kind, request.state], ["login", "answered"]);
		assert.deepEqual(JSON.parse(request.answer), { saved: true, logged_in: true, state_file: join(".pi-security", "runs", String(t.runId()), "logins", "alice.json") });
		assert.match((t.db().prepare("SELECT summary FROM run_events WHERE kind = 'user_login' ORDER BY id DESC LIMIT 1").get() as { summary: string }).summary, /^login "alice" at https:\/\/app\.test\/login saved, logged-in check passed: cookies/);
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, new RegExp(`- The user logged in for your request #${asked.request_id}: login "alice" is saved \\([^)]*alice\\.json\\)\\. The logged-in check passed \\(https://app\\.test/inbox\\)\\.`));
		assert.match(next, /user logins saved: alice \(saved [^,]+, logged-in check passed\)/);
		// The user cancels the next one: the round is told nothing changed, and not to check or ask again at once.
		t.ctx.ui.select = async (title: string, options: string[]) => (/log in as "bob"/.test(title) ? options[1] : select(title, options));
		const second = await t.planner("request_user_login", { name: "bob", url: "https://app.test/login", reason: "account B, the victim", check_url: "https://app.test/inbox" });
		await sleep(40);
		await t.endRound();
		const third = await t.roundStarted();
		assert.match(third, new RegExp(`- Your login request #${second.request_id} \\("bob"\\) ended without a saved login: the user cancelled the login\\. The saved logins are unchanged: do not dispatch work to check them`));
		assert.match(third, /login attempts, latest last[^\n]*"bob": not saved \(the user cancelled the login\)/);
		assert.doesNotMatch(third, /user logins saved: [^\n]*bob/);
		// The user reports a problem (the site refused the login): the planner gets it.
		const input = t.ctx.ui.input;
		t.ctx.ui.select = async (title: string, options: string[]) => (/log in as "dave"/.test(title) ? options[2] : select(title, options));
		t.ctx.ui.input = async () => "the site answered 429 Too Many Requests";
		const told = await t.planner("request_user_login", { name: "dave", url: "https://app.test/login", reason: "account D", check_url: "https://app.test/inbox" });
		await sleep(40);
		t.ctx.ui.input = input;
		await t.endRound();
		const toldRound = await t.roundStarted();
		assert.match(toldRound, new RegExp(`- Your login request #${told.request_id} \\("dave"\\) ended without a saved login: the user reported a problem and the login was not completed: "the site answered 429 Too Many Requests"\\.`));
		// Saved although the check failed (the user's choice): recorded and told as most likely not logged in.
		t.ctx.ui.select = async (title: string, options: string[]) => (/does not look logged in/.test(title) ? options[1] : select(title, options));
		const forced = await t.planner("request_user_login", { name: "carol", url: "https://app.test/login", reason: "account C", check_url: "https://app.test/inbox" });
		await sleep(40);
		await t.endRound();
		const fourth = await t.roundStarted();
		assert.match(fourth, new RegExp(`request #${forced.request_id}: login "carol" is saved[^\\n]*The logged-in check FAILED: https://app\\.test/inbox ended at https://app\\.test/member/register, and the user chose to save anyway`));
		assert.match(fourth, /carol \(saved [^,]+, logged-in check FAILED: most likely not a logged-in session\)/);
	} finally {
		await t.cleanup();
	}
});

test("the web UI is told the models chosen for the run's next replies as soon as they change", async () => {
	const t = await setup();
	try {
		(t.ctx as any).model = { provider: "anthropic", id: "model-a" };
		await t.define();
		assert.equal(runStatus(t.db(), t.runId()).models.planner, "anthropic/model-a", "before the first reply");
		await t.endRound({ model: "anthropic/model-a:medium", usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, cost: 0, turns: 1 } });
		assert.equal(runStatus(t.db(), t.runId()).models.planner, "anthropic/model-a:medium", "the model that replied");
		// The user selects another model while no round is in progress: shown at once, not after the next round.
		await sleep(5);
		await t.pi.fire("model_select", { model: { provider: "anthropic", id: "model-b" } }, t.ctx);
		assert.equal(runStatus(t.db(), t.runId()).models.planner, "anthropic/model-b");
		// Selecting the same model again does not look like a change after a later reply.
		await sleep(5);
		t.controller.rounds.trigger({ force: true });
		await t.roundStarted();
		await t.endRound({ model: "anthropic/model-b:high", usage: { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, cost: 0, turns: 1 } });
		await t.pi.fire("model_select", { model: { provider: "anthropic", id: "model-b" } }, t.ctx);
		assert.equal(runStatus(t.db(), t.runId()).models.planner, "anthropic/model-b:high");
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
		const origin = /http:\/\/127\.0\.0\.1:\d+(?=\/\n)/.exec(note)?.[0];
		assert.ok(origin, note);
		assert.match(note, /No key is needed/);
		const meta = (await (await fetch(`${origin}/api/meta`)).json()) as { has_records: boolean; default_run: number | null };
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

test("a scheduled pause is set and removed in pi, and pauses the run like /security-review pause when its time has come", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.command("pause in 4h30m");
		const due = getRun(t.db(), t.runId())!.pause_due_at!;
		assert.ok(Math.abs(Date.parse(due) - Date.now() - 270 * 60_000) < 5000);
		assert.match(t.notes.at(-1)!, /run #\d+ pauses at \d\d:\d\d, in 4h 30m\. \/security-review pause cancel removes the schedule\./);
		await t.command("pause soon");
		assert.match(t.notes.at(-1)!, /pause in 4h30m/, "the usage");
		assert.equal(getRun(t.db(), t.runId())!.pause_due_at, due);
		await (t.controller as any).checkScheduledPause();
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "not before its time");
		await t.command("pause cancel");
		assert.equal(getRun(t.db(), t.runId())!.pause_due_at, null);
		assert.match(t.notes.at(-1)!, /the scheduled pause of run #\d+ is removed\./);

		// Its time has come: the next tick pauses the run.
		await t.command("pause in 1m");
		t.db().prepare("UPDATE runs SET pause_due_at = ? WHERE id = ?").run(new Date(Date.now() - 1000).toISOString(), t.runId());
		t.pi.rpcCalls.length = 0;
		await (t.controller as any).checkScheduledPause();
		const run = getRun(t.db(), t.runId())!;
		assert.ok(isPaused(run));
		assert.equal(run.pause_due_at, null, "the schedule is used up");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id).sort(), [...rids].sort());
		for (const id of ids) assert.equal(getNodeRow(t.db(), id)!.body.hold.mode, "session");
		assert.match(t.notes.at(-1)!, /run #\d+ paused as scheduled\. 2 workers stopped, their sessions are kept\. \/security-review resume \[message\] continues it\./);
		assert.equal(runStatus(t.db(), t.runId()).run.paused_as_scheduled, true);
		await t.command("pause in 1h");
		assert.match(t.notes.at(-1)!, /already paused/);
	} finally {
		await t.cleanup();
	}
});

test("pause interrupts every worker and holds its intent; nothing runs or wakes the planner until resume", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const third = addIntents(t.db(), t.runId(), [{ title: "Third", objective: "o3", done_when: "d", method: "source_review" }]).ids[0]!;
		await t.dispatch([third]);
		assert.equal(getNodeRow(t.db(), third)!.state, "queued", "no free slot");
		t.ctx.idle = false;
		t.pi.rpcCalls.length = 0;
		await t.command("pause");
		assert.equal(t.aborted(), 1, "the front session's turn ends");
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
		const roundsBefore = t.pi.delegations.length;
		for (const rid of rids) await t.complete(rid, { success: false, state: "paused" });
		await sleep(60);
		assert.equal(t.pi.delegations.length, roundsBefore, "no planner round while paused");
		assert.equal(getNodeRow(t.db(), third)!.state, "queued", "the queue does not move while paused");
		assert.equal(t.pi.rpcCalls.filter((c) => c.method === "spawn").length, 0);
		// The front session's review tools are dropped, and a worker notice starts nothing even when notices are shown.
		const { opts } = await t.startTurn();
		assert.ok(!opts.selectedTools.includes("add_hint"), "the review tools are off while paused");
		(t.controller as any).config.hideWorkerNotifications = false;
		await t.startTurn({ messageType: "custom", message: { role: "custom", customType: "subagent-notify", content: "paused", details: { runs: [{ agent: "security-worker", runId: rids[0] }] } } });
		assert.equal(t.aborted(), 2, "the notice's turn is aborted");
		await t.command("new review");
		assert.match(t.notes.at(-1)!, /run #\d+ is paused\. Use \/security-review resume to continue it, or \/security-review stop/, "a paused run is still the directory's run");
		await t.command("pause");
		assert.match(t.notes.at(-1)!, /already paused/);

		// Resume with a message: the sessions are revived first, then the queue moves. The message is a
		// direction for the planner, kept as a hint, and the planner's next round is told how the intents continue.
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
		const round = await t.roundStarted();
		assert.equal(t.pi.delegations.length, roundsBefore + 1);
		assert.match(round, /- The run was paused and the user resumed it\. These intents were held, not failed; they continue as they were, do not re-plan, split, or resume them: /);
		assert.match(round, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" continues in its worker's session`));
		assert.match(round, /The user gave a direction with it \(hint #1\): Check the invoice download first\./);
		assert.match(round, /User directions [^\n]*\n- hint #1 \([^)]*\): Check the invoice download first\./);
		assert.equal(t.pi.userMessages.length, 1, "only the kickoff: the front session gets no turn for it");
		const { opts: after } = await t.startTurn();
		assert.ok(after.selectedTools.includes("add_hint"), "the review tools are back");
	} finally {
		await t.cleanup();
	}
});

/** Rewrite the pi-security.json the tests use (PI_SECURITY_CONFIG) for the rest of fn, as a user edits it. */
async function withConfig(values: Record<string, unknown>, fn: (write: (more: Record<string, unknown>) => void) => Promise<void>): Promise<void> {
	const file = process.env.PI_SECURITY_CONFIG!;
	const original = readFileSync(file, "utf8");
	const base = JSON.parse(original);
	const write = (more: Record<string, unknown>) => writeFileSync(file, JSON.stringify({ ...base, ...values, ...more }));
	try {
		await fn(write);
	} finally {
		writeFileSync(file, original);
	}
}

test("settings changed while paused apply on resume: models, worker slots, auto mode, sandbox, language; paused workers start anew", async () => {
	const t = await setup();
	try {
		await withConfig({}, async (write) => {
			const { ids, rids } = await t.activate();
			const third = addIntents(t.db(), t.runId(), [{ title: "Third", objective: "o3", done_when: "d", method: "source_review" }]).ids[0]!;
			await t.dispatch([third]);
			assert.equal(getNodeRow(t.db(), third)!.state, "queued", "two slots");
			assert.equal(getNodeRow(t.db(), ids[0]!)!.body.subagent.launch?.length, 16, "the launch is recorded");
			await t.command("pause");
			for (const rid of rids) await t.complete(rid, { success: false, state: "paused" });
			write({ maxWorkers: 3, workerModel: "prov/worker-x", workerThinking: "low", plannerModel: "prov/planner-y", autoMode: true, sandbox: false, outputLanguage: "ko", autoModeWaitSeconds: 7 });
			t.pi.rpcCalls.length = 0;
			const roundsBefore = t.pi.delegations.length;
			await t.command("resume");
			const config = (t.controller as any).config;
			assert.deepEqual([config.maxWorkers, config.workerModel, config.plannerModel, config.autoModeWaitSeconds], [3, "prov/worker-x", "prov/planner-y", 7]);
			for (const name of ["security-worker", "security-worker-browser"]) {
				assert.equal(t.pi.agentDefinitions.get(name).model, "prov/worker-x", `${name} is registered again`);
				assert.equal(t.pi.agentDefinitions.get(name).thinking, "low");
			}
			const run = getRun(t.db(), t.runId())!;
			assert.equal(run.auto_mode, 1, "auto mode follows the file");
			assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "disabled", "the sandbox follows the file");
			assert.match(getEnforcement(t.db(), t.runId())!.reason!, /"sandbox": false/);
			assert.deepEqual(getRunLanguage(t.db(), t.runId()), { name: "Korean", fixed: true });
			assert.equal((t.controller as any).bashMode().kind, "direct");
			// The paused workers were launched with other settings: new workers take their intents over, not their sessions.
			assert.equal(t.pi.rpcCalls.filter((c) => c.method === "resume").length, 0, "no session is revived");
			const spawns = t.pi.rpcCalls.filter((c) => c.method === "spawn");
			assert.equal(spawns.length, 3, "three slots: both held intents and the third");
			for (const s of spawns) assert.equal(s.params.extensionBindings["pi-security/1"].sandbox, "disabled");
			for (const s of spawns) assert.deepEqual(s.params.intercomBridge, { mode: "off" }, "no supervisor answers a worker");
			for (const id of [...ids, third]) assert.equal(getNodeRow(t.db(), id)!.state, "running");
			assert.match(getNodeRow(t.db(), ids[0]!)!.body.resumes.at(-1).message, /started again after a pause/);
			const round = await t.roundStarted();
			assert.equal(t.pi.delegations.length, roundsBefore + 1);
			assert.equal(t.pi.delegations.at(-1).model, "prov/planner-y", "the planner round uses plannerModel");
			assert.match(round, /intent #\d+ "Map the service" was started again with a new worker/);
			assert.match(round, /pi-security\.json was changed meanwhile: the sandbox is now OFF[^;]*; auto mode is now on[^;]*; records and reports are written in Korean from now on\./);
			assert.ok(t.notes.some((n) => /run #\d+ now runs WITHOUT the sandbox/.test(n)));
			assert.ok(t.notes.some((n) => /auto mode is now on for run #\d+/.test(n)));
		});
	} finally {
		await t.cleanup();
	}
});

test("a resume without changes to the file keeps what the user switched for the run, and revives paused workers in their sessions", async () => {
	const t = await setup();
	try {
		await withConfig({}, async (write) => {
			write({});
			const { rids } = await t.activate();
			await t.command("auto on");
			assert.equal(getRun(t.db(), t.runId())!.auto_mode, 1);
			await t.command("pause");
			for (const rid of rids) await t.complete(rid, { success: false, state: "paused" });
			// A setting that does not reach workers changes; the run's own settings do not.
			write({ autoModeWaitSeconds: 9 });
			t.pi.rpcCalls.length = 0;
			await t.command("resume");
			assert.equal((t.controller as any).config.autoModeWaitSeconds, 9);
			assert.equal(getRun(t.db(), t.runId())!.auto_mode, 1, "auto on for this run stays: autoMode in the file did not change");
			assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "enforced");
			assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "resume").map((c) => c.params.id).sort(), [...rids].sort(), "same launch: the sessions are revived");
			assert.doesNotMatch(await t.roundStarted(), /pi-security\.json was changed/);
		});
	} finally {
		await t.cleanup();
	}
});

test("the file turning the sandbox on: resume starts it, or the run stays paused when it cannot", async () => {
	const sandbox = new FakeSandbox();
	const t = await setup({ sandbox });
	try {
		await withConfig({ sandbox: false }, async (write) => {
			write({});
			(t.controller as any).reloadConfig();
			await t.command("Review the sample service");
			assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "disabled");
			assert.equal(sandbox.started, 0);
			await t.command("pause");
			write({ sandbox: true });
			sandbox.startError = "bwrap: No permissions to create new namespace";
			await t.command("resume");
			assert.match(t.notes.at(-1)!, /run #\d+ was not resumed: pi-security\.json turns the sandbox on, but it cannot start/);
			assert.ok(isPaused(getRun(t.db(), t.runId())), "still paused");
			assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "disabled");
			sandbox.startError = undefined;
			await t.command("resume");
			assert.ok(!isPaused(getRun(t.db(), t.runId())));
			assert.equal(getEnforcement(t.db(), t.runId())!.sandbox, "enforced");
			assert.equal(sandbox.started, 1);
			assert.equal((t.controller as any).bashMode().kind, "sandbox");
			assert.ok(t.notes.some((n) => /run #\d+ now runs in the sandbox/.test(n)));
		});
	} finally {
		await t.cleanup();
	}
});

test("resume_intent does not revive a worker launched with settings that changed since", async () => {
	const t = await setup();
	try {
		await withConfig({}, async (write) => {
			write({});
			const { ids, rids } = await t.activate();
			await t.complete(rids[0]!, { success: false, state: "failed", summary: "it broke" });
			await t.endRound().catch(() => {});
			await t.roundStarted();
			await t.command("pause");
			write({ workerModel: "prov/worker-x" });
			await t.command("resume");
			await t.roundStarted();
			await assert.rejects(t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[0]!), message: "go on" }), /launched with settings that have changed since[\s\S]*parent_ids/);
		});
	} finally {
		await t.cleanup();
	}
});

/** A worker session that ended in a model API error, as pi writes it. */
function failedSession(cwd: string, name: string, errorMessage: string, rawStopReason?: string): string {
	const file = join(cwd, `${name}.jsonl`);
	const ts = (m: number) => new Date(Date.UTC(2026, 0, 1, 0, m)).toISOString();
	writeFileSync(
		file,
		[
			{ type: "message", timestamp: ts(0), message: { role: "assistant", stopReason: "toolUse", content: [{ type: "toolCall", name: "bash" }] } },
			{ type: "message", timestamp: ts(1), message: { role: "toolResult", content: [] } },
			{ type: "message", timestamp: ts(2), message: { role: "assistant", stopReason: "error", errorMessage, ...(rawStopReason ? { rawStopReason } : {}), content: [] } },
		]
			.map((r) => JSON.stringify(r))
			.join("\n"),
	);
	return file;
}

test("a request the model declines ends its intent alone: the run goes on, the planner and the user are told", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		t.pi.rpcCalls.length = 0;
		const file = failedSession(t.cwd, "declined", "This request was flagged by the provider's cyber safeguards", "refusal");
		await t.complete(rids[0]!, { success: false, state: "failed", summary: "Assistant request failed.", results: [{ sessionFile: file, error: "Assistant request failed." }] });
		const node = getNodeRow(t.db(), ids[0]!)!;
		assert.deepEqual([node.state, node.body.completion.diagnosis.cause], ["failed", "model_refusal"]);
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "the run is not paused");
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "running", "the other worker goes on");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt" || c.method === "stop"), []);
		const round = await t.roundStarted();
		assert.match(round, /Failure cause: model_refusal\. The model declined a request of this worker \("This request was flagged by the provider's cyber safeguards"\)\. Work before that: 1 tool call/);
		assert.match(round, /This says nothing about the target: the intent's question is still open.*Do not send the same request again, reworded or not/);
		assert.doesNotMatch(round, /infrastructure failure/);
		assert.match(t.notes.at(-1)!, /the model declined a request of the worker of intent #1: This request was flagged.*This intent failed; the other workers go on\.$/);
		await t.endRound();

		// From the third intent on, the user is told what may help.
		const { ids: more } = addIntents(t.db(), t.runId(), [1, 2].map((n) => ({ title: `Direction ${n}`, objective: `o${n}`, done_when: "d", method: "source_review" as const })));
		await t.complete(rids[1]!);
		await t.dispatch(more);
		for (const id of more) await t.complete(getNodeRow(t.db(), id)!.body.subagent.runId, { success: false, state: "failed", summary: "failed", results: [{ sessionFile: file, error: "failed" }] });
		assert.match(t.notes.at(-1)!, /3 intents of this run ended this way: another model may be needed for them \(set workerModel in pi-security\.json, then pause and resume the run\)/);
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
	} finally {
		await t.cleanup();
	}
});

test("a worker that ends without complete_intent has not settled its intent: it failed, and can be resumed", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.endQuietly(rids[0]!, { summary: "I can't help with that." });
		const node = getNodeRow(t.db(), ids[0]!)!;
		assert.deepEqual([node.state, node.body.completion.diagnosis.cause], ["failed", "ended_early"]);
		const round = await t.roundStarted();
		assert.match(round, /-> failed\. Worker summary: I can't help with that\./);
		assert.match(round, /Failure cause: ended_early\. The worker ended without complete_intent\..*The intent is not settled\. resume_intent intent #1/);
		const resumed = await t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[0]), message: "Finish with complete_intent." });
		assert.equal(resumed.state, "running");
	} finally {
		await t.cleanup();
	}
});

test("resume_intent answers a blocked worker in its own session, and the leads it had returned stay", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		completeIntent(t.db(), ids[0]!, { outcome: "blocked", summary: "The driver hangs. May I restart the VM?", leads: [{ title: "The cleanup IOCTL frees twice", evidence: "driver.sys@0x14000" }] });
		await t.complete(rids[0]!);
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "blocked");
		assert.match(await t.roundStarted(), /-> blocked\. Worker summary: The driver hangs\. May I restart the VM\?[\s\S]*Answer it with resume_intent intent #1/);
		t.pi.rpcCalls.length = 0;
		const resumed = await t.planner("resume_intent", { intent_id: seqOf(t.db(), ids[0]), message: "Yes, restart it." });
		assert.equal(resumed.state, "running");
		const call = t.pi.rpcCalls.find((c) => c.method === "resume")!;
		assert.equal(call.params.id, rids[0], "the same worker session");
		assert.match(call.params.message, /Continue intent #1 in this session\. Yes, restart it\./);
		// The worker reports again without repeating its lead: the lead is still there, under its number.
		await t.complete(getNodeRow(t.db(), ids[0]!)!.body.subagent.runId);
		const done = getNodeRow(t.db(), ids[0]!)!;
		assert.equal(done.state, "done");
		assert.deepEqual(done.body.outcome.leads.map((l: { title: string }) => l.title), ["The cleanup IOCTL frees twice"]);
	} finally {
		await t.cleanup();
	}
});

test("a model API error in a worker pauses the run: its intent waits in its session, the others are interrupted, and no planner round starts", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		const roundsBefore = t.pi.delegations.length;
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
		assert.equal(t.pi.delegations.length, roundsBefore, "no planner round starts");
		const events = (t.db().prepare("SELECT actor, summary FROM run_events WHERE run_id = ? AND kind = 'run_status' ORDER BY id DESC LIMIT 1").get(t.runId()) as { actor: string; summary: string });
		assert.equal(events.actor, "system");
		assert.match(events.summary, /^run paused: the model API failed for the worker of intent #\d+: 429 rate_limit_error/);
		assert.deepEqual([pauseReason(t.db(), t.runId())!.failure, runStatus(t.db(), t.runId()).pause!.failure], [true, true]);
		assert.match(t.notes.at(-1)!, /run #\d+ paused: the model API failed for the worker of intent #\d+: 429 rate_limit_error.*\. 1 worker stopped, its session is kept\. \/security-review resume \[message\] continues it when the cause is gone\./);
		// The interrupted worker reports; a second worker failing the same way while paused is held the same way.
		await t.complete(rids[1]!, { success: false, state: "paused" });
		assert.equal(t.pi.delegations.length, roundsBefore);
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
		assert.equal(t.pi.delegations.length, 1, "no further planner round");
	} finally {
		await t.cleanup();
	}
});

test("a model API error in a planner round pauses the run; what the round was told is told again after resume", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		// A worker finishes; the round that is to be told fails on the model API.
		t.pi.delegationFail = "502 Bad Gateway; model API: transient_other (the provider returned an error)";
		t.pi.rpcCalls.length = 0;
		await t.complete(rids[0]!);
		await sleep(80);
		assert.ok(isPaused(getRun(t.db(), t.runId())));
		assert.equal(pauseReason(t.db(), t.runId())!.reason, "the model API failed for the planner: 502 Bad Gateway; model API: transient_other (the provider returned an error)");
		assert.deepEqual(t.pi.rpcCalls.filter((c) => c.method === "interrupt").map((c) => c.params.id), [rids[1]], "the running worker stops");
		assert.equal(t.aborted(), 0, "the front session is left alone");
		assert.match(t.notes.at(-1)!, /paused: the model API failed for the planner: 502 Bad Gateway.*\. 1 worker stopped/);
		assert.equal((t.db().prepare("SELECT outcome FROM planner_rounds WHERE run_id = ? AND round = 2").get(t.runId()) as { outcome: string }).outcome, "failed");
		await sleep(60);
		assert.equal(t.pi.delegations.length, 2, "no round is tried while paused");
		// Resume: the finished worker's result reaches the planner with the next round.
		t.pi.delegationFail = undefined;
		await t.command("resume");
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		const round = await t.roundStarted();
		assert.match(round, new RegExp(`intent #${seqOf(t.db(), ids[0]!)} "Map the service" -> done`));
		assert.match(round, /- The run was paused and the user resumed it\./);
	} finally {
		await t.cleanup();
	}
});

test("a planner round that fails without a model API error pauses the run and does not blame the model API", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		t.pi.delegationFail = 'Subagent produced no output after terminal assistant stopReason "length".';
		t.pi.delegationDiagnostics = undefined;
		await t.complete(rids[0]!);
		await sleep(80);
		const pause = pauseReason(t.db(), t.runId())!;
		assert.equal(pause.reason, 'the planner\'s round failed: Subagent produced no output after terminal assistant stopReason "length".');
		assert.equal(pause.failure, true, "auto mode resumes it like a model API failure");
		assert.doesNotMatch(t.notes.at(-1)!, /model API/);
		// Auto mode, switched on now, tries again and names the cause.
		t.pi.delegationFail = undefined;
		t.controller.autoWaitMs = 20;
		await t.command("auto on");
		await until(() => !isPaused(getRun(t.db(), t.runId())!));
		assert.match(events(t, "run_status").at(-1)!, /run resumed: by auto mode, after a failed planner round/);
	} finally {
		await t.cleanup();
	}
});

test("a planner round that only ends without text has completed, unless the model API failed", async () => {
	for (const failed of [false, true]) {
		const t = await setup();
		try {
			const { rids } = await t.activate();
			t.pi.delegationFail = "Subagent produced no output (possible model cold-start or empty response).";
			t.pi.delegationDiagnostics = failed ? { errorCount: 1 } : undefined;
			await t.complete(rids[0]!);
			await sleep(80);
			assert.equal(isPaused(getRun(t.db(), t.runId())), failed);
			assert.equal((t.db().prepare("SELECT outcome FROM planner_rounds WHERE run_id = ? AND round = 2").get(t.runId()) as { outcome: string }).outcome, failed ? "failed" : "ended");
			if (failed) assert.match(pauseReason(t.db(), t.runId())!.reason, /^the model API failed for the planner: /);
		} finally {
			await t.cleanup();
		}
	}
});

test("a failed reply of the front session does not pause the run", async () => {
	const t = await setup();
	try {
		await t.activate();
		await t.pi.fire("agent_start", {}, t.ctx);
		await t.pi.fire("message_end", { message: { role: "assistant", stopReason: "error", errorMessage: "429", content: [] } }, t.ctx);
		await t.pi.fire("agent_settled", { aborted: false }, t.ctx);
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "the planner and the workers do not depend on this session's turn");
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
		assert.match(await t.roundStarted(), /was started again with a new worker, which reads what was already recorded/);
		assert.deepEqual(t.pi.sent.filter((m) => m.options?.triggerTurn), [], "the front session gets no turn for a resume");
	} finally {
		await t.cleanup();
	}
});

test("workers stopped from outside pause the run once no planner round is in progress, and resume continues them", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		// pi-subagents' "stop all" while a planner round is in progress.
		t.controller.rounds.trigger({ force: true });
		await t.roundStarted();
		for (const rid of rids) await t.complete(rid, { success: false, state: "stopped", stopped: true });
		await sleep(60);
		for (const id of ids) assert.deepEqual([getNodeRow(t.db(), id)!.state, getNodeRow(t.db(), id)!.body.hold.mode], ["queued", "restart"], "held, not failed");
		assert.ok(!isPaused(getRun(t.db(), t.runId())), "not while a round is in progress");
		await t.endRound();
		assert.ok(isPaused(getRun(t.db(), t.runId())), "paused once the round has ended");
		await sleep(60);
		assert.equal(t.pi.delegations.length, 2, "no round is started for a stop");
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
		assert.equal(t.pi.delegations.length, 1, "no planner round while paused");
	} finally {
		await t.cleanup();
	}
});

test("a stop the user or the planner asked for (stop_intent) still cancels; a worker that finished its intent still completes", async () => {
	const t = await setup();
	try {
		const { ids, rids } = await t.activate();
		await t.pi.tools.get("stop_intent").execute("s", { intent_id: seqOf(t.db(), ids[0]), reason: "not needed" });
		await t.complete(rids[0]!, { success: false, state: "stopped", stopped: true });
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "cancelled");
		// The planner is told that it was the user who stopped it.
		assert.match(await t.roundStarted(), new RegExp(`- The user stopped intent #${seqOf(t.db(), ids[0]!)}: not needed\\. Do not dispatch the same work again unless the user asks\\.`));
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
		t.controller.engine.runToIntent.clear();
		assert.ok(!isPaused(getRun(t.db(), t.runId())));
		t.pi.rpcCalls.length = 0;
		await t.command("resume");
		const spawned = t.pi.rpcCalls.filter((c) => c.method === "spawn");
		assert.equal(spawned.length, 1, "only the intent its stop ended");
		assert.match(spawned[0]!.params.task, new RegExp(`intent #${seqOf(t.db(), ids[0]!)}`));
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "running");
		assert.equal(getNodeRow(t.db(), ids[1]!)!.state, "failed", "a real failure is left to the planner");
		assert.equal(getNodeRow(t.db(), ids[0]!)!.body.resumes.at(-1).previous_run_id, rids[0]);
		assert.match(await t.roundStarted(), /- The run was taken up again in another pi session\./);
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
		await t.controller.engine.finishRun("completed", "all goals resolved", false);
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
		await t.controller.engine.checkCompletion();
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}run_overview`, isError: false });
		await sleep(20);
		assert.equal(getRun(t.db(), run.id)!.status, "scoping", "not completed again");
		assert.equal(t.notes.length, notes);
		assert.match(t.notes.at(-1)!, /run #\d+ \(completed\) continued in this session\. What your message adds is drafted and shown to you for confirmation; \/security-review stop before then leaves the run as it was\./);
		const note = t.pi.sent.slice(sent).find((s) => s.message.customType === "pi-security:continue")!;
		assert.equal(note.options.triggerTurn, false, "the user's message starts the turn");
		assert.match(note.message.content, /Run #\d+ was completed and the user continued it\.[\s\S]*Continued by the user \(1x; last from completed\)[\s\S]*The user's message follows/);
		assert.equal(t.pi.userMessages.at(-1), "Also check the admin API, using finding #3 of run #9");
		const { opts } = await t.startTurn();
		assert.match(opts.sections.security_review_planner!, /## Continuing an ended run \(current phase\)/);
		assert.ok(SCOPING_TOOLS.every((n) => opts.selectedTools.includes(n)) && !opts.selectedTools.includes("add_hint"), "the tools of scoping");
		assert.equal(t.pi.delegations.length, 1, "no planner round before the user confirms");
		// A second run cannot start, and resume is for live runs.
		await t.command("Another review");
		assert.match(t.notes.at(-1)!, /still scoping/);
		await t.command("stop");
		const back = getRun(t.db(), run.id)!;
		assert.deepEqual([back.status, back.ended_at, back.report_path], ["completed", run.ended_at, run.report_path]);
		assert.equal(readFileSync(reportFile, "utf8"), report, "the report is unchanged");
		assert.match(t.notes.at(-1)!, /run #\d+ is completed again, as it was before \/security-review continue\. Its report is unchanged\./);
		assert.ok(!(await t.startTurn()).opts.selectedTools.some((n) => n.startsWith(MCP_TOOL_PREFIX)), "the review tools are gone");
		assert.equal(getNodeRow(t.db(), ids[0]!)!.state, "done");
	} finally {
		await t.cleanup();
	}
});

test("a continued run adds the confirmed goals, starts the planner's rounds again, and ends with a report that tells about it", async () => {
	const t = await setup();
	try {
		const { rids } = await t.activate();
		for (const rid of rids) await t.complete(rid);
		await t.controller.engine.finishRun("completed", "all goals resolved", false);
		const runId = t.runId();
		await t.command("continue Also check the admin API");
		await t.startTurn();
		await t.pi.fire("agent_start");
		confirm(t.db(), runId);
		defineRun(t.db(), runId, { goals: [{ text: "Admin API authorization", success_criteria: "each admin endpoint reviewed" }] });
		await t.pi.fire("tool_execution_end", { toolName: `${MCP_TOOL_PREFIX}define_run`, isError: false });
		await t.pi.fire("agent_settled");
		const round = await t.roundStarted();
		assert.match(round, /\nThe run is active again: what the user confirmed is recorded\. Create intents for the new goals, dispatch them, and end the round\./);
		assert.match(round, /Admin API authorization/);
		const next = await t.startTurn();
		assert.match(next.opts.sections.security_review_planner!, /## While the review runs \(current phase\)/);
		await t.controller.engine.finishRun("completed", "all goals resolved", false);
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
		await t.controller.engine.finishRun("completed", "all goals resolved", false);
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
		assert.match(note.message.content, /Run #\d+ was aborted and the user continued it\.[\s\S]*the planner continues toward the open goals\. Tell the user so in one sentence\./);
		assert.match(await t.roundStarted(), /- The user continued this run after it was stopped\. Intents the stop cancelled are not restarted: dispatch again what is still needed\./);
		const { opts } = await t.startTurn();
		assert.ok(opts.selectedTools.includes("add_hint"));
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
		await t.dispatch(ids);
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
		await t.dispatch(more);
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
		t.controller.engine.scheduleIdaReap = (ms: number, reason: string) => scheduled.push([ms, reason]);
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
		await t.controller.engine.reapIda(t.runId(), "after the last worker ended");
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
		assert.match(event.summary, new RegExp(`IDA left running after the last worker ended: process ${ida.pid} ${process.platform === "win32" ? "was killed" : "saved and exited"}`));
	} finally {
		for (const pid of pids)
			try {
				process.kill(pid, "SIGKILL");
			} catch {}
		await t.cleanup();
	}
});

// ── auto mode (docs/DESIGN.md §36) ──────────────────────────────

/** Nobody is at pi: its dialogs stay open until pi-security closes them. Returns how many are open. */
function nobodyThere(ctx: any): { open: () => number } {
	let open = 0;
	ctx.ui.custom = (factory: any, options: any) =>
		options?.blocked
			? new Promise((resolve) => {
					open++;
					factory({ requestRender: () => {}, terminal: { rows: 40 } }, { fg: (_c: unknown, s: string) => s, bold: (s: string) => s }, undefined, (r: unknown) => {
						open--;
						resolve(r);
					});
				})
			: Promise.resolve(undefined);
	return { open: () => open };
}
const until = async (ok: () => boolean, ms = 1500) => {
	for (let waited = 0; waited < ms && !ok(); waited += 10) await sleep(10);
	assert.ok(ok(), "happened in time");
};
const events = (t: { db(): any; runId(): number }, kind: string) => (t.db().prepare("SELECT summary FROM run_events WHERE run_id = ? AND kind = ? ORDER BY id").all(t.runId(), kind) as Array<{ summary: string }>).map((e) => e.summary);

test("auto mode is off unless switched on: a question nobody answers waits, and the reviewer is not asked", async () => {
	let asked = 0;
	const t = await setup({ autoJudge: async () => (asked++, '{"choice":0,"reason":"r","note":""}') });
	try {
		await t.define();
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 30;
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "api.example.com", ports: "443" }], reason: "reach the API" });
		await sleep(150);
		assert.deepEqual([pi.open(), asked, getPolicy(t.db(), t.runId())!.version], [1, 0, 1]);
		assert.equal(shownAsks(t.db())[0]!.view.auto_at, undefined);
		// Switched on during the question: the wait starts then, and the reviewer answers.
		await t.command("auto on");
		assert.match(t.notes.at(-1)!, /auto mode is now on for run #\d+\. Questions nobody answers within 30 s/);
		await until(() => getPolicy(t.db(), t.runId())!.version === 2);
		assert.deepEqual([pi.open(), asked], [0, 1]);
		assert.equal(getRun(t.db(), t.runId())!.auto_mode, 1);
		assert.deepEqual(events(t, "auto_mode"), ["auto mode on"]);
		await t.command("auto");
		assert.match(t.notes.at(-1)!, /auto mode is on for run #/);
		await t.command("auto off");
		assert.match(t.notes.at(-1)!, /auto mode is now off/);
		await assert.rejects(Promise.resolve().then(() => t.command("auto maybe")), () => true).catch(() => {});
	} finally {
		await t.cleanup();
	}
});

test("auto mode: the reviewer approves or rejects the planner's rules by what the user wrote, and the planner is told why", async () => {
	const seen: string[] = [];
	let reply = '{"choice":0,"reason":"The user named the API as the target and set no limit on its hosts.","note":""}';
	const t = await setup({ autoJudge: async (system, user) => (seen.push(`${system}\n${user}`), reply) });
	try {
		await t.define();
		await t.command("auto on");
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 30;
		const first = await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "api.example.com", ports: "443" }], reason: "a worker was refused at the API" });
		await sleep(10);
		const [ask] = shownAsks(t.db());
		assert.ok(ask!.view.auto_at, "the page is told when the question is answered automatically");
		assert.match(t.ctx.dialogs?.at?.(-1) ?? "Auto mode", /Auto mode/);
		await until(() => getPolicy(t.db(), t.runId())!.version === 2);
		const pv = getPolicy(t.db(), t.runId())!;
		assert.equal(pv.approval.method, "auto");
		assert.equal(pi.open(), 0, "the dialog in pi was closed");
		// What the reviewer was given: the user's words apart from the record, and the options by number.
		assert.match(seen[0]!, /<request>\nReview the sample service\n<\/request>/);
		assert.match(seen[0]!, /<scope>[\s\S]*Goals:[\s\S]*<\/scope>/);
		assert.match(seen[0]!, /<kind>a change of the network rules, asked by the planner<\/kind>/);
		assert.match(seen[0]!, /<options>\n0: Approve\n1: Reject \[takes text, optional: put it in note\]\n<\/options>/);
		assert.match(seen[0]!, /a worker was refused at the API/);
		assert.doesNotMatch(seen[0]!, /<user_instruction>\n/, "the planner's question does not come from an instruction to the front session");
		const shown = shownAsks(t.db()).find((a) => a.id === ask!.id)!;
		assert.deepEqual([shown.state, shown.via, shown.answer?.label], ["answered", "auto", "Approve"]);
		assert.match(shown.answer!.reason!, /set no limit/);

		// A rejection names what crossed the user's words, so the rest can be requested again.
		reply = '{"choice":1,"reason":"The user wrote that production must not be touched.","note":"The rule for www.example.com crosses \\"production must not be touched\\". Request the others again without it."}';
		const second = await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "www.example.com", ports: "443" }], reason: "reach production" });
		await until(() => events(t, "auto_decision").length === 2);
		assert.equal(getPolicy(t.db(), t.runId())!.version, 2, "nothing changed");
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, new RegExp(`Auto mode's reviewer \\(the user did not answer\\) approved your policy request #${first.request_id}: policy v2 is in force`));
		assert.match(next, new RegExp(`Auto mode's reviewer \\(the user did not answer\\) rejected your policy request #${second.request_id} with this feedback: The rule for www\\.example\\.com crosses`));
		assert.match(next, /Reason: The user wrote that production must not be touched\./);
		assert.match(next, /Auto mode is on: the user may be away/);
		assert.match(events(t, "auto_decision")[0]!, /Approve policy version 2\?: Approve\. The user named the API/);
		assert.match(renderReportFor(t), /Decided by auto mode[\s\S]*Approve policy version 2\?: Approve/);
		assert.match(renderReportFor(t), /approved by auto mode/);
	} finally {
		await t.cleanup();
	}
});

test("auto mode: the user's own answer within the wait is the answer, and a reply that is no verdict leaves the question open", async () => {
	let asked = 0;
	const t = await setup({ autoJudge: async () => (asked++, "I think it should be approved.") });
	try {
		await t.define();
		await t.command("auto on");
		t.controller.autoWaitMs = 200;
		// The user is there: the fake context answers at once.
		t.ctx.ui.confirm = async () => true;
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "api.example.com", ports: "443" }], reason: "reach the API" });
		await until(() => getPolicy(t.db(), t.runId())!.version === 2);
		assert.equal(getPolicy(t.db(), t.runId())!.approval.method, "ui.confirm");
		assert.equal(asked, 0);
		// Nobody there, and the reviewer's replies are not verdicts: asked twice per try, a few tries, then left to the user.
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 20;
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "b.example.com", ports: "443" }], reason: "reach b" });
		await until(() => asked >= 6, 3000);
		await sleep(120);
		assert.deepEqual([asked, pi.open(), getPolicy(t.db(), t.runId())!.version], [6, 1, 2]);
		assert.equal(shownAsks(t.db()).at(-1)!.view.auto_at, undefined, "the page no longer announces an automatic answer");
	} finally {
		await t.cleanup();
	}
});

test("auto mode: a goal is kept until the records show it is out of reach; a third request without new facts is left to the user", async () => {
	const verdicts = ['{"choice":1,"reason":"Two attempts do not show it is out of reach.","note":"Not tried yet: trace the handler\'s source."}'];
	const t = await setup({ autoJudge: async () => verdicts[0]! });
	try {
		await t.define([{ text: "g1", success_criteria: "c" }, { text: "g2", success_criteria: "c" }]);
		await t.command("auto on");
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 20;
		const goal = listGoals(t.db(), t.runId())[0]!;
		const ask = () => t.planner("request_user_decision", { question: "Nothing found for goal #1. Abandon it?", options: [{ label: "Abandon goal #1" }, { label: "Keep trying" }], goal_ids: [goal.seq] });
		const first = await ask();
		await until(() => events(t, "auto_decision").length === 1);
		await assert.rejects(t.planner("abandon_goal", { goal_id: goal.seq, reason: "r", request_id: first.request_id }), /does not agree to abandoning/);
		await ask();
		await until(() => events(t, "auto_decision").length === 2);
		await t.endRound();
		const next = await t.roundStarted();
		assert.match(next, new RegExp(`Auto mode's reviewer answered your request #${first.request_id} \\("[^"]*"\\) in the place of the user, who did not answer: Keep trying\\. Two attempts do not show it is out of reach\\. Not tried yet: trace the handler's source\\.`));
		// Kept twice and no fact since: the reviewer is not asked a third time.
		const third = await ask();
		await until(() => events(t, "auto_decision").length === 3);
		assert.match(events(t, "auto_decision")[2]!, new RegExp(`request #${third.request_id} is left to the user: the goal was kept 2 times`));
		await sleep(100);
		assert.equal(pi.open(), 1, "the question waits for the user");
		assert.equal(shownAsks(t.db()).at(-1)!.view.auto_at, undefined);
		assert.equal(listGoals(t.db(), t.runId())[0]!.state, "open");
	} finally {
		await t.cleanup();
	}
});

test("auto mode: a login nobody answers is not possible for now, and is not asked for again until the user is back", async () => {
	let opened = 0;
	const t = await setup({ browser: { availability: () => ({ ok: true, version: "test" }), selfTest: async () => undefined, login: (async () => (opened++, { cookies: [], refused: [], observed: [] })) as never } });
	try {
		await t.activate();
		approvePolicy(t.db(), t.runId(), [{ effect: "allow", action: "browser.use" }]);
		await t.command("auto on");
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 30;
		const login = t.pi.tools.get("request_user_login");
		const started = Date.now();
		const first = (await login.execute("l1", { name: "alice", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.ok(Date.now() - started >= 25, "waited for the user first");
		assert.deepEqual([first.saved, first.away, opened, pi.open()], [false, true, 0, 0]);
		assert.match(first.note, /Nobody answered the login request within \d+ s \(auto mode: the user is away\)/);
		const again = Date.now();
		const second = (await login.execute("l2", { name: "bob", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx)).details;
		assert.ok(Date.now() - again < 25 && second.away, "not asked again while the user is away");
		assert.match(events(t, "auto_decision").at(-1)!, /login "bob": not asked, the user is away/);
		// The user says something: they are back, and a login is asked for again.
		await t.pi.fire("message_end", { message: { role: "user", content: [{ type: "text", text: "I am back" }] } }, t.ctx);
		const asked = login.execute("l3", { name: "alice", url: "https://app.test/login", reason: "MFA" }, undefined, undefined, t.ctx);
		await until(() => pi.open() === 1);
		await asked;
	} finally {
		await t.cleanup();
	}
});

test("auto mode: a run paused by a model API failure is resumed by itself, but not when trying again cannot help", async () => {
	const t = await setup();
	try {
		await t.activate();
		await t.command("auto on");
		t.controller.autoWaitMs = 20;
		await t.controller.engine.pauseForFailure("the model API failed for the planner: 429 rate limit");
		assert.ok(isPaused(getRun(t.db(), t.runId())!));
		assert.match(t.notes.join("\n"), /auto mode: run #\d+ is resumed in under 1 min \(try 1 of 6\)/);
		await until(() => !isPaused(getRun(t.db(), t.runId())!));
		assert.match(events(t, "run_status").at(-1)!, /run resumed: by auto mode, after a model API failure/);
		await sleep(30);
		if (t.pi.openRound()) await t.endRound();
		await t.controller.engine.pauseForFailure("the model API failed for the planner: 401 invalid api key");
		assert.match(t.notes.at(-1)!, /stays paused \(trying again does not cure this failure\)/);
		await sleep(100);
		assert.ok(isPaused(getRun(t.db(), t.runId())!));
	} finally {
		await t.cleanup();
	}
});

test("auto mode: /security-review pause while it waits to try again pauses the run for good", async () => {
	const t = await setup();
	try {
		await t.activate();
		await t.command("auto on");
		t.controller.autoWaitMs = 40;
		await t.controller.engine.pauseForFailure("the model API failed for the planner: 429 rate limit");
		assert.match(t.notes.join("\n"), /is resumed in under 1 min \(try 1 of 6\)/);
		await t.command("pause");
		assert.match(t.notes.at(-1)!, /run #\d+ stays paused: auto mode no longer resumes it/);
		const reason = pauseReason(t.db(), t.runId())!;
		assert.equal(reason.failure, false, "the pause is the user's now");
		assert.match(events(t, "run_status").at(-1)!, /run paused: by the user, while it was paused because the model API failed/);
		// Well past the wait: still paused.
		await sleep(150);
		assert.ok(isPaused(getRun(t.db(), t.runId())!));
		// Asked again: it is simply paused.
		await t.command("pause");
		assert.match(t.notes.at(-1)!, /is already paused/);
		// The user's resume goes on as from any pause.
		await t.command("resume");
		assert.ok(!isPaused(getRun(t.db(), t.runId())!));
	} finally {
		await t.cleanup();
	}
});

test("auto mode can be the default of new runs, or chosen for the next run before it starts", async () => {
	const t = await setup();
	try {
		await t.command("auto on");
		assert.match(t.notes.at(-1)!, /auto mode is on for the next run of this session/);
		await t.define();
		assert.equal(getRun(t.db(), t.runId())!.auto_mode, 1);
		const { config, warnings } = loadConfigFrom({ autoMode: true, autoModeWaitSeconds: 45, autoModeModel: "anthropic/claude-sonnet-5-5" });
		assert.deepEqual([config.autoMode, config.autoModeWaitSeconds, config.autoModeModel, warnings], [true, 45, "anthropic/claude-sonnet-5-5", []]);
		const bad = loadConfigFrom({ autoMode: "yes", autoModeWaitSeconds: 1, autoModeModel: "sonnet" });
		assert.deepEqual([bad.config.autoMode, bad.config.autoModeWaitSeconds, bad.config.autoModeModel, bad.warnings.length], [false, 30, undefined, 3]);
	} finally {
		await t.cleanup();
	}
});

test("auto mode's reviewer: only a verdict the question can take counts, and failures that trying again cannot cure are told apart", () => {
	const q = { kind: "question" as const, askedBy: "planner" as const, body: "b", options: [{ label: "A" }, { label: "B" }, { label: "Other", typed: "required" as const }] };
	assert.deepEqual(parseVerdict('Sure.\n{"choice": 1, "reason": " because ", "note": ""}', q), { choice: 1, reason: "because", note: "" });
	assert.deepEqual(parseVerdict('{"choice": "0", "reason": "r"}', q), { choice: 0, reason: "r", note: "" });
	assert.equal(parseVerdict('{"choice": 3, "reason": "r"}', q), undefined, "not an option");
	assert.equal(parseVerdict('{"choice": 2, "reason": "r", "note": ""}', q), undefined, "an option that takes text needs it");
	assert.equal(parseVerdict('{"choice": 0, "reason": ""}', q), undefined);
	assert.equal(parseVerdict("approve", q), undefined);
	assert.ok(autoRetryable("the model API failed for the planner: 429 Too Many Requests"));
	assert.ok(autoRetryable("502 Bad Gateway"));
	assert.ok(!autoRetryable("401 Unauthorized"));
	assert.ok(!autoRetryable("Your credit balance is too low"));
	// The standing instructions name the user's defaults and forbid limits the user did not state.
	assert.match(AUTO_SYSTEM, /Do not add limits the user did not\s+state/);
	assert.match(AUTO_SYSTEM, /Approve, unless the change crosses a boundary the user stated in so many\s+words/);
	assert.match(AUTO_SYSTEM, /Keep the goal unless <record> shows it is technically out of reach/);
});

test("auto mode: a request the front session makes for the user is judged against what the user last said", async () => {
	const seen: string[] = [];
	const t = await setup({ autoJudge: async (_system, user) => (seen.push(user), '{"choice":0,"reason":"The user asked for exactly this host.","note":""}') });
	try {
		await t.activate();
		await t.command("auto on");
		nobodyThere(t.ctx);
		t.controller.autoWaitMs = 30;
		await t.pi.fire("message_end", { message: { role: "user", content: [{ type: "text", text: "Also let the workers reach docs.example.com, then I am off for the night." }] } }, t.ctx);
		const result = (
			await t.pi.tools.get("request_policy_approval").execute("p1", { rules: [{ effect: "allow", action: "net.connect", host: "docs.example.com", ports: "443" }], reason: "the user asked for the documentation site" }, undefined, undefined, t.ctx)
		).details;
		assert.deepEqual([result.approved, result.version], [true, 2]);
		assert.match(result.answered_by, /auto mode's reviewer, in the place of the user/);
		assert.equal(result.reason, "The user asked for exactly this host.");
		assert.match(seen[0]!, /<user_instruction>\nAlso let the workers reach docs\.example\.com, then I am off for the night\.\n<\/user_instruction>/);
		assert.match(seen[0]!, /asked by the user's assistant<\/kind>/);
		// The scope and the first rules of a new run always wait for the user.
		assert.equal((t.controller as any).autoOn(), true);
	} finally {
		await t.cleanup();
	}
});

test("auto mode never answers while a new run is being scoped", async () => {
	let asked = 0;
	const t = await setup({ autoJudge: async () => (asked++, '{"choice":0,"reason":"r","note":""}') });
	try {
		await t.command("auto on");
		await t.command("Review the sample service");
		assert.equal(getRun(t.db(), t.runId())!.auto_mode, 1);
		const pi = nobodyThere(t.ctx);
		t.controller.autoWaitMs = 20;
		void t.pi.tools.get("confirm_scope").execute("c1", { draft: "Targets: this repository (source review).", goals: [{ text: "Access control", success_criteria: "each route reviewed", completion: "any" }] }, undefined, undefined, t.ctx);
		void t.pi.tools.get("request_policy_approval").execute("p1", { rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8080" }], reason: "the target" }, undefined, undefined, t.ctx);
		await sleep(150);
		assert.deepEqual([asked, pi.open()], [0, 2]);
		assert.ok(shownAsks(t.db()).every((a) => a.state === "pending" && a.view.auto_at === undefined));
	} finally {
		await t.cleanup();
	}
});

test("auto mode: rounds that keep failing are started again later instead of waiting for the user", async () => {
	const t = await setup();
	try {
		(t.controller as any).config.pauseOnProviderError = false;
		const { rids } = await t.activate();
		await t.command("auto on");
		await sleep(40);
		if (t.pi.openRound()) await t.endRound();
		t.controller.autoWaitMs = 20;
		t.pi.delegationFail = "429 rate_limit_error";
		const rounds = t.controller.rounds as any;
		await t.complete(rids[0]!);
		await sleep(60);
		for (let i = 0; i < 2; i++) {
			rounds.schedule(0);
			await sleep(40);
		}
		assert.ok(t.notes.some((n) => /auto mode: the planner of run #\d+ is started again in under 1 min/.test(n)));
		assert.equal(t.pi.sent.filter((s) => s.message.customType === "pi-security:attention").length, 0, "the user is not called");
		const before = t.pi.delegations.length;
		t.pi.delegationFail = undefined;
		await until(() => t.pi.delegations.length > before && !!t.pi.openRound());
	} finally {
		await t.cleanup();
	}
});

test("the summary of the front session's compaction is counted with the front session's usage", async () => {
	const t = await setup();
	try {
		await t.define();
		const before = runUsage(t.db(), t.runId()).front;
		const usage = { input: 2000, output: 300, cacheRead: 0, cacheWrite: 0, cost: { total: 0.04 } };
		t.ctx.model = { provider: "anthropic", id: "session-model" };
		t.ctx.modelRegistry = { complete: async () => ({ role: "assistant", content: [{ type: "text", text: "notes" }], stopReason: "stop", usage }) };
		const result = await (t.controller as any).onBeforeCompact({ preparation: { messagesToSummarize: [], turnPrefixMessages: [], firstKeptEntryId: "e1", tokensBefore: 10 } }, t.ctx);
		assert.match(result.compaction.summary, /Planner notes \(summarized conversation\)\nnotes/);
		assert.deepEqual(result.compaction.usage, usage, "pi keeps it in the compaction entry");
		const after = runUsage(t.db(), t.runId()).front;
		assert.deepEqual([after.input - before.input, after.output - before.output, after.turns - before.turns], [2000, 300, 1]);
		assert.equal(Math.round((after.cost - before.cost) * 100), 4);
	} finally {
		await t.cleanup();
	}
});

test("auto mode's reviewer: autoModeModel pi does not know is said when auto mode starts, and the reviewer's thinking level is set", async () => {
	const t = await setup();
	try {
		const calls: Array<{ model: string; options: Record<string, unknown> }> = [];
		const session = { provider: "anthropic", id: "session-model", reasoning: true, thinkingLevelMap: { xhigh: "xhigh", max: "max" } };
		const known = { provider: "anthropic", id: "reviewer", reasoning: true, thinkingLevelMap: { xhigh: null, max: null } };
		t.ctx.model = session;
		t.ctx.modelRegistry = {
			find: (provider: string, id: string) => (provider === known.provider && id === known.id ? known : undefined),
			streamSimple: (model: { provider: string; id: string }, _input: unknown, options: Record<string, unknown>) => {
				calls.push({ model: `${model.provider}/${model.id}`, options });
				return {
					result: async () => ({
						content: [{ type: "text", text: '{"choice":0,"reason":"The user set no limit on it.","note":""}' }],
						stopReason: "stop",
						usage: { input: 1000, output: 50, cacheRead: 0, cacheWrite: 0, cost: { total: 0.01 } },
					}),
				};
			},
		};
		const config = (t.controller as any).config;
		config.autoModeModel = "anthropic/not-there";
		config.autoModeThinking = "max";
		// Switched on before the run: said for the next run; and again when the run starts.
		await t.command("auto on");
		assert.match(t.notes.at(-1)!, /autoModeModel anthropic\/not-there was not found among pi's models; auto mode's reviewer of the next run uses the session's model \(anthropic\/session-model\) instead/);
		await t.define();
		assert.ok(t.notes.some((n) => new RegExp(`reviewer for run #${t.runId()} uses the session's model`).test(n)));
		// The session's model answers, at the level asked for.
		nobodyThere(t.ctx);
		t.controller.autoWaitMs = 20;
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "api.example.com", ports: "443" }], reason: "reach the API" });
		await until(() => getPolicy(t.db(), t.runId())!.version === 2);
		assert.deepEqual(calls[0], { model: "anthropic/session-model", options: { reasoning: "max" } });
		// The reviewer answers for the user: its call is counted with the front session's.
		const front = runUsage(t.db(), t.runId()).front;
		assert.deepEqual([front.input, front.output, front.turns, Math.round(front.cost * 100)], [1000, 50, 1, 1]);
		// A model pi knows: no warning; the level is clamped to what the model supports.
		config.autoModeModel = "anthropic/reviewer";
		const before = t.notes.length;
		await t.command("auto off");
		await t.command("auto on");
		assert.ok(!t.notes.slice(before).some((n) => /was not found/.test(n)));
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "b.example.com", ports: "443" }], reason: "reach b" });
		await until(() => getPolicy(t.db(), t.runId())!.version === 3);
		assert.deepEqual(calls[1], { model: "anthropic/reviewer", options: { reasoning: "high" } });
		config.autoModeThinking = "off";
		await t.planner("request_policy_approval", { rules: [{ effect: "allow", action: "net.connect", host: "c.example.com", ports: "443" }], reason: "reach c" });
		await until(() => getPolicy(t.db(), t.runId())!.version === 4);
		assert.deepEqual(calls[2]!.options, {}, "off: no reasoning asked for");
		// The setting is read like the other thinking levels.
		assert.equal(loadConfigFrom({}).config.autoModeThinking, "medium");
		assert.equal(loadConfigFrom({ autoModeThinking: "low" }).config.autoModeThinking, "low");
		assert.match(loadConfigFrom({ autoModeThinking: "huge" }).warnings[0]!, /autoModeThinking must be one of off, minimal, low, medium, high, xhigh, max; using medium/);
	} finally {
		await t.cleanup();
	}
});

test("target_use: the engine starts an exclusive intent when the shared one ends, and refuses to resume beside it", async () => {
	const t = await setup();
	try {
		await t.define();
		(t.controller as any).config.pauseOnProviderError = false;
		const { ids } = addIntents(t.db(), t.runId(), [
			{ title: "Probe the login negotiation", objective: "o1", done_when: "recorded", method: "behavioral_test", target_use: "shared" },
			{ title: "Fuzz the command parser with a debugger attached", objective: "o2", done_when: "recorded", method: "behavioral_test", target_use: "exclusive" },
		]);
		const [a, x] = ids as [number, number];
		const name = (id: number) => `intent #${seqOf(t.db(), id)}`;
		const result = await t.planner("dispatch_intents", { intent_ids: seqsOf(t.db(), ids) });
		await t.endRound();
		assert.deepEqual(result.started, [seqOf(t.db(), a)]);
		assert.deepEqual(result.waiting_for_target, [`${name(x)} (exclusive) waits for ${name(a)}`]);
		assert.equal(getNodeRow(t.db(), x)!.state, "queued");

		// The shared worker fails: its slot and the target are free, so the exclusive intent starts by itself.
		await t.complete(getNodeRow(t.db(), a)!.body.subagent.runId, { success: false, state: "failed" });
		await sleep(60);
		assert.equal(getNodeRow(t.db(), a)!.state, "failed");
		assert.equal(getNodeRow(t.db(), x)!.state, "running");

		// A resumed worker does not pass through the queue; it is refused while the exclusive intent runs.
		await t.roundStarted();
		await assert.rejects(t.planner("resume_intent", { intent_id: seqOf(t.db(), a), message: "continue" }), new RegExp(`${name(a)} uses the target as shared and cannot run beside ${name(x)} \\(exclusive\\); resume it in a later round, after it has ended`));
		assert.equal(getNodeRow(t.db(), a)!.state, "failed");
		await t.complete(getNodeRow(t.db(), x)!.body.subagent.runId);
		const resumed = await t.planner("resume_intent", { intent_id: seqOf(t.db(), a), message: "continue" });
		assert.equal(resumed.state, "running");
	} finally {
		await t.cleanup();
	}
});
