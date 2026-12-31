// Size and coverage of what pi-security adds to model requests (docs/DESIGN.md §18): the front
// session's prompt section and tools per phase, a planner round's prompt and tools, and a worker's. The ceilings keep later edits
// from growing the requests unnoticed; the phrases check that guidance moved, not disappeared.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { openDb } from "../src/core/db.ts";
import { createServer, slimSchema } from "../src/mcp/server.ts";
import type { Role } from "../src/mcp/tools.ts";
import { ATTENDING_TOOLS, BROWSER_CONTROL_TOOLS, CONTROL_TOOLS, MCP_TOOL_PREFIX, SCOPING_TOOLS, SecurityReviewController } from "../src/orchestrator/controller.ts";
import { plannerToolDeclarations } from "../src/orchestrator/planner-tools.ts";
import { renderOverviewText, renderWakeChanges } from "../src/core/overview.ts";
import { addNote, MAX_ACTIVE_NOTES, NOTE_MAX_CHARS, renderNotes } from "../src/core/rounds.ts";
import { createRun, recordFacts } from "../src/core/store.ts";
import { autoContext } from "../src/orchestrator/auto.ts";
import { activeRun, tempDb } from "./helpers.ts";
import { browserToolDescription } from "../src/browser/tool.ts";
import { idaToolDefinitions } from "../src/ida/tool.ts";
import { autoModeNote, frontPrompt, plannerPrompt, roundMessage, roundRequest, workerPrompt } from "../src/prompts.ts";
import { FakePi } from "./support/fake-pi.ts";

interface ToolText {
	name: string;
	text: string;
}

async function mcpTools(role: Role): Promise<ToolText[]> {
	const dir = mkdtempSync(join(tmpdir(), "pisec-size-"));
	const db = openDb(join(dir, "security.db"));
	try {
		const server = createServer({ db, role, cwd: dir, intentId: 1 });
		const [a, b] = InMemoryTransport.createLinkedPair();
		await server.connect(a);
		const client = new Client({ name: "size", version: "0" });
		await client.connect(b);
		const { tools } = await client.listTools();
		await client.close();
		const prefix = role === "planner" ? MCP_TOOL_PREFIX : "";
		return tools.map((t) => ({ name: `${prefix}${t.name}`, text: `${prefix}${t.name}${t.description ?? ""}${JSON.stringify(t.inputSchema)}` }));
	} finally {
		db.close();
		rmSync(dir, { recursive: true, force: true });
	}
}

function controlTools(): ToolText[] {
	const pi = new FakePi();
	new SecurityReviewController(pi as never).install();
	return [...pi.tools.values()].map((t: any) => ({
		name: t.name,
		text: `${t.name}${t.description}${JSON.stringify(t.parameters)}${t.promptSnippet ?? ""}${(t.promptGuidelines ?? []).join("")}`,
	}));
}

const size = (tools: ToolText[]) => tools.reduce((n, t) => n + t.text.length, 0);

// Ceilings in characters. They keep later edits from growing the requests unnoticed.
// Raised from 15,700: the scope confirmation is pi-security's own tool (confirm_scope), counted here. The
// ask_user_question tool of another extension it replaces was not counted, and its description was longer.
// Raised from 16,700: a goal carries its completion (any or exhaustive); confirm_scope takes the goals
// apart from the draft, so the user confirms each with its completion, and define_run records it.
// Raised from 17,400 / 15,500 / 16,700 / 30,000 (round): list_components takes coverage, which lists the
// components a run has not examined yet.
const SCOPING_MAX = 17_600;
const ATTENDING_MAX = 15_600;
const ATTENDING_BROWSER_MAX = 17_000;
// Raised from 25,500: with behavioral_test in the scope, only a proof of concept that was run confirms a finding.
// Raised from 26,400: while a goal is open the planner looks for deeper or stronger approaches, and closes a direction
// only on a negative fact that shows the approaches were used up.
// Raised from 28,000: the planner asks for a login window itself (request_user_login), instead of asking the user
// a question that opened nothing.
// Raised from 29,000: judge_record takes changes of a finding's fields and accepts the changes workers propose
// (revises), so a partly wrong finding is amended instead of refuted.
// Raised from 30,300: expand_digest reads the records a digest of settled work covers, and add_intents
// compares new intents with those that ended (similar_ended).
// Raised from 30,700: the user's request and directions outrank the rules of a round, so a kind of work
// the user ruled out is not created because a rule asks for it.
// Raised from 31,200: a blocked intent whose summary asks a question is answered with resume_intent
// (workers have no supervisor to ask while they run).
// Raised from 31,400: target_use says how intents share one live target, so that a test that can
// interrupt the target runs with no other test of it beside it (src/core/target-use.ts).
// Raised from 32,400: target_use is required and asked as a judgment (what can this intent run beside,
// judged from the record) instead of a rule about when to set it.
// Raised from 32,800: an intent names the leads it follows up (leads of add_intents), so that following up
// one no longer hides the others of the same intent.
const ROUND_MAX = 33_300;
const AUTO_NOTE_MAX = 1_400;

/** The tools of a planner round, as its agent declares them (src/orchestrator/planner-tools.ts). */
const roundTools = (): ToolText[] => plannerToolDeclarations().map((t) => ({ name: t.name, text: `${t.name}${t.description}${JSON.stringify(t.parameters)}` }));

test("model-facing size per role and phase stays under its ceiling", async () => {
	const front = [...(await mcpTools("planner")), ...controlTools()];
	const scopingTools = front.filter((t) => SCOPING_TOOLS.includes(t.name));
	const attendingTools = front.filter((t) => ATTENDING_TOOLS.includes(t.name));
	// The longest variants: scoping without a known language (outputLanguage "auto"), the others with a language named.
	const scoping = frontPrompt(undefined, "scoping", { available: true }, true).length + size(scopingTools);
	const attending = frontPrompt("Portuguese", "attending", { available: true }, true).length + size(attendingTools.filter((t) => !BROWSER_CONTROL_TOOLS.includes(t.name)));
	const attendingBrowser = frontPrompt("Portuguese", "attending", { available: true }, true).length + size(attendingTools);
	const round = plannerPrompt("Portuguese", 8, { available: true }, true).length + size(roundTools());
	const workerTools = size(await mcpTools("worker"));
	// Workers with web tools (docs/DESIGN.md §28.2) also get those tools' descriptions, which belong to the other extension.
	const web = ["web_search", "fetch_content", "get_search_content"];
	const worker = workerPrompt({ web }).length + workerTools;
	const workerBrowser = workerPrompt({ browser: true, web }).length + workerTools + browserToolDescription().length + 200;
	// IDA (docs/DESIGN.md §34.5): its section and its six tools, with the browser too (the largest worker).
	const idaTools = idaToolDefinitions({ session: async () => undefined as never, refusal: () => undefined, cwd: "/", root: "/", artifactDir: "/", maxTimeoutSeconds: 120 })
		.map((t) => `${t.name}${t.description}${JSON.stringify(t.parameters)}`)
		.join("").length;
	const workerIda = workerPrompt({ browser: true, web, ida: { maxTimeoutSeconds: 120 } }).length + workerTools + browserToolDescription().length + 200 + idaTools;
	console.log(
		`front scoping ${scoping}, front attending ${attending} (${attendingBrowser} with the browser allowed), planner round ${round}, worker ${worker} (${workerBrowser} with the browser, ${workerIda} with the browser and IDA) characters`,
	);
	// With one session as planner (before planner rounds): scoping 15,400, active 25,050 (26,250 with the browser).
	assert.ok(scoping <= SCOPING_MAX, `front session, scoping: ${scoping} characters`);
	// Auto mode (docs/DESIGN.md §36) adds its note to every round's message while it is on, not to the instructions.
	const auto = autoModeNote(30).length;
	assert.ok(auto <= AUTO_NOTE_MAX, `auto mode note of a round: ${auto} characters`);
	// A run continued with an instruction (docs/DESIGN.md §32) declares the scoping tools with its own section.
	const continuing = frontPrompt("Portuguese", "continuing", { available: true }, true).length + size(scopingTools);
	assert.ok(continuing <= scoping, `front session, continuing: ${continuing} characters`);
	assert.ok(attending <= ATTENDING_MAX, `front session, attending: ${attending} characters`);
	assert.ok(attendingBrowser <= ATTENDING_BROWSER_MAX, `front session, attending with the browser allowed: ${attendingBrowser} characters`);
	// A round's instructions and tools are sent once per round, with nothing before them to read from a cache.
	assert.ok(round <= ROUND_MAX, `planner round: ${round} characters`);
	// Raised from 14,700 / 16,750 for the 35 finding types (docs/DESIGN.md §17.11): report_finding's category
	// carries the selection procedure and a hint per type, since the names alone do not decide among 35.
	// Raised from 17,800 / 19,850 / 23,600: report_finding asks for backticks around code, which the web UI shows as inline code.
	// Raised from 17,900 / 19,950 / 23,700: with behavioral_test in the scope, confirmed needs a proof of concept that was run
	// (report_finding says what counts, record_facts when confirms may be used).
	// Raised from 19,500 / 21,550 / 25,300: a worker uses up the ways around an obstacle before a negative result and lists what it tried.
	// Raised from 20,450 / 22,500 / 26,250: record_facts takes revises, the fields of a finding a fact shows to need a correction.
	// Raised from 21,350 / 23,400 / 27,150: a worker searches and reads what the other workers of its run ran and saw
	// (search_worker_activity, get_worker_activity), and list_components takes coverage.
	// Raised from 22,900 / 24,950 / 28,700: nobody answers a worker while it runs, so a decision that is not
	// its own ends the intent as blocked with the question.
	// Raised from 23,200 / 25,250 / 29,000: get_node reads in full a record the assignment shows cut, and
	// get_assignment, record_facts, and report_finding say what a lead and a saved proof of concept count for.
	assert.ok(worker <= 23_900, `worker: ${worker} characters`);
	assert.ok(workerBrowser <= 25_950, `worker with the browser: ${workerBrowser} characters`);
	// Only workers of runs whose policy allows IDA get its section and tools (docs/DESIGN.md §34.5).
	assert.ok(workerIda <= 29_700, `worker with the browser and IDA: ${workerIda} characters`);
	// Korean runs add the style rules (docs/DESIGN.md §25.3) to the prompts and to each worker task, nothing else.
	const koreanExtra = plannerPrompt("Korean", 8, { available: true }, true).length - plannerPrompt("English", 8, { available: true }, true).length;
	console.log(`Korean style rules: ${koreanExtra} characters`);
	assert.ok(koreanExtra <= 1_400, `Korean style rules: ${koreanExtra} characters`);
});

// What a round is told besides its instructions: the round message. Its size follows the run, not the
// number of rounds before it, which is what keeps a long run's rounds the same price.
test("a round message carries the run state once, whatever round it is", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		recordFacts(t.db, intentId, [{ title: "Org handler lacks tenant check", evidence: "src/org.ts:42", confidence: "observed" }]);
		const message = (round: number) =>
			roundMessage({ runId: run.id, round, time: "t", minutes: 10, lead: "", changes: renderWakeChanges(t.db, [intentId], []), notes: renderNotes(t.db, run.id), requests: "", leads: "", overview: renderOverviewText(t.db, run.id) });
		const first = message(2);
		assert.equal(message(40).length, first.length + 1, "round 40 is as long as round 2, but for the digit");
		assert.equal(first.split("Run state:").length, 2);
		assert.ok(first.length <= 2_500, `a round message of a small run: ${first.length} characters`);
		// Every active note is read again in every round: twelve notes of the longest kind are the most there can be.
		for (let i = 0; i < MAX_ACTIVE_NOTES; i++) addNote(t.db, run.id, "note", "planner", "n".repeat(NOTE_MAX_CHARS));
		assert.ok(renderNotes(t.db, run.id).length <= MAX_ACTIVE_NOTES * (NOTE_MAX_CHARS + 40) + 300, "the notes section has an upper bound");
	} finally {
		t.cleanup();
	}
});

// The user's request reaches every round verbatim, and the scope's limits with it (in scope, out of
// scope, assumptions), so a limit the user set at the start holds after many rounds.
test("a round message carries the user's request and the scope's limits", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		const message = (request: string) =>
			roundMessage({ runId: run.id, round: 1, time: "t", minutes: 10, lead: "", request, changes: "", notes: renderNotes(t.db, run.id), requests: "", leads: "", overview: renderOverviewText(t.db, run.id) });
		const text = message(roundRequest(run.request));
		assert.match(text, /<request>\nReview the admin API for access-control issues\n<\/request>/);
		assert.match(text, /\n {2}out of scope: payment gateway/);
		assert.doesNotMatch(message(""), /<request>/, "no section without a request");
		const long = `${"x".repeat(20_000)}\n## 8. tail`;
		assert.equal(roundRequest(long), long, "a long request is given whole, never cut");
	} finally {
		t.cleanup();
	}
});

// Auto mode's reviewer answers in the user's place by the user's words: a limit at the end of a long
// request ("Allow no other connections") must reach it.
test("auto mode's reviewer gets the user's request and instruction whole", () => {
	const t = tempDb();
	try {
		const request = `${"r".repeat(20_000)}\nAllow no other connections.`;
		const instruction = `${"i".repeat(12_000)}\nLeave the DNS server alone.`;
		const run = createRun(t.db, { request, sessionId: "s1" });
		const text = autoContext(t.db, run.id, instruction);
		assert.ok(text.includes(`<request>\n${request}\n</request>`), "the request is not cut");
		assert.ok(text.includes(`<user_instruction>\n${instruction}\n</user_instruction>`), "the instruction is not cut");
	} finally {
		t.cleanup();
	}
});

test("listed schemas leave out keywords the model does not need, and tools still validate them", async () => {
	for (const role of ["planner", "worker"] as const) {
		for (const t of await mcpTools(role)) {
			assert.doesNotMatch(t.text, /"\$schema"|"additionalProperties":false|"exclusiveMinimum":0/, t.name);
		}
	}
	assert.deepEqual(slimSchema({ $schema: "x", type: "object", additionalProperties: false, properties: { additionalProperties: { type: "integer", exclusiveMinimum: 0 } } }), {
		type: "object",
		properties: { additionalProperties: { type: "integer" } },
	});
});

/** Guidance of the front session: the prompt of each phase and the tools declared in it. */
const FRONT_GUIDANCE: Array<[string, RegExp, Array<"scoping" | "attending">]> = [
	["no control of workers or the planner through the subagent tool", /with the subagent tool/, ["scoping", "attending"]],
	["policy written from concrete values, never widened", /never widen them on your own/, ["scoping", "attending"]],
	["hosts needed besides the target", /package registry/, ["scoping", "attending"]],
	["http.request only on request", /Write http\.request rules only when the user limits methods or paths/, ["scoping", "attending"]],
	["path rule examples", /"a\.com except \/b"/, ["scoping", "attending"]],
	["path traversal checks", /path traversal checks/, ["scoping", "attending"]],
	["advisories", /go into advisories/, ["scoping", "attending"]],
	["switched off by the user", /switched_off_by_user/, ["scoping", "attending"]],
	["no routing around refusals", /Never route\s+around it/, ["scoping", "attending"]],
	["no catch-all deny", /never add a catch-all deny/, ["scoping", "attending"]],
	["record tools have a prefix, control tools do not", /have no\s+prefix/, ["scoping", "attending"]],
	["prior runs", /get_run_overview/, ["scoping"]],
	["confirmation dialog", /using confirm_scope before recording it/, ["scoping"]],
	["goal example", /tenant-scoped endpoint/, ["scoping"]],
	["limits go into the record", /Limits the\s+user set for the review[^.]*go into the plan\s+or the scope's assumptions/, ["scoping"]],
	["answers come from the record", /Never\s+state a result the record does not show/, ["attending"]],
	["directions become hints", /record it with add_hint in the user's words/, ["attending"]],
	["hints are withdrawn only on the user's word", /never withdraw a direction on your\s+own judgment/, ["attending"]],
	["no intents from the front session", /Do not create intents yourself/, ["attending"]],
	["the target is left to the workers", /Do not examine or test the target yourself/, ["attending"]],
];

/** Guidance of a planner round: its prompt and its tools. */
const ROUND_GUIDANCE: Array<[string, RegExp]> = [
	["rounds start fresh", /Each round starts fresh: you remember nothing of earlier\s+rounds/],
	["the record is the only output", /The review record is your only memory and\s+your only output/],
	["no bash", /You have no bash/],
	["policy written from concrete values, never widened", /never widen them on your own/],
	["no directing workers around refusals", /Never direct\s+workers around it/],
	["policy drafts do not wait", /a later\s+round tells you the answer\. Do not wait for it/],
	["chains are split", /Never put a chain in one intent/],
	["survey intent", /survey intent/],
	["fan out on leads", /Fan out on leads/],
	["leads are followed up by name", /Only the leads an intent names\s+are followed up/],
	["leads are closed", /Close a lead you decide not to pursue\s+with dismiss_lead and a reason/],
	["prior runs are leads", /Records of prior runs are leads to check again, not evidence/],
	["at most maxWorkers intents per round", /at most 32 new intents per round/],
	["prove_goal evidence", /directly\s+satisfy the goal's success criteria/],
	["provisional facts", /provisional/],
	["notes are judgments, not evidence", /Notes\s+are not evidence: never write what is true of the target into a note/],
	["records win over notes", /where the records disagree with it, follow the records/],
	["hints are the user's", /Hints are the user's directions\. Follow them; you cannot retire them/],
	["firm rule", /Firm rule/],
	["abandon only with consent", /abandon_goal\s+only with the number of a request the user answered in favor of abandoning/],
	["a proof of concept confirms when the target can be exercised", /confirmed only by a proof of concept that was run against it/],
	["verification by another worker", /A worker other than the one\s+that reported the finding then checks it/],
	["a code trace alone is amended to likely", /amend to likely a\s+confirmed finding that rests on a code trace alone/],
	["deeper or stronger approaches while a goal is open", /which deeper or stronger approach\s+toward it is still untried/],
	["depth before breadth", /Depth comes before breadth/],
	["a direction is closed only when the approaches were used up", /closed only by a negative fact whose evidence shows that the\s+approaches fitting the target were used up/],
	["restraint is about duplicates", /This restraint is about\s+duplicates, not about dispatching less/],
	["limits from the request and the directions", /Keep to limits the user's request and directions set/],
	["the request and the directions outrank the rules", /The user's request and directions outrank every rule above/],
	["a blocked intent's question is answered with resume_intent", /A blocked intent whose summary asks a question waits for your answer/],
	["resume_intent takes a blocked intent", /Continue a blocked, exhausted, or failed intent/],
	["target_use is a judgment about what an intent can run beside", /decide what it can run beside, and say so in\s+target_use/],
	["target_use is judged from the record", /Judge from the record, not from the kind of test/],
	["waiting for the target is not a stall", /intents may wait for the target: that is not a stall/],
	["ruled-out work is not created for a rule", /create no intent of that kind, even where a rule above asks for\s+one/],
];

test("guidance is present where it applies: the front session per phase, and the planner's rounds", async () => {
	const tools = [...(await mcpTools("planner")), ...controlTools()];
	const texts = {
		scoping: `${frontPrompt("en", "scoping")}\n${tools.filter((t) => SCOPING_TOOLS.includes(t.name)).map((t) => t.text).join("\n")}`,
		attending: `${frontPrompt("en", "attending")}\n${tools.filter((t) => ATTENDING_TOOLS.includes(t.name)).map((t) => t.text).join("\n")}`,
	};
	for (const [name, re, phases] of FRONT_GUIDANCE) for (const phase of phases) assert.match(texts[phase], re, `front session, ${phase}: ${name}`);
	// Planning is not the front session's: its instructions do not carry the planner's.
	for (const phase of ["scoping", "attending"] as const) assert.doesNotMatch(texts[phase], /Never put a chain in one intent|Fan out on leads|Firm rule/, phase);
	const round = `${plannerPrompt("en")}\n${roundTools().map((t) => t.text).join("\n")}`;
	for (const [name, re] of ROUND_GUIDANCE) assert.match(round, re, `planner round: ${name}`);
	assert.doesNotMatch(round, /ask_user_question|mcp__pi_security__|wake/, "a round has no question tool, no prefixed tools, and no wakes");
});

test("worker guidance moved into tool descriptions is still there", async () => {
	const text = `${workerPrompt()}\n${(await mcpTools("worker")).map((t) => t.text).join("\n")}`;
	for (const re of [
		/Call get_assignment first/,
		/When get_assignment gives target_use, keep to target_use_means/,
		/complete_intent as blocked\s+with the question in the summary/,
		/A first obstacle does not settle your intent/,
		/use up the ways around that\s+obstacle that fit this target/,
		/list in the fact's\s+detail what you tried and how the target answered each attempt/,
		/A refusal by pi-security is never an obstacle to\s+get around/,
		/A weakness recorded only as a fact is not reported/,
		/a fact does not report it/,
		/Components describe the target, not conclusions/,
		/Record only new conclusions/,
		/otherwise use likely/,
		/confirmed requires a proof of concept you ran/,
		/not only a precondition/,
		/When the modes do not include behavioral_test, confirmed means you traced the vulnerable code path end to end/,
		/name a finding in confirms only after you ran a proof of concept/,
		/leave the finding likely and return the proof of\s+concept as a lead/,
		/without the file the finding is recorded as likely/,
		/get_node reads it in full/,
		/Always include affected_component_ids, impact, and concrete remediation/,
		/Call list_findings first/,
		/blocked \(cannot proceed/,
		/exhausted \(out of time or approaches\)/,
		/never record it as the target's behavior/,
		/name the defect the fix would change/,
		/hard-coded password or encryption key is exposed-credentials/,
		/exclude it when searching/,
		/only inside\s+your artifact directory/,
	])
		assert.match(text, re);
});

test("the planner may add as many intents per round as workers run at once", () => {
	assert.match(plannerPrompt("en", 3), /Add at most 3 new intents per round/);
	assert.match(plannerPrompt("en"), /Add at most 32 new intents per round/);
	assert.doesNotMatch(plannerPrompt("en", 3) + frontPrompt("en", "scoping") + frontPrompt("en", "attending"), /MAX_NEW/);
});

// A control tool the prompt does not name is called with the record tools' prefix (docs/DESIGN.md §18.4).
test("the front session's prompt names every control tool, without the prefix; a round's tools have none", () => {
	const text = frontPrompt(undefined, "attending", { available: true });
	for (const name of CONTROL_TOOLS) {
		assert.match(text, new RegExp(`\\b${name}\\b`), `${name} is named`);
		assert.ok(!text.includes(`${MCP_TOOL_PREFIX}${name}`), `${name} has no prefix`);
	}
	assert.match(text, /control tool request_user_login \(no prefix/);
	for (const t of roundTools()) assert.ok(!t.name.startsWith(MCP_TOOL_PREFIX), t.name);
	// Every tool a round's instructions and round message name is one it has.
	const names = new Set(roundTools().map((t) => t.name));
	const told = plannerPrompt("en") + roundMessage({ runId: 1, round: 1, time: "t", minutes: 10, lead: "", changes: "", notes: "", requests: "", leads: "x", overview: "", undispatched: [1] });
	for (const name of ["update_plan", "add_intents", "dispatch_intents", "dismiss_lead", "prove_goal", "get_node", "judge_record", "add_note", "request_user_decision", "abandon_goal", "request_policy_approval", "stop_intent"]) {
		assert.ok(names.has(name), `${name} is a tool of the round`);
		assert.match(told, new RegExp(`\\b${name}\\b`), `${name} is named`);
	}
});
