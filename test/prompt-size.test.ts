// Size and coverage of what pi-security adds to model requests (docs/DESIGN.md §18): the planner's
// prompt section and tools per phase, and a worker's prompt and tools. The ceilings keep later edits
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
import { BROWSER_CONTROL_TOOLS, CONTROL_TOOLS, MCP_TOOL_PREFIX, SCOPING_TOOLS, SecurityReviewController } from "../src/orchestrator/controller.ts";
import { browserToolDescription } from "../src/browser/tool.ts";
import { idaToolDefinitions } from "../src/ida/tool.ts";
import { plannerPrompt, workerPrompt } from "../src/prompts.ts";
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

test("model-facing size per phase stays under its ceiling", async () => {
	const all = [...(await mcpTools("planner")), ...controlTools()];
	const planner = all.filter((t) => !BROWSER_CONTROL_TOOLS.includes(t.name));
	const scopingTools = planner.filter((t) => SCOPING_TOOLS.includes(t.name));
	// The longest variants: scoping without a known language (outputLanguage "auto"), active with a language named.
	const scoping = plannerPrompt(undefined, "scoping", 8, { available: true }, true).length + size(scopingTools);
	const active = plannerPrompt("Portuguese", "active", 8, { available: true }, true).length + size(planner);
	const activeBrowser = plannerPrompt("Portuguese", "active", 8, { available: true }, true).length + size(all);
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
	// Before docs/DESIGN.md §18: planner 28,748 characters in both phases, worker 15,465.
	console.log(`planner scoping ${scoping}, planner active ${active} (${activeBrowser} with the browser allowed), worker ${worker} (${workerBrowser} with the browser, ${workerIda} with the browser and IDA) characters`);
	// Raised from 13,000 / 21,500 / 12,500 for the output language (docs/DESIGN.md §25): the directive is now always
	// present, and define_run takes the language. Raised again from 13,500 / 21,600 for the browser (docs/DESIGN.md §26):
	// the planner is told whether workers can have one, and request_policy_approval takes browser.use. Raised again for
	// docs/DESIGN.md §28: which network clients reach the policy, and the workers' web tools.
	// Raised from 14,900 / 24,600 / 25,800 for IDA (docs/DESIGN.md §34): one line on whether workers can have it,
	// and ida.use in request_policy_approval.
	assert.ok(scoping <= 15_400, `planner scoping phase: ${scoping} characters`);
	// A run continued with an instruction (docs/DESIGN.md §32) declares the scoping tools with its own section.
	const continuing = plannerPrompt("Portuguese", "continuing", 8, { available: true }, true).length + size(scopingTools);
	assert.ok(continuing <= scoping, `planner continuing phase: ${continuing} characters`);
	// Raised from 24,500 / 25,700 for docs/DESIGN.md §33: fields that take several kinds of record show how to write one.
	assert.ok(active <= 25_050, `planner active phase: ${active} characters`);
	assert.ok(activeBrowser <= 26_250, `planner active phase with the browser allowed: ${activeBrowser} characters`);
	// Raised from 14,700 / 16,750 for the 35 finding types (docs/DESIGN.md §17.11): report_finding's category
	// carries the selection procedure and a hint per type, since the names alone do not decide among 35.
	// Raised from 17,800 / 19,850 / 23,600: report_finding asks for backticks around code, which the web UI shows as inline code.
	assert.ok(worker <= 17_900, `worker: ${worker} characters`);
	assert.ok(workerBrowser <= 19_950, `worker with the browser: ${workerBrowser} characters`);
	// Only workers of runs whose policy allows IDA get its section and tools (docs/DESIGN.md §34.5).
	assert.ok(workerIda <= 23_700, `worker with the browser and IDA: ${workerIda} characters`);
	// Korean runs add the style rules (docs/DESIGN.md §25.3) to the planner prompt and to each worker task, nothing else.
	const koreanExtra = plannerPrompt("Korean", "active", 8, { available: true }, true).length - plannerPrompt("English", "active", 8, { available: true }, true).length;
	console.log(`Korean style rules: ${koreanExtra} characters`);
	assert.ok(koreanExtra <= 1_400, `Korean style rules: ${koreanExtra} characters`);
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

/** Guidance that docs/DESIGN.md §18 moved between the prompt, tool descriptions, and wake messages. */
const PLANNER_GUIDANCE: Array<[string, RegExp]> = [
	["control workers only through pi-security tools", /never with the\s+subagent tool/],
	["policy written from concrete values, never widened", /never widen them on your own/],
	["hosts needed besides the target", /package registry/],
	["http.request only on request", /Write http\.request rules only when the user limits methods or paths/],
	["path rule examples", /"a\.com except \/b"/],
	["path traversal checks", /path traversal checks/],
	["advisories", /go into advisories/],
	["switched off by the user", /switched_off_by_user/],
	["no routing around refusals", /Never route\s+around it/],
	["prior runs", /get_run_overview/],
	["one confirmation", /exactly once using ask_user_question/],
	["goal example", /tenant-scoped endpoint/],
	["chains are split", /Never put a chain in one intent/],
	["survey intent", /survey intent/],
	["fan out on leads", /Fan out on leads/],
	["at most maxWorkers intents per wake", /at most 8 new intents per wake/],
	["prove_goal evidence", /directly\s+satisfy the goal's success criteria/],
	["provisional facts", /provisional/],
	["firm rule", /Firm rule/],
	["abandon only with consent", /abandon_goal\s+only after the user agrees/],
	["low impact", /low-impact verification/],
	["limits from the request", /Keep to limits the user's request sets/],
	["record tools have a prefix, control tools do not", /have no\s+prefix/],
	["no catch-all deny", /never add a catch-all deny/],
];

test("planner guidance is present once per phase where it applies", async () => {
	const tools = [...(await mcpTools("planner")), ...controlTools()];
	const scoping = `${plannerPrompt("en", "scoping")}\n${tools.filter((t) => SCOPING_TOOLS.includes(t.name)).map((t) => t.text).join("\n")}`;
	const active = `${plannerPrompt("en", "active")}\n${tools.map((t) => t.text).join("\n")}`;
	const scopingOnly = ["prior runs", "one confirmation", "goal example"];
	const activeOnly = ["chains are split", "survey intent", "fan out on leads", "at most maxWorkers intents per wake", "prove_goal evidence", "provisional facts", "firm rule", "abandon only with consent"];
	for (const [name, re] of PLANNER_GUIDANCE) {
		if (!activeOnly.includes(name)) assert.match(scoping, re, `scoping: ${name}`);
		if (!scopingOnly.includes(name) || name === "prior runs") assert.match(active, re, `active: ${name}`);
	}
	for (const t of controlTools()) assert.ok(!t.text.includes("Use dispatch_intents to start"), "no prompt guidelines repeat the planner prompt");
});

test("worker guidance moved into tool descriptions is still there", async () => {
	const text = `${workerPrompt()}\n${(await mcpTools("worker")).map((t) => t.text).join("\n")}`;
	for (const re of [
		/Call get_assignment first/,
		/A weakness recorded only as a fact is not reported/,
		/a fact does not report it/,
		/Components describe the target, not conclusions/,
		/Record only new conclusions/,
		/otherwise use likely/,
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

test("the planner may add as many intents per wake as workers run at once", () => {
	assert.match(plannerPrompt("en", "active", 3), /Add at most 3 new intents per wake/);
	assert.match(plannerPrompt("en", "active"), /Add at most 8 new intents per wake/);
	assert.doesNotMatch(plannerPrompt("en", "active", 3) + plannerPrompt("en", "scoping", 3), /MAX_NEW/);
});

// A control tool the prompt does not name is called with the record tools' prefix (docs/DESIGN.md §18.4).
test("the active planner prompt names every control tool, without the prefix", () => {
	const text = plannerPrompt(undefined, "active", 8, { available: true });
	for (const name of CONTROL_TOOLS) {
		assert.match(text, new RegExp(`\\b${name}\\b`), `${name} is named`);
		assert.ok(!text.includes(`${MCP_TOOL_PREFIX}${name}`), `${name} has no prefix`);
	}
	assert.match(text, /control tool request_user_login \(no prefix/);
});
