// Spawns the real MCP server (TypeScript source via Node type stripping) for both roles.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { seqOf } from "../src/core/refs.ts";
import { REQUEST_INLINE_MAX, REQUEST_LIST_MAX, requestFile } from "../src/core/overview.ts";
import { serverLaunch } from "../src/mcp/launch.ts";
import { PLANNER_TOOLS, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { activeRun, tempDb } from "./helpers.ts";

async function connect(env: Record<string, string>): Promise<Client> {
	const launch = serverLaunch();
	const client = new Client({ name: "test", version: "0" });
	const base: Record<string, string> = {};
	for (const [k, v] of Object.entries(process.env)) if (typeof v === "string") base[k] = v;
	await client.connect(new StdioClientTransport({ command: launch.command, args: launch.args, env: { ...base, ...env }, stderr: "inherit" }));
	return client;
}

const text = (r: any) => (r.content as Array<{ text: string }>).map((c) => c.text).join("\n");

test("role-scoped tool lists and end-to-end calls across processes", async () => {
	const t = tempDb();
	const { run, intentId } = activeRun(t.db, t.dir);
	const planner = await connect({ PI_SECURITY_ROLE: "planner", PI_SECURITY_DB: t.path, PI_SECURITY_CWD: t.dir });
	const workers = await Promise.all(
		[intentId].map((id) =>
			connect({ PI_SECURITY_ROLE: "worker", PI_SECURITY_DB: t.path, PI_SECURITY_CWD: t.dir, PI_SECURITY_INTENT_ID: String(id), PI_SECURITY_ARTIFACT_DIR: t.dir }),
		),
	);
	try {
		const pTools = (await planner.listTools()).tools.map((x) => x.name).sort();
		const wTools = (await workers[0]!.listTools()).tools.map((x) => x.name).sort();
		assert.deepEqual(pTools, PLANNER_TOOLS.map((x) => x.name).sort());
		assert.deepEqual(wTools, WORKER_TOOLS.map((x) => x.name).sort());
		assert.ok(!wTools.includes("prove_goal") && !pTools.includes("complete_intent"));

		const w = workers[0]!;
		const assignment = JSON.parse(text(await w.callTool({ name: "get_assignment", arguments: {} })));
		assert.equal(assignment.intent.id, seqOf(t.db, intentId), "the intent's number in the run");
		assert.equal(assignment.scope.out_of_scope[0], "payment gateway");

		const comps = JSON.parse(text(await w.callTool({ name: "upsert_components", arguments: { components: [{ ref: "f", kind: "code.file", locator: "src/a.ts" }] } })));
		const facts = await w.callTool({
			name: "record_facts",
			arguments: { facts: [{ title: "a.ts validates input", evidence: "src/a.ts:3", confidence: "observed", component_ids: [comps.ids.f] }] },
		});
		assert.equal(facts.isError, false);
		const bad = await w.callTool({ name: "record_facts", arguments: { facts: [{ title: "x", evidence: "y", confidence: "maybe" }] } });
		assert.equal(bad.isError, true, "schema validation rejects invalid confidence");

		const overview = JSON.parse(text(await planner.callTool({ name: "run_overview", arguments: {} })));
		assert.equal(overview.run.id, run.id);
		assert.equal(overview.recent_facts.length, 1);
		const noStop = await planner.callTool({ name: "add_intents", arguments: { intents: [{ title: "t", objective: "o", method: "source_review" }] } });
		assert.equal(noStop.isError, true, "add_intents requires done_when");
		// The planner says of every intent what it can run beside: there is no default to fall back on.
		const noUse = await planner.callTool({ name: "add_intents", arguments: { intents: [{ title: "t", objective: "o", done_when: "d", method: "source_review" }] } });
		assert.equal(noUse.isError, true, "add_intents requires target_use");
		assert.match(text(noUse), /target_use/);
		const refused = await planner.callTool({ name: "prove_goal", arguments: { goal_id: 999, evidence_ids: ["fact #1"], reason: "x" } });
		assert.equal(refused.isError, true);
		assert.match(text(refused), /goal_id: there is no goal #999 in run #1/);
		const kindless = await planner.callTool({ name: "prove_goal", arguments: { goal_id: 1, evidence_ids: ["1"], reason: "x" } });
		assert.match(text(kindless), /evidence_ids\[0\]: 1 does not say which record it is/);
	} finally {
		await planner.close();
		for (const w of workers) await w.close();
		t.cleanup();
	}
});

test("four worker servers write concurrently without lock errors", async () => {
	const t = tempDb();
	const { run } = activeRun(t.db, t.dir);
	const { addIntents, queueIntents, claimNextQueued } = await import("../src/core/store.ts");
	const extra = addIntents(t.db, run.id, [1, 2, 3].map((n) => ({ title: `Direction number ${n} ${"abcdefgh".slice(n)}`, objective: `objective ${n}`, done_when: "checks recorded", method: "source_review" as const })));
	queueIntents(t.db, run.id, extra.ids);
	const running = [1, 2, 3].map(() => claimNextQueued(t.db, run.id)!.id);
	const intentIds = [...(t.db.prepare("SELECT id FROM nodes WHERE kind='intent' AND state='running' ORDER BY id").all() as Array<{ id: number }>).map((r) => r.id)];
	assert.equal(intentIds.length, 4);
	void running;
	const clients = await Promise.all(
		intentIds.map((id) => connect({ PI_SECURITY_ROLE: "worker", PI_SECURITY_DB: t.path, PI_SECURITY_CWD: t.dir, PI_SECURITY_INTENT_ID: String(id), PI_SECURITY_ARTIFACT_DIR: t.dir })),
	);
	try {
		const results = await Promise.all(
			clients.flatMap((c, i) =>
				Array.from({ length: 25 }, (_, k) =>
					c.callTool({ name: "record_facts", arguments: { facts: [{ title: `w${i} fact ${k}`, evidence: "e", confidence: "inferred" }] } }),
				),
			),
		);
		assert.equal(results.filter((r) => r.isError).length, 0);
		const count = t.db.prepare("SELECT COUNT(*) c FROM nodes WHERE kind = 'fact'").get() as { c: number };
		assert.equal(count.c, 100);
	} finally {
		for (const c of clients) await c.close();
		t.cleanup();
	}
});

// docs/DESIGN.md §8.4: the servers find runs/<run>/request.md next to the DB and cut a long request.
test("planner and worker tools give a long request cut short, with the file that holds all of it", async () => {
	const t = tempDb();
	const { run, intentId } = activeRun(t.db, t.dir);
	const long = `Review the admin API. ${"Details of the engagement. ".repeat(200)}END`;
	t.db.prepare("UPDATE runs SET request = ? WHERE id = ?").run(long, run.id);
	const runDir = join(dirname(t.path), "runs", String(run.id));
	const artifactDir = join(runDir, "intents", "1");
	mkdirSync(artifactDir, { recursive: true });
	writeFileSync(requestFile(runDir), long);
	const planner = await connect({ PI_SECURITY_ROLE: "planner", PI_SECURITY_DB: t.path, PI_SECURITY_CWD: t.dir });
	const worker = await connect({ PI_SECURITY_ROLE: "worker", PI_SECURITY_DB: t.path, PI_SECURITY_CWD: t.dir, PI_SECURITY_INTENT_ID: String(intentId), PI_SECURITY_ARTIFACT_DIR: artifactDir });
	try {
		const call = async (c: Client, name: string, args: Record<string, unknown> = {}) => JSON.parse(text(await c.callTool({ name, arguments: args })));
		const views = [(await call(worker, "get_assignment")).run, (await call(planner, "run_overview")).run, (await call(planner, "get_run_overview", { run_id: run.id })).summary];
		for (const v of views) {
			assert.equal(v.request.length, REQUEST_INLINE_MAX);
			assert.deepEqual({ total_chars: v.request_truncated.total_chars, file: v.request_truncated.file }, { total_chars: long.length, file: requestFile(runDir) });
		}
		const listed = (await call(planner, "list_runs")).runs[0];
		assert.equal(listed.request.length, REQUEST_LIST_MAX);
		assert.equal(listed.request_truncated, undefined);
	} finally {
		await planner.close();
		await worker.close();
		t.cleanup();
	}
});
