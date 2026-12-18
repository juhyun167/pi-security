// Run management in the store (docs/DESIGN.md §19): deleting a run and everything it produced,
// ids not given out again, worker session paths, and usage read from session files.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { getAssignment } from "../src/core/overview.ts";
import { addPlannerUsage, deleteRun, deletionPreview, LiveWorkerUsage, runUsage, sessionUsage, setWorkerUsage, usageShares, workerPaths } from "../src/core/runs.ts";
import { completeIntent, createRun, getRun, recordFacts, reportFinding, searchHistory, setRunStatus, upsertComponents } from "../src/core/store.ts";
import { activeRun, tempDb, tempDir } from "./helpers.ts";

test("deleteRun removes the run's records and search entries, keeps components other runs use, and never reuses its ids", () => {
	const t = tempDb();
	try {
		const db = t.db;
		const r1 = activeRun(db, t.dir);
		const c1 = upsertComponents(db, r1.run.id, "w", t.dir, [
			{ ref: "shared", kind: "code.function", locator: "src/shared.ts#check" },
			{ ref: "mine", kind: "code.function", locator: "src/only1.ts#old" },
		], [{ from: "shared", to: "mine", rel: "calls" }]).ids;
		recordFacts(db, r1.intentId, [{ title: "Retracted zebraquartz observation", evidence: "src/shared.ts:1", confidence: "observed", component_ids: [c1.shared!, c1.mine!] }]);
		reportFinding(db, r1.intentId, {
			title: "Wrong zebraquartz finding",
			severity: "high",
			category: "idor",
			description: "d",
			impact: "i",
			evidence: "e",
			verification: { status: "likely", method: "source_review", summary: "s" },
			remediation: "r",
			affected_component_ids: [c1.shared!],
		} as never);
		addPlannerUsage(db, r1.run.id, { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, cost: 0.1, turns: 1 });
		completeIntent(db, r1.intentId, { outcome: "done", summary: "s" });
		setRunStatus(db, r1.run.id, "completed", "system", "done");

		const r2 = activeRun(db, t.dir);
		const c2 = upsertComponents(db, r2.run.id, "w", t.dir, [{ ref: "shared", kind: "code.function", locator: "src/shared.ts#check" }]).ids;
		assert.equal(c2.shared, c1.shared);
		recordFacts(db, r2.intentId, [{ title: "Current observation", evidence: "src/shared.ts:2", confidence: "observed", component_ids: [c2.shared!] }]);
		db.prepare("INSERT INTO node_components(node_id, component_id, role) VALUES (?, ?, 'target')").run(r2.intentId, c2.shared!);
		assert.equal(getAssignment(db, r2.intentId, t.dir).prior_runs_on_same_components.length, 2, "before: the next run sees the old records");
		const parentOf = (id: number) => (db.prepare("SELECT parent_id p FROM components WHERE id = ?").get(id) as { p: number }).p;
		const sharedFile = parentOf(c1.shared!);
		const mineFile = parentOf(c1.mine!);

		assert.deepEqual(deletionPreview(db, r1.run.id), { id: r1.run.id, status: "completed", findings: 1, facts: 1, intents: 1, components: 2, laterIntents: 0 });
		const maxNode = (db.prepare("SELECT MAX(id) m FROM nodes").get() as { m: number }).m;
		const deleted = deleteRun(db, r1.run.id);
		assert.equal(deleted.components, 2, "the function and file only run 1 used");

		assert.equal(getRun(db, r1.run.id), undefined);
		for (const table of ["nodes", "run_events", "run_policies", "run_usage", "run_components", "plan_steps", "run_scopes"])
			assert.equal((db.prepare(`SELECT COUNT(*) c FROM ${table} WHERE run_id = ?`).get(r1.run.id) as { c: number }).c, 0, table);
		assert.deepEqual(searchHistory(db, { q: "zebraquartz" }), [], "search index no longer finds it");
		assert.deepEqual(getAssignment(db, r2.intentId, t.dir).prior_runs_on_same_components, [], "later runs no longer see it");
		const comp = (id: number) => db.prepare("SELECT first_run_id f, last_run_id l FROM components WHERE id = ?").get(id) as { f: number; l: number } | undefined;
		assert.deepEqual({ ...comp(c1.shared!) }, { f: r2.run.id, l: r2.run.id }, "a shared component now belongs to the run that still uses it");
		assert.ok(comp(sharedFile), "and its parent stays");
		assert.equal(comp(c1.mine!), undefined);
		assert.equal(comp(mineFile), undefined);
		assert.equal((db.prepare("SELECT COUNT(*) c FROM component_edges WHERE first_run_id = ?").get(r1.run.id) as { c: number }).c, 0);
		assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
		assert.equal(runUsage(db, r1.run.id).recorded, false);

		// The deleted run held the highest ids only if it was the last one; delete run 2 too and start again.
		completeIntent(db, r2.intentId, { outcome: "done", summary: "s" });
		setRunStatus(db, r2.run.id, "completed", "system", "done");
		deleteRun(db, r2.run.id);
		const r3 = createRun(db, { request: "again" });
		assert.ok(r3.id > r2.run.id, "run ids are not given out again");
		setRunStatus(db, r3.id, "aborted", "user", "x");
		const r3n = activeRun(db, t.dir);
		assert.ok(r3n.intentId > maxNode, "node ids are not given out again");
	} finally {
		t.cleanup();
	}
});

test("workerPaths follows the pi-subagents layout only; sessionUsage sums assistant messages", () => {
	const { dir, cleanup } = tempDir();
	try {
		const root = join(dir, "sessions", "--cwd--");
		const rid = "470982e8-9350-491c-b509-2b4416ccdd8d";
		const prev = "ade0a97e-18e0-4ae0-b654-c56b40c72e23";
		const file = join(root, "2026-11-17T14-21-52_planner", rid, "run-0", "session.jsonl");
		mkdirSync(dirname(file), { recursive: true });
		mkdirSync(join(root, "2026-11-17T14-21-52_planner", prev, "run-0"), { recursive: true });
		const usage = (input: number, cost: number) => JSON.stringify({ type: "message", message: { role: "assistant", usage: { input, output: 2, cacheRead: 3, cacheWrite: 4, cost: { total: cost } } } });
		writeFileSync(file, [JSON.stringify({ type: "session" }), usage(10, 0.25), JSON.stringify({ type: "message", message: { role: "user", content: "usage" } }), usage(5, 0.5), "not json"].join("\n"));
		mkdirSync(join(root, "subagent-artifacts"));
		for (const name of [`${rid}_security-worker_meta.json`, `${prev}_security-worker_output.md`, "other-run_meta.json"]) writeFileSync(join(root, "subagent-artifacts", name), "x");
		const asyncRoot = join(dir, "tmp", "async-subagent-runs");
		mkdirSync(join(asyncRoot, rid), { recursive: true });
		mkdirSync(join(asyncRoot, prev), { recursive: true });
		mkdirSync(join(asyncRoot, "someone-else"), { recursive: true });

		const paths = workerPaths({ runIds: [rid, prev], sessionFiles: [file, "relative/session.jsonl", join(dir, "odd", "notes.txt")], asyncDirs: [join(asyncRoot, rid)] });
		assert.deepEqual(new Set(paths), new Set([
			join(root, "2026-11-17T14-21-52_planner", rid),
			join(root, "2026-11-17T14-21-52_planner", prev),
			join(asyncRoot, rid),
			join(asyncRoot, prev),
			join(root, "subagent-artifacts", `${rid}_security-worker_meta.json`),
			join(root, "subagent-artifacts", `${prev}_security-worker_output.md`),
		]));
		assert.deepEqual(workerPaths({ runIds: ["x"], sessionFiles: [], asyncDirs: [join(asyncRoot, "x")] }), [], "ids that do not look like run ids are ignored");

		assert.deepEqual(sessionUsage(file), { input: 15, output: 4, cacheRead: 6, cacheWrite: 8, cost: 0.75, turns: 2 });
		assert.equal(sessionUsage(join(dir, "missing.jsonl")), undefined);
		// pi counts two more kinds of entries in a session's totals: usage entries (cache warming) and a compaction's summary.
		const other = { input: 1, output: 1, cacheRead: 100, cacheWrite: 1, cost: { total: 0.125 } };
		writeFileSync(
			file,
			[usage(10, 0.25), JSON.stringify({ type: "usage", kind: "cache_warm", usage: other }), JSON.stringify({ type: "compaction", summary: "s", usage: other }), JSON.stringify({ type: "compaction", summary: "no usage" }), JSON.stringify({ type: "custom", usage: other })].join("\n"),
		);
		assert.deepEqual(sessionUsage(file), { input: 12, output: 4, cacheRead: 203, cacheWrite: 6, cost: 0.5, turns: 1 }, "counted, and not as turns");
	} finally {
		cleanup();
	}
});

test("a running worker counts its usage after each reply, from where its session was; the final record replaces that count", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const file = join(t.dir, "session.jsonl");
		const reply = (input: number, cost: number) => ({ role: "assistant", usage: { input, output: 1, cacheRead: 10, cacheWrite: 0, cost: { total: cost } } });
		// A resumed session: one reply is already in the file.
		writeFileSync(file, JSON.stringify({ type: "message", message: reply(100, 0.1) }));
		addPlannerUsage(t.db, run.id, { input: 5, output: 5, cacheRead: 0, cacheWrite: 0, cost: 0.05, turns: 1 });
		const live = new LiveWorkerUsage(() => t.db, run.id, intentId);
		live.start(file);
		live.reply({ role: "user", content: "x" }, file);
		assert.equal(runUsage(t.db, run.id).liveSessions, 0, "only an assistant reply is written");
		live.reply(reply(20, 0.02), file);
		live.reply(reply(30, 0.03), file);
		let u = runUsage(t.db, run.id);
		assert.equal(u.liveSessions, 1);
		assert.equal(u.workers.input, 150);
		assert.equal(Math.round(u.total.cost * 100), 20);
		let shares = usageShares(t.db, run.id);
		assert.deepEqual(
			shares.map((s) => [s.actor, s.intent_id, s.live, s.usage.turns]),
			[
				["worker", intentId, true, 3],
				["planner", null, false, 1],
			],
			"most expensive first",
		);
		// A compaction's summary is a model call too; an entry without usage adds nothing.
		live.compacted({ type: "compaction", usage: { input: 7, output: 1, cacheRead: 0, cacheWrite: 0, cost: { total: 0.01 } } }, file);
		live.compacted({ type: "compaction" }, file);
		u = runUsage(t.db, run.id);
		assert.deepEqual([u.workers.input, u.workers.turns, Math.round(u.total.cost * 100)], [157, 3, 21]);
		// The worker ends: its session is read in full, and the live count goes away (no double count).
		setWorkerUsage(t.db, run.id, intentId, `${file}`, { input: 160, output: 3, cacheRead: 30, cacheWrite: 0, cost: 0.16, turns: 3 });
		u = runUsage(t.db, run.id);
		assert.equal(u.liveSessions, 0);
		assert.equal(u.workers.input, 160);
		shares = usageShares(t.db, run.id);
		assert.equal(shares.length, 2);
		assert.equal(shares[0]!.live, false);
	} finally {
		t.cleanup();
	}
});
