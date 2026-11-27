// Pause in the record and in the web UI's API (docs/DESIGN.md §31): the paused state, held intents,
// the time not counted, and the upgrade of an older database.
import assert from "node:assert/strict";
import { seqOf } from "../src/core/refs.ts";
import { mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { openDb } from "../src/core/db.ts";
import {
	addIntents,
	claimNextQueued,
	finalizeIntent,
	getLiveRun,
	getNodeRow,
	getRun,
	heldIntents,
	holdIntent,
	isPaused,
	MODEL_API_PAUSE,
	pauseReason,
	queueIntents,
	releaseHeld,
	setIntentSubagent,
	setRunPaused,
	setRunResumed,
	shownStatus,
	strandedIntents,
	workingMs,
} from "../src/core/store.ts";
import { footerText } from "../src/ui/footer.ts";
import { overview, runs, runStatus } from "../src/web/api.ts";
import { activeRun, tempDb, tempDir } from "./helpers.ts";

test("a paused run stays the live run, shows as paused, and its clock stops", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		assert.ok(setRunPaused(t.db, run.id, "user", "paused by the user"));
		assert.ok(!setRunPaused(t.db, run.id, "user", "again"), "once");
		const paused = getRun(t.db, run.id)!;
		assert.equal(getLiveRun(t.db)?.id, run.id);
		assert.ok(isPaused(paused));
		assert.equal(shownStatus(paused), "paused");
		const at = Date.parse(paused.paused_at!);
		assert.equal(workingMs(paused, at + 3_600_000), workingMs(paused, at));
		assert.match(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), /^◆ SR#\d+ · paused · \/security-review resume \[message\] continues · goals 0\/2 · ctrl\+\] panel$/);
		assert.ok(setRunResumed(t.db, run.id, "user", "resumed"));
		const resumed = getRun(t.db, run.id)!;
		assert.ok(!isPaused(resumed));
		assert.equal(shownStatus(resumed), "active");
		assert.ok((resumed.paused_ms ?? 0) >= 0);
		assert.ok(!setRunResumed(t.db, run.id, "user", "again"));
		const events = (t.db.prepare("SELECT summary FROM run_events WHERE run_id = ? AND kind = 'run_status' ORDER BY id").all(run.id) as Array<{ summary: string }>).map((e) => e.summary);
		assert.deepEqual(events.slice(-2), ["run paused: paused by the user", "run resumed: resumed"]);
	} finally {
		t.cleanup();
	}
});

test("held intents wait for release, then start before the rest of the queue", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		setIntentSubagent(t.db, intentId, { runId: "w-1" });
		const { ids } = addIntents(t.db, run.id, [{ title: "Later", objective: "o", done_when: "d", method: "source_review" }]);
		assert.ok(holdIntent(t.db, intentId, "session", "the run is paused"));
		const held = getNodeRow(t.db, intentId)!;
		assert.equal(held.state, "queued");
		assert.deepEqual([held.body.hold.mode, held.body.hold.run_id, held.body.hold.previous_state], ["session", "w-1", "running"]);
		queueIntents(t.db, run.id, ids);
		assert.equal(claimNextQueued(t.db, run.id)?.id, ids[0], "a held intent does not start on its own");
		assert.equal(claimNextQueued(t.db, run.id), undefined);
		releaseHeld(t.db, run.id);
		assert.equal(claimNextQueued(t.db, run.id)?.id, intentId);
		assert.equal(heldIntents(t.db, run.id).length, 0);
	} finally {
		t.cleanup();
	}
});

test("only intents a stop ended, and not followed up, are taken for stranded", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		const { ids } = addIntents(t.db, run.id, [
			{ title: "Stopped", objective: "o", done_when: "d", method: "source_review" },
			{ title: "Failed", objective: "o", done_when: "d", method: "source_review" },
			{ title: "Stopped, followed up", objective: "o", done_when: "d", method: "source_review" },
		]);
		finalizeIntent(t.db, ids[0]!, "failed", { completion: { success: false, state: "stopped" } }, "system", "stopped");
		finalizeIntent(t.db, ids[1]!, "failed", { completion: { success: false, state: "failed" } }, "system", "failed");
		finalizeIntent(t.db, ids[2]!, "failed", { completion: { success: false, state: "stopped" } }, "system", "stopped");
		addIntents(t.db, run.id, [{ title: "Follow-up", objective: "o", done_when: "d", method: "source_review", parent_ids: [ids[2]!] }]);
		assert.deepEqual(strandedIntents(t.db, run.id).map((i) => i.id), [ids[0]]);
		holdIntent(t.db, ids[0]!, "restart", "its worker was stopped");
		const n = getNodeRow(t.db, ids[0]!)!;
		assert.deepEqual([n.state, n.body.completion, n.body.hold.previous_completion.state], ["queued", null, "stopped"]);
	} finally {
		t.cleanup();
	}
});

test("the web API shows the pause: the run's status and time, and the held intents", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		holdIntent(t.db, intentId, "session", "the run is paused");
		setRunPaused(t.db, run.id, "user", "paused by the user");
		const s = runStatus(t.db, run.id);
		assert.equal(s.run.status, "paused");
		assert.ok(s.run.paused_at);
		assert.equal(runs(t.db).runs[0]!.status, "paused");
		const o = overview(t.db, run.id);
		const i = o.intents.find((x) => x.id === seqOf(t.db, intentId))!;
		assert.equal(i.state, "paused");
		assert.equal(i.ended_at, getNodeRow(t.db, intentId)!.body.hold.at, "its bar ends where its worker stopped");
	} finally {
		t.cleanup();
	}
});

test("a pause after a model API failure says so in the record, the footer, and the web API; the user's pause does not", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		assert.equal(pauseReason(t.db, run.id), undefined, "not paused");
		assert.equal(runStatus(t.db, run.id).pause, null);
		setRunPaused(t.db, run.id, "user", "by the user");
		assert.deepEqual([pauseReason(t.db, run.id)!.reason, pauseReason(t.db, run.id)!.failure], ["by the user", false]);
		assert.doesNotMatch(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), /model API/);
		setRunResumed(t.db, run.id, "user", "by the user");
		// The worker's intent keeps why it stopped; the run's latest pause is the one that counts.
		holdIntent(t.db, intentId, "session", `${MODEL_API_PAUSE}: 502 Bad Gateway`, { cause: "provider_error", last_error: "502 Bad Gateway" });
		assert.equal(getNodeRow(t.db, intentId)!.body.hold.failure.cause, "provider_error");
		setRunPaused(t.db, run.id, "system", `${MODEL_API_PAUSE} for the worker of intent #1: 502 Bad Gateway`);
		const p = runStatus(t.db, run.id).pause!;
		assert.deepEqual([p.failure, p.reason], [true, "the model API failed for the worker of intent #1: 502 Bad Gateway"]);
		assert.match(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), / · paused: the model API failed · \/security-review resume \[message\] continues · /);
		setRunResumed(t.db, run.id, "user", "by the user");
		assert.equal(runStatus(t.db, run.id).pause, null);
	} finally {
		t.cleanup();
	}
});

test("a database from before pause gets the new columns, and its runs are not paused", () => {
	const t = tempDir();
	try {
		const path = join(t.dir, "pi-security", "security.db");
		mkdirSync(dirname(path), { recursive: true });
		const old = new DatabaseSync(path);
		old.exec("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT INTO meta VALUES ('schema_version', '5');");
		old.exec(`CREATE TABLE runs (id INTEGER PRIMARY KEY, request TEXT NOT NULL, status TEXT NOT NULL, pi_session_id TEXT, created_at TEXT NOT NULL,
			scope_confirmed_at TEXT, pending_confirmation TEXT, ended_at TEXT, end_reason TEXT, report_path TEXT)`);
		old.exec("INSERT INTO runs(id, request, status, created_at) VALUES (1, 'r', 'active', '2026-01-01T00:00:00Z')");
		old.close();
		const db = openDb(path);
		const run = getRun(db, 1)!;
		assert.deepEqual([run.paused_at, run.paused_ms], [null, 0]);
		assert.ok(!isPaused(run));
		db.close();
		// The web server reads without migrating: a run read from an older file is not paused either.
		const ro = openDb(path, { readOnly: true });
		assert.equal(shownStatus(getRun(ro, 1)!), "active");
		ro.close();
	} finally {
		t.cleanup();
	}
});
