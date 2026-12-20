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
	pauseDue,
	pauseReason,
	SCHEDULED_PAUSE,
	scheduledPauseTakesOver,
	userPauseTakesOver,
	setPauseDue,
	setRunStatus,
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
import { ApiError, overview, pauseSchedule, runs, runStatus } from "../src/web/api.ts";
import { clockWords, parsePauseTime, parseSpan, spanWords } from "../src/core/pause-schedule.ts";
import { addPlannerUsage, setLiveWorkerUsage, setSelectedModels } from "../src/core/runs.ts";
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
		assert.match(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), /^⠋ SR#\d+ · paused · \/security-review resume \[message\] continues · goals 0\/2 · ctrl\+\] panel$/);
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

// ── scheduled pause ───────────────────────────────────────────────

test("a pause is scheduled once per run, replaced, removed, and ends with a pause or the run", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		const now = Date.now();
		assert.throws(() => setPauseDue(t.db, run.id, new Date(now - 1000), "user"), /must be in the future/);
		assert.throws(() => setPauseDue(t.db, run.id, new Date(now + 8 * 24 * 3_600_000), "user"), /at most 7 days/);
		const first = setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user")!;
		const second = setPauseDue(t.db, run.id, new Date(now + 2 * 3_600_000), "user")!;
		assert.notEqual(first, second);
		assert.equal(getRun(t.db, run.id)!.pause_due_at, second, "a new time replaces the old one");
		assert.ok(!pauseDue(getRun(t.db, run.id)), "not yet");
		assert.ok(pauseDue(getRun(t.db, run.id), now + 3 * 3_600_000), "its time has come");
		assert.match(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), new RegExp(` · pauses at ${clockWords(new Date(second))} · `));
		assert.equal(runStatus(t.db, run.id).run.pause_due_at, second);
		assert.equal(setPauseDue(t.db, run.id, null, "user"), null);
		assert.equal(getRun(t.db, run.id)!.pause_due_at, null);
		const events = (t.db.prepare("SELECT summary FROM run_events WHERE run_id = ? AND kind = 'run_status' ORDER BY id").all(run.id) as Array<{ summary: string }>).map((e) => e.summary);
		assert.match(events.at(-3)!, /^pause scheduled: for \d{4}-\d\d-\d\d \d\d:\d\d$/);
		assert.equal(events.at(-1), "scheduled pause removed");

		// The user's own pause ends the schedule; a paused run takes none.
		setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user");
		setRunPaused(t.db, run.id, "user", "by the user");
		assert.equal(getRun(t.db, run.id)!.pause_due_at, null);
		assert.throws(() => setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user"), /already paused/);
		setRunResumed(t.db, run.id, "user", "by the user");

		// A pause at the scheduled time says so, in the record, the footer, and the web API.
		setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user");
		setRunPaused(t.db, run.id, "user", SCHEDULED_PAUSE);
		assert.deepEqual([pauseReason(t.db, run.id)!.scheduled, pauseReason(t.db, run.id)!.failure], [true, false]);
		assert.match(footerText(t.db, run.id, { phase: "idle", maxWorkers: 2, shortcut: "ctrl+]" }), / · paused as scheduled · /);
		assert.deepEqual([runStatus(t.db, run.id).run.paused_as_scheduled, runStatus(t.db, run.id).run.pause_due_at], [true, null]);
		assert.equal(overview(t.db, run.id).run.paused_as_scheduled, true);
		setRunResumed(t.db, run.id, "user", "by the user");
		assert.equal(runStatus(t.db, run.id).run.paused_as_scheduled, false);

		// The end of the run ends the schedule, and an ended run takes none.
		setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user");
		setRunStatus(t.db, run.id, "aborted", "user", "stopped");
		assert.equal(getRun(t.db, run.id)!.pause_due_at, null);
		assert.throws(() => setPauseDue(t.db, run.id, new Date(now + 3_600_000), "user"), /has ended/);
	} finally {
		t.cleanup();
	}
});

test("a run the model API's failure paused keeps its schedule, and at that time the pause becomes the user's", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		const due = setPauseDue(t.db, run.id, new Date(Date.now() + 3_600_000), "user");
		assert.ok(!scheduledPauseTakesOver(t.db, run.id), "the run is not paused");
		setRunPaused(t.db, run.id, "system", `${MODEL_API_PAUSE} for the planner: 429`);
		assert.equal(getRun(t.db, run.id)!.pause_due_at, due, "the run may go on before that time, and then still pauses at it");
		assert.ok(pauseReason(t.db, run.id)!.failure);
		assert.ok(scheduledPauseTakesOver(t.db, run.id));
		const reason = pauseReason(t.db, run.id)!;
		assert.deepEqual([reason.failure, reason.scheduled], [false, true], "nothing resumes it but the user");
		assert.equal(getRun(t.db, run.id)!.pause_due_at, null);
		assert.ok(!scheduledPauseTakesOver(t.db, run.id), "once");
	} finally {
		t.cleanup();
	}
});

test("the page schedules a pause in minutes from now, within bounds, for a run that is live and not paused", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		const refused = (body: unknown, status: number) =>
			assert.throws(
				() => pauseSchedule(t.db, run.id, body),
				(e) => e instanceof ApiError && e.status === status,
			);
		for (const bad of [{}, { minutes: 0 }, { minutes: 1.5 }, { minutes: "60" }, { minutes: 10081 }, null]) refused(bad, 400);
		assert.throws(() => pauseSchedule(t.db, run.id + 99, { minutes: 60 }), (e) => e instanceof ApiError && e.status === 404);
		const before = Date.now();
		const set = pauseSchedule(t.db, run.id, { minutes: 270 });
		const ahead = Date.parse(set.pause_due_at!) - before;
		assert.ok(ahead >= 270 * 60_000 && ahead < 270 * 60_000 + 5000);
		assert.deepEqual(pauseSchedule(t.db, run.id, { minutes: null }), { ok: true, pause_due_at: null });
		assert.deepEqual(pauseSchedule(t.db, run.id, { minutes: null }), { ok: true, pause_due_at: null }, "removing nothing is not an error");
		setRunPaused(t.db, run.id, "user", "by the user");
		refused({ minutes: 60 }, 409);
		setRunStatus(t.db, run.id, "aborted", "user", "stopped");
		refused({ minutes: 60 }, 409);
	} finally {
		t.cleanup();
	}
});

test("the time of /security-review pause in and at, and the words for the time left", () => {
	assert.deepEqual(["4h30m", "4h 30m", "90m", "2h", "45 min", "1 hour 5 minutes"].map(parseSpan), [270, 270, 90, 120, 45, 65].map((m) => m * 60_000));
	assert.deepEqual(["", "0m", "soon", "4.5h", "30s"].map(parseSpan), [undefined, undefined, undefined, undefined, undefined]);
	const now = new Date(2026, 0, 15, 14, 12, 30);
	assert.equal(parsePauseTime("in 4h30m", now).getTime(), now.getTime() + 270 * 60_000);
	assert.equal(parsePauseTime("at 18:30", now).getTime(), new Date(2026, 0, 15, 18, 30).getTime(), "today while it is ahead");
	assert.equal(parsePauseTime("at 9:05", now).getTime(), new Date(2026, 0, 16, 9, 5).getTime(), "tomorrow otherwise");
	for (const bad of ["4h", "in", "in a while", "at 25:00", "at 18:61", "tomorrow"]) assert.throws(() => parsePauseTime(bad, now), /pause in 4h30m/);
	assert.deepEqual([spanWords(270 * 60_000), spanWords(45 * 60_000 - 1), spanWords(60 * 60_000), spanWords(0)], ["4h 30m", "45m", "1h 00m", "under 1m"]);
});

test("the run's status tells the thinking level of each model: its suffix, else the level the session chose", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const u = { input: 1, output: 1, cacheRead: 0, cacheWrite: 0, cost: 0.1, turns: 1 };
		addPlannerUsage(t.db, run.id, u, "anthropic/claude-opus-4-5");
		setLiveWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", u, "anthropic/claude-sonnet-4-5:medium");
		let m = runStatus(t.db, run.id).models;
		assert.deepEqual(m.thinking, { planner: null, workers: ["medium"] }, "not known for the planner; the worker's model says it");
		assert.deepEqual([m.planner, m.workers], ["anthropic/claude-opus-4-5", ["anthropic/claude-sonnet-4-5:medium"]], "the models are named as before");
		assert.equal(setSelectedModels(t.db, run.id, { plannerThinking: "high", workerThinking: "low" }), true);
		assert.equal(setSelectedModels(t.db, run.id, { plannerThinking: "high", workerThinking: "low" }), false, "the same choice is not a change");
		m = runStatus(t.db, run.id).models;
		assert.deepEqual(m.thinking, { planner: "high", workers: ["medium"] }, "a suffix wins over the level chosen");
		setLiveWorkerUsage(t.db, run.id, intentId, "/s/a.jsonl", u, "anthropic/claude-sonnet-4-5");
		assert.deepEqual(runStatus(t.db, run.id).models.thinking, { planner: "high", workers: ["low"] });
		setRunStatus(t.db, run.id, "completed", "system", "done");
		assert.equal(runStatus(t.db, run.id).models.thinking.planner, "high", "kept after the run ended");
	} finally {
		t.cleanup();
	}
});

test("the user's pause takes over a pause the model API's failure made, once, and not another pause", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		assert.ok(!userPauseTakesOver(t.db, run.id), "the run is not paused");
		setPauseDue(t.db, run.id, new Date(Date.now() + 3_600_000), "user");
		setRunPaused(t.db, run.id, "system", `${MODEL_API_PAUSE} for the planner: 429`);
		assert.ok(userPauseTakesOver(t.db, run.id));
		const reason = pauseReason(t.db, run.id)!;
		assert.deepEqual([reason.failure, reason.scheduled], [false, false], "nothing resumes it but the user");
		assert.equal(getRun(t.db, run.id)!.pause_due_at, null, "a scheduled pause has nothing left to do");
		assert.ok(!userPauseTakesOver(t.db, run.id), "once");
	} finally {
		t.cleanup();
	}
});
