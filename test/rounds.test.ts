// Records of the stateless planner (src/core/rounds.ts, schema v11).
import assert from "node:assert/strict";
import { test } from "node:test";
import { insertActivity } from "../src/core/activity.ts";
import { openDb } from "../src/core/db.ts";
import {
	addNote,
	answerRequest,
	beginRound,
	cancelRequest,
	createRequest,
	dismissLead,
	endRound,
	getRequest,
	HINT_MAX_CHARS,
	listNotes,
	markApplied,
	MAX_ACTIVE_NOTES,
	NOTE_MAX_CHARS,
	openLeads,
	openRound,
	pendingRequests,
	renderNotes,
	retireNote,
	unappliedRequests,
} from "../src/core/rounds.ts";
import { deleteRun } from "../src/core/runs.ts";
import { SCHEMA_VERSION } from "../src/core/schema.ts";
import { addIntents, completeIntent, createRun, finalizeIntent, setRunStatus } from "../src/core/store.ts";
import { activeRun, tempDb } from "./helpers.ts";

test("hints and notes are shown apart, each under its own name, and a note names its round", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		addNote(t.db, run.id, "hint", "user", "Look at the admin API first");
		beginRound(t.db, run.id, {});
		addNote(t.db, run.id, "note", "planner", "Skipped the export endpoint: out of scope");
		beginRound(t.db, run.id, {});
		assert.deepEqual(listNotes(t.db, run.id).map((n) => [n.kind, n.round]), [["hint", null], ["note", 1]]);
		const text = renderNotes(t.db, run.id);
		assert.match(text, /User directions[^\n]*only the user withdraws them[^\n]*\n- hint #1 \([^)]*\): Look at the admin API/);
		assert.match(text, /Notes of earlier rounds \(this is round 2\), 1 of 12 in use\. They are planning judgments, not evidence[^\n]*follow the records[^\n]*\n- note #2 \(round 1\): Skipped the export endpoint/);
		assert.throws(() => t.db.prepare("INSERT INTO run_notes(run_id, kind, author, text, created_at) VALUES (?, 'decision', 'planner', 'x', 'now')").run(run.id));
	} finally {
		t.cleanup();
	}
});

test("only the user withdraws a hint, and only the planner retires a note", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		const hint = addNote(t.db, run.id, "hint", "user", "Leave the billing service out");
		const note = addNote(t.db, run.id, "note", "planner", "Waiting for the policy answer");
		assert.throws(() => retireNote(t.db, run.id, hint, "note", "planner"), /is a hint, a direction of the user: only the user withdraws it/);
		assert.throws(() => retireNote(t.db, run.id, note, "hint", "user"), /is a note of the planner/);
		assert.deepEqual(listNotes(t.db, run.id).map((n) => n.id), [hint, note], "both are still active");
		assert.equal(retireNote(t.db, run.id, hint, "hint", "user", "the user changed their mind").text, "Leave the billing service out");
		retireNote(t.db, run.id, note, "note", "planner");
		assert.deepEqual(listNotes(t.db, run.id), []);
		assert.throws(() => retireNote(t.db, run.id, note, "note", "planner"), /not an active note/);
		assert.throws(() => retireNote(t.db, run.id, 99, "note", "planner"), /not an active note/);
		const events = (t.db.prepare("SELECT kind, summary FROM run_events WHERE run_id = ? AND kind LIKE '%retired' ORDER BY id").all(run.id) as Array<{ kind: string; summary: string }>).map(
			(e) => `${e.kind}: ${e.summary}`,
		);
		assert.deepEqual(events, [`hint_retired: hint #${hint} retired: the user changed their mind`, `note_retired: note #${note} retired`]);
	} finally {
		t.cleanup();
	}
});

test("a note is short and their number is limited; too long a text is refused, not cut", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		assert.throws(() => addNote(t.db, run.id, "note", "planner", "x".repeat(NOTE_MAX_CHARS + 1)), /has 501 characters; at most 500 are stored/);
		assert.throws(() => addNote(t.db, run.id, "hint", "user", "x".repeat(HINT_MAX_CHARS + 1)), /at most 2000/);
		addNote(t.db, run.id, "hint", "user", "x".repeat(HINT_MAX_CHARS));
		const ids = Array.from({ length: MAX_ACTIVE_NOTES }, (_, i) => addNote(t.db, run.id, "note", "planner", `judgment ${i + 1}`));
		assert.throws(() => addNote(t.db, run.id, "note", "planner", "one more"), /12 notes are active, which is the limit[^]*retire_note_ids/);
		addNote(t.db, run.id, "hint", "user", "another direction");
		retireNote(t.db, run.id, ids[0]!, "note", "planner");
		addNote(t.db, run.id, "note", "planner", "one more");
		assert.equal(listNotes(t.db, run.id).filter((n) => n.kind === "note").length, MAX_ACTIVE_NOTES);
	} finally {
		t.cleanup();
	}
});

test("rounds are numbered per run, and the open one is found until it ends", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		const r1 = beginRound(t.db, run.id, { intents: [1] });
		assert.equal(r1.round, 1);
		assert.deepEqual(r1.triggers, { intents: [1] });
		assert.equal(openRound(t.db, run.id)?.id, r1.id);
		endRound(t.db, r1.id, "ended");
		endRound(t.db, r1.id, "failed"); // an ended round keeps its outcome
		assert.equal(openRound(t.db, run.id), undefined);
		assert.equal(beginRound(t.db, run.id, {}).round, 2);
		assert.equal((t.db.prepare("SELECT outcome FROM planner_rounds WHERE id = ?").get(r1.id) as { outcome: string }).outcome, "ended");
	} finally {
		t.cleanup();
	}
});

test("a request is answered once; the planner's answered requests wait until applied", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		const a = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "Abandon goal #2?", body: "b", payload: { goal_ids: [2] } });
		const b = createRequest(t.db, { runId: run.id, kind: "decision", askedBy: "planner", title: "Which reading?", body: "b" });
		assert.equal(a.state, "pending");
		assert.match(a.digest, /^[0-9a-f]{64}$/);
		assert.deepEqual(pendingRequests(t.db, run.id).map((r) => r.id), [a.id, b.id]);
		assert.ok(answerRequest(t.db, a.id, { choice: "Abandon" }, "dialog"));
		assert.ok(!answerRequest(t.db, a.id, { choice: "Keep" }, "dialog"), "a settled request is not answered again");
		assert.ok(cancelRequest(t.db, b.id, "the run ended"));
		assert.deepEqual(pendingRequests(t.db, run.id), []);
		assert.deepEqual(unappliedRequests(t.db, run.id).map((r) => [r.id, r.state, r.answer?.choice ?? r.answer?.reason]), [
			[a.id, "answered", "Abandon"],
			[b.id, "cancelled", "the run ended"],
		]);
		markApplied(t.db, a.id);
		assert.deepEqual(unappliedRequests(t.db, run.id).map((r) => r.id), [b.id]);
	} finally {
		t.cleanup();
	}
});

test("a lead stays open until an intent names it or a round dismisses it", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		completeIntent(t.db, intentId, {
			outcome: "done",
			summary: "mapped",
			leads: [
				{ title: "Rounding favors the user", evidence: "src/Exchange.kt:42" },
				{ title: "Amount sign unchecked", evidence: "src/Transfer.kt:18" },
			],
		});
		finalizeIntent(t.db, intentId, "done", {}, "system", "ok");
		assert.deepEqual(openLeads(t.db, run.id).map((l) => [l.index, l.title]), [
			[1, "Rounding favors the user"],
			[2, "Amount sign unchecked"],
		]);
		dismissLead(t.db, run.id, intentId, 2, "out of scope");
		assert.deepEqual(openLeads(t.db, run.id).map((l) => l.index), [1]);
		assert.throws(() => dismissLead(t.db, run.id, intentId, 3, "x"), /has no lead L3 \(it has 2\)/);
		const { open_leads } = addIntents(t.db, run.id, [{ title: "Read the exchange service", objective: "o", done_when: "recorded", method: "source_review", parent_ids: [intentId] }]);
		assert.deepEqual(open_leads, [{ intent: intentId, lead: 1 }], "building on the intent is not following up its lead, and the caller is told");
		assert.deepEqual(openLeads(t.db, run.id).map((l) => l.index), [1]);
		addIntents(t.db, run.id, [{ title: "Verify rounding", objective: "o", done_when: "recorded", method: "source_review", follows: [{ intent: intentId, lead: 1 }] }]);
		assert.deepEqual(openLeads(t.db, run.id), []);
	} finally {
		t.cleanup();
	}
});

test("a database of schema v9 gets the planner's tables and keeps its runs; deleting a run removes its rows", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		setRunStatus(t.db, run.id, "aborted", "user", "test");
		t.db.exec("DROP TABLE planner_rounds; DROP TABLE run_notes; DROP TABLE user_requests;");
		t.db.prepare("UPDATE meta SET value = '9' WHERE key = 'schema_version'").run();
		t.db.close();
		const db = openDb(t.path);
		try {
			for (const table of ["planner_rounds", "run_notes", "user_requests"]) assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table), table);
			assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, String(SCHEMA_VERSION));
			assert.equal((db.prepare("SELECT COUNT(*) c FROM runs").get() as { c: number }).c, 1);
			beginRound(db, run.id, {});
			addNote(db, run.id, "hint", "user", "a direction");
			createRequest(db, { runId: run.id, kind: "decision", askedBy: "planner", title: "t", body: "b" });
			deleteRun(db, run.id);
			for (const table of ["planner_rounds", "run_notes", "user_requests"]) assert.equal((db.prepare(`SELECT COUNT(*) c FROM ${table}`).get() as { c: number }).c, 0, table);
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});

test("a database of schema v11 accepts the planner's login requests after the upgrade, and keeps its requests", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		// The user_requests table as schema v11 made it, with an answered request.
		t.db.exec(`DROP TABLE user_requests;
CREATE TABLE user_requests (
  id          INTEGER PRIMARY KEY,
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('questions','policy','decision')),
  asked_by    TEXT NOT NULL,
  title       TEXT NOT NULL,
  body        TEXT NOT NULL,
  payload     TEXT NOT NULL DEFAULT '{}',
  digest      TEXT NOT NULL,
  state       TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','answered','cancelled')),
  answer      TEXT,
  via         TEXT,
  created_at  TEXT NOT NULL,
  answered_at TEXT
);
CREATE INDEX idx_requests_run ON user_requests(run_id, state);`);
		t.db.prepare("INSERT INTO user_requests(id, run_id, kind, asked_by, title, body, payload, digest, state, answer, via, created_at, answered_at) VALUES (7, ?, 'decision', 'planner', 'Log in again?', 'b', '{\"applied\":1}', 'd', 'answered', '{\"choice\":\"Yes\"}', 'dialog', '2025-01-01T00:00:00Z', '2025-01-01T00:01:00Z')").run(run.id);
		assert.throws(() => t.db.prepare("INSERT INTO user_requests(run_id, kind, asked_by, title, body, digest, created_at) VALUES (?, 'login', 'planner', 't', 'b', 'd', 'now')").run(run.id));
		t.db.prepare("UPDATE meta SET value = '11' WHERE key = 'schema_version'").run();
		t.db.close();
		const db = openDb(t.path);
		try {
			assert.equal((db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string }).value, String(SCHEMA_VERSION));
			const kept = getRequest(db, 7)!;
			assert.deepEqual([kept.kind, kept.state, kept.answer, kept.payload.applied], ["decision", "answered", { choice: "Yes" }, 1]);
			const login = createRequest(db, { runId: run.id, kind: "login", askedBy: "planner", title: 'login "alice"', body: "b", payload: { params: { name: "alice" } } });
			assert.equal(login.id, 8);
			assert.deepEqual(pendingRequests(db, run.id).map((r) => r.kind), ["login"]);
			assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_requests_run'").get());
			assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'user_requests_v11'").get(), undefined);
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});

test("a database from before the front session was an actor accepts its activity after the upgrade, and keeps what was recorded", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "review", sessionId: "s1" });
		// The run_activity table as schema v9 made it, with a row of the one session that was the planner then.
		t.db.exec(`DROP TABLE run_activity;
CREATE TABLE run_activity (
  id          INTEGER PRIMARY KEY,
  rev         INTEGER NOT NULL,
  run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  intent_id   INTEGER,
  actor       TEXT NOT NULL CHECK (actor IN ('planner','worker','user')),
  kind        TEXT NOT NULL CHECK (kind IN ('tool','say')),
  tool        TEXT,
  summary     TEXT NOT NULL,
  detail      TEXT,
  state       TEXT CHECK (state IN ('running','ok','error','aborted')),
  at          TEXT NOT NULL,
  ended_at    TEXT,
  duration_ms INTEGER
);
CREATE INDEX idx_activity_run_rev ON run_activity(run_id, rev);`);
		t.db.prepare("INSERT INTO run_activity(id, rev, run_id, actor, kind, tool, summary, state, at) VALUES (5, 7, ?, 'planner', 'tool', 'read', 'src/a.js', 'ok', '2025-01-01T00:00:00Z')").run(run.id);
		assert.throws(() => t.db.prepare("INSERT INTO run_activity(rev, run_id, actor, kind, summary, at) VALUES (8, ?, 'front', 'say', '', 'now')").run(run.id));
		t.db.prepare("UPDATE meta SET value = '9' WHERE key = 'schema_version'").run();
		t.db.close();
		const db = openDb(t.path);
		try {
			const id = insertActivity(db, { run_id: run.id, intent_id: null, actor: "front", kind: "say", summary: "", detail: "The review has started." });
			const rows = db.prepare("SELECT id, rev, actor, tool FROM run_activity ORDER BY id").all() as Array<Record<string, unknown>>;
			assert.deepEqual(rows.map((r) => ({ ...r })), [
				{ id: 5, rev: 7, actor: "planner", tool: "read" },
				{ id, rev: 8, actor: "front", tool: null },
			]);
			for (const index of ["idx_activity_run_rev", "idx_activity_run_at", "idx_activity_open"]) assert.ok(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?").get(index), index);
			assert.ok(!db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'run_activity_v9'").get());
		} finally {
			db.close();
		}
	} finally {
		t.cleanup();
	}
});
