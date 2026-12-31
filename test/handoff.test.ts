// What must not be lost between workers: the leads one returns, the records the next one builds on, and
// the difference between a finding that was shown to work and one that was only read in the code.
import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { remindAfterCompaction } from "../src/child/worker-ext.ts";
import { savedArtifacts } from "../src/core/artifacts.ts";
import type { Db } from "../src/core/db.ts";
import { getAssignment, renderWakeChanges, UPSTREAM_CHARS } from "../src/core/overview.ts";
import { parseLeadRef } from "../src/core/refs.ts";
import { renderReport } from "../src/core/report.ts";
import { dismissLead, MAX_LEAD_LINES, openLeads, renderOpenLeads } from "../src/core/rounds.ts";
import {
	addIntents,
	claimNextQueued,
	completeIntent,
	createRun,
	defineRun,
	finalizeIntent,
	getNodeRow,
	type IntentInput,
	type LeadInput,
	leadsOf,
	markIntentResumed,
	queueIntents,
	requireResumable,
	setRunStatus,
} from "../src/core/store.ts";
import { invokeTool, PLANNER_TOOLS, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { WORKER_COMPACTED } from "../src/prompts.ts";
import { activeRun, confirm, tempDb } from "./helpers.ts";

const lead = (title: string, extra: Partial<LeadInput> = {}): LeadInput => ({ title, evidence: `src/${title.replace(/\W+/g, "-")}.ts:1`, ...extra });
const intent = (title: string, extra: Partial<IntentInput> = {}): IntentInput => ({ title, objective: `Settle: ${title}`, done_when: "recorded", method: "source_review", ...extra });

function start(db: Db, runId: number, it: IntentInput): number {
	const { ids } = addIntents(db, runId, [it]);
	queueIntents(db, runId, ids);
	return claimNextQueued(db, runId)!.id;
}

function end(db: Db, id: number, outcome: "done" | "blocked" | "exhausted" = "done", leads: LeadInput[] = [], summary = "s"): void {
	completeIntent(db, id, { outcome, summary, leads });
	finalizeIntent(db, id, outcome, {}, "system", "ok");
}

/** The numbers of the open leads of the run, as [intent number, lead number]. */
const open = (db: Db, runId: number) => openLeads(db, runId).map((l) => [l.intent.seq, l.index]);

/** Call a tool as the planner or the worker does, and read the reply. */
function call(ctx: ToolContext, name: string, args: unknown): { isError: boolean; text: string; json: any } {
	const def = (ctx.role === "planner" ? PLANNER_TOOLS : WORKER_TOOLS).find((t) => t.name === name)!;
	const r = invokeTool(def, ctx, args);
	let json: unknown;
	try {
		json = JSON.parse(r.text);
	} catch {
		// an error in words
	}
	return { ...r, json };
}

// ── leads ───────────────────────────────────────────────────────

test("a lead is named as the planner is shown it, and in the words a model may use for it", () => {
	for (const s of ["intent #2 L1", "#2 L1", "intent 2 L1", "Intent #2, lead 1", "intent #2 lead #1", "L1 of intent #2", "lead 1 from intent #2"]) {
		const p = parseLeadRef(s);
		assert.equal(p?.lead, 1, s);
		assert.match(p!.intent, /^(?:intent )?#?2$/i, s);
	}
	assert.deepEqual(parseLeadRef("intent #2 L12 (run #3)"), { intent: "intent #2 (run #3)", lead: 12 });
	for (const s of ["L1", "intent #2", "intent #2 L0", "", 2, null]) assert.equal(parseLeadRef(s), undefined, String(s));
});

test("following up one lead leaves the others of the same intent open, and the planner is told so at once", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", [1, 2, 3, 4, 5].map((n) => lead(`Weakness ${n}`)));
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const added = call(planner, "add_intents", { intents: [{ ...intent("Check weakness 2"), target_use: "none", leads: ["intent #1 L2"] }] });
		assert.equal(added.isError, false, added.text);
		assert.deepEqual(added.json.leads_still_open, ["intent #1 L1", "intent #1 L3", "intent #1 L4", "intent #1 L5"]);
		assert.match(added.json.leads_note, /until an intent names them or dismiss_lead closes them/);
		assert.deepEqual(open(t.db, run.id), [[1, 1], [1, 3], [1, 4], [1, 5]]);

		// The source intent is a parent without being named as one, so its artifacts and summary come along.
		const node = call(planner, "get_node", { id: "intent #2" });
		assert.match(node.text, /"follows": \[\s*"intent #1 L2"\s*\]/);
		assert.match(node.text, /derived_from[\s\S]*intent #1/);

		// The others leave one by one: followed up together, or dismissed.
		addIntents(t.db, run.id, [intent("Check weaknesses 1 and 3", { follows: [{ intent: intentId, lead: 1 }, { intent: intentId, lead: 3 }] })]);
		dismissLead(t.db, run.id, intentId, 4, "covered by the review of weakness 3");
		assert.deepEqual(open(t.db, run.id), [[1, 5]]);
	} finally {
		t.cleanup();
	}
});

test("a lead that does not exist, or that belongs to another run, is refused with the reason", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", [lead("Weakness 1")]);
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const add = (leads: unknown[]) => call(planner, "add_intents", { intents: [{ ...intent("Follow up"), target_use: "none", leads }] });
		assert.match(add(["intent #1 L2"]).text, /intents\[0\]\.leads: intent #1 has no lead L2 \(it has 1\)/);
		assert.match(add(["intent #1"]).text, /intents\[0\]\.leads\[0\]: "intent #1" is not a lead; write "intent #N L1"/);
		assert.match(add(["intent #9 L1"]).text, /intents\[0\]\.leads\[0\]: there is no intent #9 in run #1/);

		setRunStatus(t.db, run.id, "completed", "system", "next run");
		const second = createRun(t.db, { request: "again", sessionId: "s2" });
		confirm(t.db, second.id);
		defineRun(t.db, second.id, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c" }] });
		assert.match(add([`intent #1 L1 (run #${run.id})`]).text, /belongs to run #1, and leads of another run are not followed up from here\. Put the intent in parent_ids/);
	} finally {
		t.cleanup();
	}
});

test("a lead is open again when the intent that followed it up was cancelled or failed", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", [lead("Weakness 1")]);
		for (const state of ["cancelled", "failed"] as const) {
			const follow = start(t.db, run.id, intent(`Check it (${state})`, { follows: [{ intent: intentId, lead: 1 }] }));
			assert.deepEqual(open(t.db, run.id), [], "in work");
			finalizeIntent(t.db, follow, state, {}, "system", "ended");
			assert.deepEqual(open(t.db, run.id), [[1, 1]], state);
		}
		end(t.db, start(t.db, run.id, intent("Check it again", { follows: [{ intent: intentId, lead: 1 }] })));
		assert.deepEqual(open(t.db, run.id), []);
	} finally {
		t.cleanup();
	}
});

test("runs recorded before leads were named keep their old reading: a derived intent answers for all of them", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", [lead("Weakness 1"), lead("Weakness 2")]);
		const { ids } = addIntents(t.db, run.id, [intent("Check weakness 1", { parent_ids: [intentId] })]);
		assert.deepEqual(open(t.db, run.id), [[1, 1], [1, 2]]);
		t.db.prepare("UPDATE nodes SET body = json_remove(body, '$.follows') WHERE id = ?").run(ids[0]!);
		assert.deepEqual(open(t.db, run.id), []);
	} finally {
		t.cleanup();
	}
});

test("a round message shows thirty leads with their text and names the rest, so none is out of sight", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", Array.from({ length: 28 }, (_, n) => lead(`Weakness ${n + 1}`)));
		end(t.db, start(t.db, run.id, intent("Map the importer")), "done", Array.from({ length: 5 }, (_, n) => lead(`Import path ${n + 1}`)));
		const lines = renderOpenLeads(t.db, run.id).split("\n");
		assert.equal(lines.length, MAX_LEAD_LINES + 1);
		assert.match(lines[0]!, /^- intent #1 L1: Weakness 1 · evidence: src\//);
		assert.equal(lines.at(-1), "- 3 more: intent #2 L3, L4, L5 (get_worker_report shows the leads of an intent)");
	} finally {
		t.cleanup();
	}
});

test("the report tells leads nobody followed up from those a round decided against", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "done", [lead("Export check"), lead("Import check"), lead("Old login page")]);
		addIntents(t.db, run.id, [intent("Check the export", { follows: [{ intent: intentId, lead: 1 }] })]);
		dismissLead(t.db, run.id, intentId, 3, "removed from the product");
		setRunStatus(t.db, run.id, "completed", "system", "ended");
		const en = renderReport(t.db, run.id, { runDir: t.dir, language: "en" });
		assert.match(en, /Lead from intent #1 not followed up: Import check/);
		assert.doesNotMatch(en, /not followed up: (?:Export check|Old login page)/);
		assert.match(en, /\*\*Leads not pursued, with the reason:\*\*\s+- Intent #1: Old login page \([^)]*\) · removed from the product/);
		assert.match(renderReport(t.db, run.id, { runDir: t.dir, language: "ko" }), /\*\*추적하지 않기로 한 단서와 그 이유:\*\*/);
	} finally {
		t.cleanup();
	}
});

// ── resuming ────────────────────────────────────────────────────

test("a blocked intent can be resumed, and the leads it had returned keep their numbers", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		t.db.prepare("UPDATE nodes SET body = json_set(body, '$.subagent', json('{\"runId\":\"r1\"}')) WHERE id = ?").run(intentId);
		end(t.db, intentId, "blocked", [lead("Weakness 1"), lead("Weakness 2")], "May I restart the VM?");
		dismissLead(t.db, run.id, intentId, 1, "out of scope");
		assert.equal(requireResumable(t.db, run.id, intentId).subagentRunId, "r1");

		markIntentResumed(t.db, intentId, { runId: "r2" }, "Yes");
		assert.deepEqual(open(t.db, run.id), [[1, 2]], "still open while the worker goes on");
		const follow = start(t.db, run.id, intent("Check weakness 2", { follows: [{ intent: intentId, lead: 2 }] }));
		assert.deepEqual(open(t.db, run.id), []);

		// It repeats one lead in other spacing and adds a new one.
		end(t.db, intentId, "done", [lead("weakness  2"), lead("Weakness 3")]);
		const leads = leadsOf(getNodeRow(t.db, intentId)!);
		assert.deepEqual(leads.map((l) => [l.title, !!l.disposition]), [["Weakness 1", true], ["Weakness 2", false], ["Weakness 3", false]]);
		assert.deepEqual(open(t.db, run.id), [[1, 3]]);
		end(t.db, follow);
		assert.throws(() => requireResumable(t.db, run.id, intentId), /intent #1 is done; only blocked, exhausted, or failed intents can be resumed/);
	} finally {
		t.cleanup();
	}
});

// ── what the next worker is given ───────────────────────────────

test("a worker is given the leads it follows up, and the records it builds on in full", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const worker: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId, artifactDir: join(t.dir, "runs", "1", "intents", "1") };
		const detail = `${"The handler reads the length from the packet header. ".repeat(60)}END OF DETAIL`;
		const evidence = `${"driver.sys@0x14003A2C0 mov r8d, [rcx+10h]; ".repeat(20)}END OF EVIDENCE`;
		assert.ok(detail.length > 3_000 && evidence.length > 800);
		const fact = call(worker, "record_facts", { facts: [{ title: "The length is not checked", detail, evidence, confidence: "observed" }] });
		assert.equal(fact.isError, false, fact.text);
		end(t.db, intentId, "done", [lead("Overflow in the copy", { rationale: "The copy uses the unchecked length." }), lead("Double free")], `Mapped the driver. ${"x".repeat(700)} END OF SUMMARY`);

		const factId = (t.db.prepare("SELECT id FROM nodes WHERE kind = 'fact'").get() as { id: number }).id;
		const next = start(t.db, run.id, intent("Prove the overflow", { parent_ids: [factId], follows: [{ intent: intentId, lead: 1 }] }));
		const a = getAssignment(t.db, next, t.dir);
		assert.deepEqual(a.follow_up_on, [{ lead: "intent #1 L1", title: "Overflow in the copy", evidence: "src/Overflow-in-the-copy.ts:1", rationale: "The copy uses the unchecked length." }]);
		const up = Object.fromEntries((a.upstream as any[]).map((u) => [u.record, u]));
		assert.equal(up["fact #1"].detail, detail);
		assert.equal(up["fact #1"].evidence, evidence);
		assert.match(up["intent #1"].detail, /^Mapped the driver\..*END OF SUMMARY$/, "an upstream intent says what its worker concluded");
		assert.ok((a.upstream as any[]).every((u) => !u.cut));
		assert.equal(getAssignment(t.db, intentId, t.dir).follow_up_on, undefined, "an intent that follows no lead says nothing about it");
	} finally {
		t.cleanup();
	}
});

test("upstream records that are too long together are cut, say so, and can be read in full", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const worker: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId, artifactDir: t.dir };
		const long = `${"a".repeat(19_990)}END OF IT`;
		call(worker, "record_facts", { facts: [{ title: "Long", detail: long, evidence: "e1", confidence: "observed" }, { title: "Short", detail: "short detail", evidence: "e2", confidence: "observed" }] });
		const facts = (t.db.prepare("SELECT id FROM nodes WHERE kind = 'fact' ORDER BY id").all() as Array<{ id: number }>).map((r) => r.id);
		const next = start(t.db, run.id, intent("Build on both", { parent_ids: facts }));
		const [first, second] = getAssignment(t.db, next, t.dir).upstream as any[];
		assert.deepEqual([second.detail, second.evidence, second.cut], ["short detail", "e2", undefined], "the short one stays whole");
		assert.ok(first.detail.length <= UPSTREAM_CHARS && first.detail.length > UPSTREAM_CHARS - 200, String(first.detail.length));
		assert.match(first.cut, new RegExp(`^Cut: ${first.detail.length} of ${long.length} characters of detail are shown\\. get_node\\("fact #1"\\) reads the whole record\\.$`));
		const whole = call({ ...worker, intentId: next }, "get_node", { id: "fact #1" });
		assert.ok(whole.text.includes("END OF IT"), "the worker has get_node");

		// However many there are, the assignment stays under what a tool result may hold.
		const many = call(worker, "record_facts", { facts: Array.from({ length: 40 }, (_, n) => ({ title: `Fact ${n}`, detail: `${n} ${"b".repeat(5_000)}`, evidence: "e", confidence: "observed" })) });
		assert.equal(many.isError, false, many.text);
		const all = (t.db.prepare("SELECT id FROM nodes WHERE kind = 'fact' ORDER BY id").all() as Array<{ id: number }>).map((r) => r.id);
		const wide = start(t.db, run.id, intent("Build on all", { parent_ids: all }));
		assert.ok(JSON.stringify(getAssignment(t.db, wide, t.dir), null, 1).length < 40_000);
	} finally {
		t.cleanup();
	}
});

// ── the proof of concept behind "confirmed" ─────────────────────

/** A run whose target may be tested, with one running intent and its artifact directory. */
function testableRun(t: { db: Db; dir: string }, modes = ["source_review", "behavioral_test"]) {
	const run = createRun(t.db, { request: "Test the service", sessionId: "s1" });
	confirm(t.db, run.id);
	defineRun(t.db, run.id, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: modes as never }, goals: [{ text: "g", success_criteria: "c" }] });
	const worker = (title: string): { ctx: ToolContext; id: number; dir: string } => {
		const id = start(t.db, run.id, intent(title, { method: "behavioral_test" }));
		const dir = join(t.dir, "runs", String(run.id), "intents", String(getNodeRow(t.db, id)!.seq));
		mkdirSync(dir, { recursive: true });
		return { ctx: { db: t.db, role: "worker", cwd: t.dir, intentId: id, artifactDir: dir }, id, dir };
	};
	return { run, worker };
}

const report = (over: Record<string, unknown> = {}, verification: Record<string, unknown> = {}) => ({
	title: "Command injection in ping",
	severity: "high",
	category: "command-injection",
	description: "The host parameter reaches a shell.",
	impact: "Code runs as the service.",
	evidence: "uid=0(root)",
	verification: { status: "confirmed", method: "behavioral_observation", summary: "Ran twice.", ...verification },
	remediation: "Pass the arguments as a list.",
	...over,
});

const statusOf = (db: Db, seq: number) =>
	(db.prepare("SELECT a.verification_status s FROM finding_attrs a JOIN nodes n ON n.id = a.node_id WHERE n.seq = ?").get(seq) as { s: string }).s;

test("a finding of a testable run is confirmed only with a saved proof of concept; without it, it is kept as likely and says why", () => {
	const t = tempDb();
	try {
		const { worker } = testableRun(t);
		const w = worker("Test ping");
		const none = call(w.ctx, "report_finding", report());
		assert.equal(none.isError, false, "never refused: the finding would be lost");
		assert.equal(statusOf(t.db, none.json.id), "likely");
		assert.match(none.json.warnings.join("\n"), /^Recorded as likely, not confirmed: .*artifact_paths names no file saved in your artifact directory\. To confirm it, save the proof of concept.*confirms \[1\]/m);

		// Named but not there, or empty.
		writeFileSync(join(w.dir, "empty.py"), "");
		for (const path of ["poc.py", "empty.py", join(t.dir, "elsewhere.py")]) {
			const r = call(w.ctx, "report_finding", report({ title: `Named only: ${path}`, artifact_paths: [path] }));
			assert.equal(statusOf(t.db, r.json.id), "likely", path);
		}

		// Read in the code, not run, though a file is there.
		writeFileSync(join(w.dir, "poc.py"), "print('uid=0')\n");
		const read = call(w.ctx, "report_finding", report({ title: "Traced only", artifact_paths: ["poc.py"] }, { method: "source_review" }));
		assert.equal(statusOf(t.db, read.json.id), "likely");
		assert.match(read.json.warnings.join("\n"), /verification\.method is source_review, not behavioral_observation/);

		const good = call(w.ctx, "report_finding", report({ title: "Shown to work", artifact_paths: [join(w.dir, "poc.py")] }));
		assert.equal(statusOf(t.db, good.json.id), "confirmed");
		assert.doesNotMatch((good.json.warnings ?? []).join("\n"), /Recorded as likely/);
	} finally {
		t.cleanup();
	}
});

test("a likely finding is confirmed once the proof of concept is saved, by its own worker or another", () => {
	const t = tempDb();
	try {
		const { run, worker } = testableRun(t);
		const w = worker("Test ping");
		const id = call(w.ctx, "report_finding", report()).json.id as number;
		const confirms = (ctx: ToolContext, artifact_paths: string[]) =>
			call(ctx, "record_facts", { facts: [{ title: "The injection runs a command", evidence: "uid=0(root)", confidence: "observed", confirms: [id], artifact_paths }] });

		const thin = confirms(w.ctx, []);
		assert.equal(thin.isError, false, thin.text);
		assert.match(thin.text, /finding #1 stays likely: this run's target can be tested, and artifact_paths of your fact names no saved proof of concept/);
		assert.equal(statusOf(t.db, id), "likely");
		end(t.db, w.id);
		assert.match(renderWakeChanges(t.db, [w.id], []), /fact #1 supports finding #1 but lists no saved proof of concept, so the finding stays likely\./);

		// The planner cannot raise it past the missing proof either.
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const raise = () => call(planner, "judge_record", { node_id: "finding #1", decision: "amended", verification_status: "confirmed", reason: "looks right", evidence_ids: ["fact #1"] });
		const refused = raise();
		assert.equal(refused.isError, true, refused.text);
		assert.match(refused.text, /finding #1 cannot be amended to confirmed: this run's target can be tested, so that takes a proof of concept that ran/);

		const other = worker("Verify the ping finding");
		writeFileSync(join(other.dir, "verify.sh"), "curl 'http://localhost:8080/ping?host=;id'\n");
		const shown = confirms(other.ctx, ["verify.sh"]);
		assert.match(shown.text, /finding #1 is now confirmed/);
		assert.equal(statusOf(t.db, id), "confirmed");
		assert.equal(run.id, 1);
	} finally {
		t.cleanup();
	}
});

test("a run that only reads code still confirms by a full trace, without a file", () => {
	const t = tempDb();
	try {
		const { worker } = testableRun(t, ["source_review"]);
		const w = worker("Trace ping");
		const r = call(w.ctx, "report_finding", report({}, { method: "source_review" }));
		assert.equal(statusOf(t.db, r.json.id), "confirmed");
		assert.doesNotMatch((r.json.warnings ?? []).join("\n"), /likely/);
	} finally {
		t.cleanup();
	}
});

test("a proof of concept counts where workers save it: any intent of the run, a directory with a file, a path as Git Bash writes it", () => {
	const t = tempDb();
	try {
		const own = join(t.dir, "runs", "1", "intents", "2");
		const other = join(t.dir, "runs", "1", "intents", "1");
		mkdirSync(join(own, "poc"), { recursive: true });
		mkdirSync(join(own, "nothing"), { recursive: true });
		mkdirSync(other, { recursive: true });
		writeFileSync(join(own, "poc", "run.py"), "x");
		writeFileSync(join(other, "exploit.c"), "x");
		writeFileSync(join(t.dir, "target.c"), "x");
		const at = { artifactDir: own, cwd: t.dir };
		assert.deepEqual(savedArtifacts(["poc/run.py", "`poc/run.py`", "poc"], at), ["2/poc/run.py", "2/poc"]);
		assert.deepEqual(savedArtifacts([join(other, "exploit.c"), "../1/exploit.c", "runs/1/intents/1/exploit.c"], at), ["1/exploit.c"]);
		assert.deepEqual(savedArtifacts(["nothing", "missing.py", "target.c", join(t.dir, "target.c"), "", ".."], at), [], "the target's own files are no proof");
		assert.deepEqual(savedArtifacts(undefined, at), []);
		assert.deepEqual(savedArtifacts(["poc/run.py"], { cwd: t.dir }), [], "no artifact directory, nothing saved");
		if (process.platform === "win32") {
			const bash = `/${own[0]!.toLowerCase()}${own.slice(2).replace(/\\/g, "/")}/poc/run.py`;
			assert.deepEqual(savedArtifacts([bash], at), ["2/poc/run.py"]);
		}
	} finally {
		t.cleanup();
	}
});

// ── long workers ────────────────────────────────────────────────

test("after its conversation is compacted a worker is told to read its assignment again, unless it has finished", () => {
	const handlers: Array<() => void> = [];
	const sent: Array<[string, unknown]> = [];
	let finished = false;
	const pi = { on: (name: string, fn: () => void) => void (name === "session_compact" && handlers.push(fn)), sendUserMessage: (text: string, options: unknown) => void sent.push([text, options]) };
	remindAfterCompaction(pi as never, () => finished);
	assert.equal(handlers.length, 1);
	handlers[0]!();
	handlers[0]!();
	assert.deepEqual(sent, [[WORKER_COMPACTED, { deliverAs: "steer" }], [WORKER_COMPACTED, { deliverAs: "steer" }]], "each time");
	assert.match(WORKER_COMPACTED, /Call get_assignment again/);
	finished = true;
	handlers[0]!();
	assert.equal(sent.length, 2);
});
