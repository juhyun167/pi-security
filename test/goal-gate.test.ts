// What prove_goal refuses whatever the planner judges: unfinished intents, open leads, and an
// exhaustive goal ("find every instance") that no closing sweep stands behind.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Db } from "../src/core/db.ts";
import { renderOverviewText, runOverview } from "../src/core/overview.ts";
import type { LeadRef } from "../src/core/refs.ts";
import { dismissLead } from "../src/core/rounds.ts";
import {
	addIntents,
	claimNextQueued,
	completeIntent,
	createRun,
	defineRun,
	finalizeIntent,
	getNodeRow,
	goalProgress,
	type LeadInput,
	proveGoal,
	queueIntents,
	recordFacts,
	reportFinding,
	setFindingState,
	setRunStatus,
} from "../src/core/store.ts";
import { activeRun, confirm, tempDb } from "./helpers.ts";

const finding = (title: string) => ({
	title,
	severity: "high" as const,
	category: "database-injection",
	description: "d",
	impact: "i",
	evidence: "e",
	verification: { status: "likely" as const, method: "source_review" as const, summary: "traced" },
	remediation: "Use parameters.",
});

/** A running intent. goals: the goals it serves; none links it to no goal. */
function start(db: Db, runId: number, title: string, goals: number[] = [], parents: number[] = [], follows: LeadRef[] = []): number {
	const { ids } = addIntents(db, runId, [{ title, objective: "o", done_when: "recorded", method: "source_review", goal_ids: goals, parent_ids: parents, follows }]);
	queueIntents(db, runId, ids);
	return claimNextQueued(db, runId)!.id;
}

function end(db: Db, intentId: number, leads: LeadInput[] = []): void {
	completeIntent(db, intentId, { outcome: "done", summary: "s", leads });
	finalizeIntent(db, intentId, "done", {}, "system", "ok");
}

/** A run with one goal and no intent yet. */
function run(db: Db, cwd: string, completion?: "any" | "exhaustive") {
	const r = createRun(db, { request: "Find every SQL injection in the order service", sessionId: "s1" });
	confirm(db, r.id);
	const { goal_ids } = defineRun(db, r.id, {
		scope: { targets: [{ kind: "repository", locator: cwd }], modes: ["source_review"] },
		goals: [{ text: "Every SQL injection in the order service", success_criteria: "each query built from request input is reviewed", ...(completion ? { completion } : {}) }],
	});
	return { runId: r.id, goal: goal_ids[0]! };
}

test("a goal is not proved while intents that serve it are unfinished", () => {
	const t = tempDb();
	try {
		const { run: r, goalIds, intentId } = activeRun(t.db, t.dir);
		const fact = recordFacts(t.db, intentId, [{ title: "Org handlers check the tenant", evidence: "org.js:10", confidence: "observed" }]).ids[0]!;
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /goal #1 cannot be proved yet: intent #1 \(running\) still works toward it/);
		// The intent serves goal 1 only: goal 2 is not held back.
		assert.deepEqual(goalProgress(t.db, r.id, goalIds[1]!).pending, []);
		end(t.db, intentId);
		// An intent linked to no goal counts for every goal, created or queued as much as running.
		const { ids } = addIntents(t.db, r.id, [{ title: "Look at the export job", objective: "o", done_when: "d", method: "source_review" }]);
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /intent #2 \(open\) still works toward it/);
		assert.throws(() => proveGoal(t.db, r.id, goalIds[1]!, [fact], "r"), /goal #2 cannot be proved yet: intent #2 \(open\)/);
		finalizeIntent(t.db, ids[0]!, "cancelled", {}, "planner", "not needed");
		assert.equal(proveGoal(t.db, r.id, goalIds[0]!, [fact], "r").open_goals, 1);
	} finally {
		t.cleanup();
	}
});

test("a goal is not proved while leads of its intents are neither followed up nor dismissed", () => {
	const t = tempDb();
	try {
		const { run: r, goalIds, intentId } = activeRun(t.db, t.dir);
		const fact = recordFacts(t.db, intentId, [{ title: "Org handlers check the tenant", evidence: "org.js:10", confidence: "observed" }]).ids[0]!;
		end(t.db, intentId, [
			{ title: "The export endpoint builds the same query", evidence: "export.js:10" },
			{ title: "The audit endpoint has no check", evidence: "audit.js:4" },
		]);
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /leads of its intents are neither followed up nor dismissed \(intent #1 L1, intent #1 L2\).*dismiss_lead/);
		assert.match(renderOverviewText(t.db, r.id), /goal #1 \[open\] Authorization on tenant endpoints \| success criteria: each endpoint reviewed \| intents in progress 0 · open leads 2 · findings 0/);
		dismissLead(t.db, r.id, intentId, 1, "the export endpoint is out of scope");
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /\(intent #1 L2\)/);
		// An intent that builds on the source intent without naming the lead does not answer it.
		end(t.db, start(t.db, r.id, "Review the import job", [goalIds[0]!], [intentId]));
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /\(intent #1 L2\)\. Follow each up with an intent that names it in leads/);
		// One that names it does; the goal then waits for that intent.
		const follow = start(t.db, r.id, "Check the audit endpoint", [goalIds[0]!], [], [{ intent: intentId, lead: 2 }]);
		assert.throws(() => proveGoal(t.db, r.id, goalIds[0]!, [fact], "r"), /intent #3 \(running\) still works toward it/);
		end(t.db, follow);
		assert.equal(proveGoal(t.db, r.id, goalIds[0]!, [fact], "r").open_goals, 1);
		assert.doesNotMatch(renderOverviewText(t.db, r.id), /goal #1 \[met\].*intents in progress/);
	} finally {
		t.cleanup();
	}
});

test("an exhaustive goal with findings is proved only on a fact of a closing sweep", () => {
	const t = tempDb();
	try {
		const { runId, goal } = run(t.db, t.dir, "exhaustive");
		assert.equal(getNodeRow(t.db, goal)!.body.completion, "exhaustive");
		const first = start(t.db, runId, "Review the order search query", [goal]);
		const surveyed = recordFacts(t.db, first, [{ title: "The order service builds 12 queries from request input", evidence: "grep", confidence: "observed" }]).ids[0]!;
		const f1 = reportFinding(t.db, first, finding("Order search concatenates the sort column")).id;
		end(t.db, first);
		// One finding shows that an instance exists, not that it is the only one.
		assert.throws(() => proveGoal(t.db, runId, goal, [f1], "found one"), /goal #1 is exhaustive.*1 finding\(s\) do not show that no more remain.*latest finding \(finding #1\).*Dispatch an intent/);
		assert.throws(() => proveGoal(t.db, runId, goal, [f1, surveyed], "found one"), /Dispatch an intent/, "a fact of the intent that found it is no closing sweep");
		assert.match(renderOverviewText(t.db, runId), /goal #1 \[open, exhaustive\] .* findings 1 · closing sweeps since the latest finding 0/);

		// A sweep that finds another instance calls for one more sweep.
		const second = start(t.db, runId, "Search the remaining queries for injections", [goal]);
		const f2 = reportFinding(t.db, second, finding("Invoice filter concatenates the status")).id;
		const partial = recordFacts(t.db, second, [{ title: "The other ten queries use parameters", evidence: "grep", confidence: "observed" }]).ids[0]!;
		end(t.db, second);
		assert.throws(() => proveGoal(t.db, runId, goal, [f1, f2, partial], "two"), /latest finding \(finding #2\).*Dispatch an intent/);

		// A sweep that ends without a finding closes the goal, when a fact of it is cited.
		const third = start(t.db, runId, "Search stored procedures and raw queries for further injections", [goal]);
		const none = recordFacts(t.db, third, [{ title: "No further query is built from request input", evidence: "grep -rn 'query(' src: 12 call sites, all listed", confidence: "observed" }]).ids[0]!;
		assert.throws(() => proveGoal(t.db, runId, goal, [f1, f2, none], "all"), /intent #3 \(running\) still works toward it/);
		end(t.db, third);
		assert.deepEqual(goalProgress(t.db, runId, goal).sweeps.map((i) => i.id), [third]);
		assert.throws(() => proveGoal(t.db, runId, goal, [f1, f2], "all"), /intent #3 qualifies: cite a fact it recorded/);
		assert.throws(() => proveGoal(t.db, runId, goal, [f1, f2, partial], "all"), /intent #3 qualifies/);
		assert.equal(proveGoal(t.db, runId, goal, [f1, f2, none], "two instances, and a sweep of every call site found no more").open_goals, 0);
	} finally {
		t.cleanup();
	}
});

test("an exhaustive goal without findings needs no sweep, and a dismissed finding does not count", () => {
	const t = tempDb();
	try {
		const { runId, goal } = run(t.db, t.dir, "exhaustive");
		const only = start(t.db, runId, "Review every query", [goal]);
		const wrong = reportFinding(t.db, only, finding("Order search concatenates the sort column")).id;
		const clean = recordFacts(t.db, only, [{ title: "Every query uses parameters", evidence: "grep", confidence: "observed" }]).ids[0]!;
		end(t.db, only);
		assert.throws(() => proveGoal(t.db, runId, goal, [clean], "clean"), /goal #1 is exhaustive/);
		setFindingState(t.db, runId, wrong, { state: "dismissed", reason: "the column comes from an allow list" });
		assert.equal(proveGoal(t.db, runId, goal, [clean], "every query reviewed, none injectable").open_goals, 0);
	} finally {
		t.cleanup();
	}
});

test("a goal's completion is any unless define_run says exhaustive", () => {
	const t = tempDb();
	try {
		const { runId, goal } = run(t.db, t.dir);
		assert.equal(getNodeRow(t.db, goal)!.body.completion, "any");
		assert.equal(runOverview(t.db, runId, t.dir).goals[0].completion, "any");
		const first = start(t.db, runId, "Review the order search query", [goal]);
		const f1 = reportFinding(t.db, first, finding("Order search concatenates the sort column")).id;
		end(t.db, first);
		assert.equal(proveGoal(t.db, runId, goal, [f1], "found").open_goals, 0);

		setRunStatus(t.db, runId, "completed", "system", "all goals resolved");
		const other = createRun(t.db, { request: "r", sessionId: "s2" });
		confirm(t.db, other.id);
		assert.throws(
			() => defineRun(t.db, other.id, { scope: { targets: [{ kind: "repository", locator: t.dir }], modes: ["source_review"] }, goals: [{ text: "g", success_criteria: "c", completion: "all" as never }] }),
			/goals\[\]\.completion must be one of any, exhaustive/,
		);
	} finally {
		t.cleanup();
	}
});
