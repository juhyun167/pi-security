// Continuing an ended run in the record (docs/DESIGN.md §32): reopening, what define_run adds, going
// back before the user confirmed, the time not counted, and what the report and the planner read.
import assert from "node:assert/strict";
import { test } from "node:test";
import { renderOverviewText, runOverview } from "../src/core/overview.ts";
import { renderReport } from "../src/core/report.ts";
import {
	abandonGoal,
	cancelContinuation,
	continueRun,
	createRun,
	defineRun,
	finalizeIntent,
	getLiveRun,
	getRun,
	latestEndedRun,
	listContinuations,
	listGoals,
	listPlan,
	pendingContinuation,
	setRunStatus,
	workingMs,
} from "../src/core/store.ts";
import { footerText } from "../src/ui/footer.ts";
import { SecurityPanel } from "../src/ui/panel.ts";
import { activeRun, confirm, tempDb } from "./helpers.ts";

/** An active run whose goals are resolved and whose intent is done, ended as completed an hour ago. */
function completedRun(db: ReturnType<typeof tempDb>["db"], dir: string) {
	const { run, goalIds, intentId } = activeRun(db, dir);
	finalizeIntent(db, intentId, "done", { outcome: { outcome: "done", summary: "s" } }, "system", "done");
	for (const g of goalIds) abandonGoal(db, run.id, g, "test");
	setRunStatus(db, run.id, "completed", "system", "all goals resolved");
	const hourAgo = new Date(Date.now() - 3_600_000).toISOString();
	db.prepare("UPDATE runs SET created_at = ?, ended_at = ? WHERE id = ?").run(new Date(Date.now() - 7_200_000).toISOString(), hourAgo, run.id);
	return { run: getRun(db, run.id)!, goalIds };
}

const scope = (dir: string) => ({ targets: [{ kind: "repository", locator: dir }], modes: ["source_review"] });

test("a completed run reopens with an instruction, keeps its goals, and only adds what the user confirmed", () => {
	const t = tempDb();
	try {
		const { run, goalIds } = completedRun(t.db, t.dir);
		const worked = workingMs(run);
		assert.throws(() => continueRun(t.db, run.id, { message: " " }), /is completed: tell what to do next/);
		const { status, continuation } = continueRun(t.db, run.id, { message: "Also check the admin API", sessionId: "s2" });
		assert.equal(status, "scoping");
		const reopened = getRun(t.db, run.id)!;
		assert.equal(getLiveRun(t.db)?.id, run.id);
		assert.equal(reopened.ended_at, null);
		assert.equal(reopened.pi_session_id, "s2");
		assert.equal(reopened.pending_confirmation, null, "the earlier confirmation does not count");
		assert.ok(continuation.gap_ms >= 3_590_000, "the hour it stood ended");
		assert.ok(Math.abs(workingMs(reopened) - worked) < 2000, "the time it stood ended is not counted");
		assert.equal(pendingContinuation(t.db, run.id)?.id, continuation.id);
		assert.throws(() => continueRun(t.db, run.id, { message: "again" }), /is still scoping/);

		// The planner reads the instruction and that it waits for define_run.
		const o = runOverview(t.db, run.id);
		assert.deepEqual(
			{ message: o.continuation.message, previous: o.continuation.previous_status, waiting: o.continuation.awaiting_define_run },
			{ message: "Also check the admin API", previous: "completed", waiting: true },
		);
		assert.match(renderOverviewText(t.db, run.id), /^Continued by the user \(1x; last from completed\): Also check the admin API$/m);

		assert.throws(() => defineRun(t.db, run.id, { goals: [{ text: "Admin API authorization", success_criteria: "each admin endpoint reviewed" }] }), /requires the user's confirmation/);
		confirm(t.db, run.id);
		assert.throws(() => defineRun(t.db, run.id, { goals: [] }), /every goal of this run is resolved: add at least one goal/);
		const plan = listPlan(t.db, run.id).length;
		const { goal_ids } = defineRun(t.db, run.id, { goals: [{ text: "Admin API authorization", success_criteria: "each admin endpoint reviewed" }], plan_steps: [{ text: "Map admin routes" }] });
		const after = getRun(t.db, run.id)!;
		assert.equal(after.status, "active");
		assert.deepEqual(
			listGoals(t.db, run.id).map((g) => [g.id, g.state]),
			[...goalIds.map((g) => [g, "abandoned"]), [goal_ids[0], "open"]],
			"the earlier goals stay as they were",
		);
		assert.equal(listPlan(t.db, run.id).length, plan + 1, "plan steps are added");
		assert.equal(listPlan(t.db, run.id).at(-1)!.text, "Map admin routes");
		assert.equal(pendingContinuation(t.db, run.id), undefined);
		assert.deepEqual(listContinuations(t.db, run.id)[0]!.goal_ids, goal_ids);

		// It ends as any run does; the report tells when and how it was continued.
		abandonGoal(t.db, run.id, goal_ids[0]!, "test");
		setRunStatus(t.db, run.id, "completed", "system", "all goals resolved");
		const report = renderReport(t.db, run.id, { runDir: t.dir });
		assert.match(report, /### Continuations\n\n\| # \| Continued from \| Instruction \| Goals added \|\n\|---\|---\|---\|---\|\n\| 1 · [^|]+ \| completed \([^)]+\) \| Also check the admin API \| Goal #\d+ \|/);
		assert.match(report, /\| Period \| [^|]+ \((1h 0m|59m|1h 1m)\) \|/, "the period counts the time worked, not the hour in between");
		const events = (t.db.prepare("SELECT summary FROM run_events WHERE run_id = ? AND kind IN ('run_status','scope_defined') ORDER BY id").all(run.id) as Array<{ summary: string }>).map((e) => e.summary);
		assert.deepEqual(events.slice(-3), ["run continued: by the user, with a message", "run continued: 1 goal added", "run completed: all goals resolved"]);
	} finally {
		t.cleanup();
	}
});

test("stopped before the user confirmed, a continued run goes back to how it ended", () => {
	const t = tempDb();
	try {
		const { run } = completedRun(t.db, t.dir);
		continueRun(t.db, run.id, { message: "Also check the admin API" });
		const c = cancelContinuation(t.db, run.id);
		assert.equal(c.previous_status, "completed");
		const back = getRun(t.db, run.id)!;
		assert.deepEqual(
			{ status: back.status, ended_at: back.ended_at, end_reason: back.end_reason, paused_ms: back.paused_ms },
			{ status: run.status, ended_at: run.ended_at, end_reason: run.end_reason, paused_ms: run.paused_ms },
		);
		assert.equal(getLiveRun(t.db), undefined);
		assert.deepEqual(listContinuations(t.db, run.id), [], "a cancelled continuation is not shown");
		assert.equal(listContinuations(t.db, run.id, { cancelled: true }).length, 1);
		assert.throws(() => cancelContinuation(t.db, run.id), /no continuation waiting/);
		assert.doesNotMatch(renderReport(t.db, run.id, { runDir: t.dir }), /Continuations/);
	} finally {
		t.cleanup();
	}
});

test("a stopped run continues without a message toward its open goals; one stopped before scoping is scoped again", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		setRunStatus(t.db, run.id, "aborted", "user", "stopped by user");
		assert.equal(latestEndedRun(t.db)?.id, run.id);
		const { status, continuation } = continueRun(t.db, run.id, { message: "" });
		assert.equal(status, "active", "no instruction to confirm");
		assert.ok(continuation.confirmed_at);
		assert.equal(pendingContinuation(t.db, run.id), undefined);
		// With an instruction, open goals are enough: no goal has to be added.
		setRunStatus(t.db, run.id, "aborted", "user", "stopped by user");
		continueRun(t.db, run.id, { message: "Skip the session tokens" });
		confirm(t.db, run.id);
		assert.deepEqual(defineRun(t.db, run.id, { goals: [] }).goal_ids, []);
		assert.equal(getRun(t.db, run.id)!.status, "active");

		setRunStatus(t.db, run.id, "completed", "system", "done");
		const unscoped = createRun(t.db, { request: "Review the billing service" });
		setRunStatus(t.db, unscoped.id, "aborted", "user", "stopped by user");
		assert.equal(continueRun(t.db, unscoped.id, { message: "" }).status, "scoping", "never scoped: scoping starts again");
		assert.equal(pendingContinuation(t.db, unscoped.id)?.run_id, unscoped.id);
		confirm(t.db, unscoped.id);
		defineRun(t.db, unscoped.id, { scope: scope(t.dir), goals: [{ text: "Billing authorization", success_criteria: "c" }] });
		assert.ok(listContinuations(t.db, unscoped.id)[0]!.confirmed_at, "scoping the run confirms its continuation");
	} finally {
		t.cleanup();
	}
});

test("the footer of an ended run says how to continue it while no run is live", () => {
	const t = tempDb();
	try {
		const { run } = completedRun(t.db, t.dir);
		const opts = { phase: "idle" as const, maxWorkers: 2, shortcut: "ctrl+]" };
		assert.doesNotMatch(footerText(t.db, run.id, opts), /continue/);
		assert.match(footerText(t.db, run.id, { ...opts, continueHint: true }), /· \/security-review continue <message> continues$/);
		setRunStatus(t.db, run.id, "aborted", "user", "x");
		assert.match(footerText(t.db, run.id, { ...opts, continueHint: true }), /· \/security-review continue \[message\] continues$/);
	} finally {
		t.cleanup();
	}
});

test("the control panel keeps the run chosen in the Runs tab with the extension and shows how the run was continued", () => {
	const t = tempDb();
	try {
		const { run } = completedRun(t.db, t.dir);
		const later = createRun(t.db, { request: "Review the billing service" });
		setRunStatus(t.db, later.id, "aborted", "user", "stopped by user");
		continueRun(t.db, run.id, { message: "Also check the admin API" });
		let chosen: number | undefined;
		const view = { get: () => chosen, set: (id: number | undefined) => (chosen = id) };
		const theme = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
		const open = (tab: "Overview" | "Runs") =>
			new SecurityPanel({ requestRender: () => {}, terminal: { rows: 60 } } as never, theme as never, () => t.db, () => later.id, "ctrl+]", () => {}, { live: () => false, apply: () => ({}), view }, tab);
		const runs = open("Runs");
		const text = () => runs.render(120).join("\n");
		while (!new RegExp(`› #${run.id}\\s`).test(text())) runs.handleInput("\u001b[B");
		runs.handleInput("\r");
		assert.equal(chosen, run.id, "the choice is the extension's, so it outlives the panel");
		runs.dispose();
		const overview = open("Overview");
		try {
			const out = overview.render(120).join("\n");
			assert.match(out, new RegExp(`Run #${run.id} · scoping`), "a new panel opens on the chosen run");
			assert.match(out, /│ Continued \d{4}-\d\d-\d\d \d\d:\d\d from completed · waiting for your confirmation\s+│\n│ {3}Also check the admin API\s+│/);
		} finally {
			overview.dispose();
		}
	} finally {
		t.cleanup();
	}
});
