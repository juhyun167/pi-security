// target_use: how intents share one live target. The running intents are the lock (claimNextQueued):
// an exclusive intent runs with no shared or exclusive intent beside it, and none intents always run.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Db } from "../src/core/db.ts";
import { getAssignment, renderOverviewText, runOverview } from "../src/core/overview.ts";
import { addIntents, claimNextQueued, finalizeIntent, getNodeRow, holdIntent, type IntentInput, queueIntents, releaseHeld, targetBlockers, targetQueue } from "../src/core/store.ts";
import { TARGET_USE_LABEL, type TargetUse, waitsForWords } from "../src/core/target-use.ts";
import { SecurityPanel } from "../src/ui/panel.ts";
import { overview } from "../src/web/api.ts";
import { activeRun, tempDb } from "./helpers.ts";

/** Distinct titles, so that add_intents does not take them for duplicates. */
const TOPICS = ["login negotiation", "digest parsing", "reservation handling", "burst accounting", "logout teardown", "text requests", "task management", "sense data"];
let made = 0;
function add(db: Db, runId: number, uses: Array<TargetUse | undefined>, extra: Partial<IntentInput> = {}): number[] {
	const { ids } = addIntents(
		db,
		runId,
		uses.map((use) => {
			const topic = `${TOPICS[made % TOPICS.length]} ${++made}`;
			return { title: `Probe ${topic}`, objective: `Settle ${topic}`, done_when: "recorded", method: "mixed" as const, ...(use ? { target_use: use } : {}), ...extra };
		}),
	);
	queueIntents(db, runId, ids);
	return ids;
}
/** Start everything the target is free for, as the engine's pump does with free worker slots. */
function pump(db: Db, runId: number): number[] {
	const started: number[] = [];
	for (let i = claimNextQueued(db, runId); i; i = claimNextQueued(db, runId)) started.push(i.id);
	return started;
}
const end = (db: Db, id: number) => finalizeIntent(db, id, "done", {}, "system", "done");
const state = (db: Db, id: number) => getNodeRow(db, id)!.state;

test("an exclusive intent waits for shared ones, holds back those behind it, and lets none intents run", () => {
	const t = tempDb();
	try {
		// activeRun leaves one running intent without the field: it shares the target.
		const { run, intentId: a } = activeRun(t.db, t.dir);
		const [b] = add(t.db, run.id, ["shared"]);
		assert.deepEqual(pump(t.db, run.id), [b], "shared intents run side by side");

		const [x, d, e] = add(t.db, run.id, ["exclusive", "shared", "none"]) as [number, number, number];
		assert.deepEqual(pump(t.db, run.id), [e], "only the none intent starts");
		assert.deepEqual(targetQueue(t.db, run.id).waiting, [
			{ id: x, use: "exclusive", for: [a, b] },
			{ id: d, use: "shared", for: [x] },
		]);

		end(t.db, a);
		assert.deepEqual(pump(t.db, run.id), [], "one shared intent still runs");
		end(t.db, b);
		assert.deepEqual(pump(t.db, run.id), [x], "the exclusive intent runs beside the none intent only");
		assert.equal(state(t.db, e), "running");
		assert.deepEqual(targetQueue(t.db, run.id).waiting, [{ id: d, use: "shared", for: [x] }]);

		end(t.db, x);
		assert.deepEqual(pump(t.db, run.id), [d]);
	} finally {
		t.cleanup();
	}
});

test("exclusive intents run one at a time, and an intent without the field shares the target", () => {
	const t = tempDb();
	try {
		const { run, intentId: a } = activeRun(t.db, t.dir);
		end(t.db, a);
		const [x, y, legacy] = add(t.db, run.id, ["exclusive", "exclusive", undefined]) as [number, number, number];
		assert.equal(getNodeRow(t.db, legacy)!.body.target_use, undefined, "nothing is stored for an intent without the field");
		assert.deepEqual(pump(t.db, run.id), [x]);
		assert.deepEqual(targetQueue(t.db, run.id).waiting.map((w) => [w.id, w.for]), [[y, [x]], [legacy, [x]]]);
		end(t.db, x);
		assert.deepEqual(pump(t.db, run.id), [y], "the next in the queue, not both");
		end(t.db, y);
		assert.deepEqual(pump(t.db, run.id), [legacy]);
		// Without any target_use the queue is served as before: everything starts.
		const more = add(t.db, run.id, [undefined, undefined]);
		assert.deepEqual(pump(t.db, run.id), more);
		assert.deepEqual(targetQueue(t.db, run.id).waiting, []);
	} finally {
		t.cleanup();
	}
});

test("priority orders the queue before the target does, and a paused exclusive intent takes the target back first", () => {
	const t = tempDb();
	try {
		const { run, intentId: a } = activeRun(t.db, t.dir);
		const [x] = add(t.db, run.id, ["exclusive"]) as [number];
		// A shared intent the planner ranks higher is ahead of the waiting exclusive one, so it starts.
		const [urgent] = add(t.db, run.id, ["shared"], { priority: 9 }) as [number];
		assert.deepEqual(pump(t.db, run.id), [urgent]);
		end(t.db, a);
		end(t.db, urgent);
		assert.deepEqual(pump(t.db, run.id), [x]);

		// The run is paused while the exclusive intent runs; a shared intent is dispatched meanwhile.
		const [late] = add(t.db, run.id, ["shared"], { priority: 10 }) as [number];
		assert.ok(holdIntent(t.db, x, "session", "the user paused the run"));
		assert.deepEqual(targetQueue(t.db, run.id).waiting, [], "a held intent is not in the queue until it is released");
		releaseHeld(t.db, run.id);
		assert.deepEqual(pump(t.db, run.id), [x], "the held intent goes first, whatever the priorities");
		assert.equal(state(t.db, late), "queued");
	} finally {
		t.cleanup();
	}
});

test("targetBlockers names what keeps a resumed intent from running", () => {
	const t = tempDb();
	try {
		const { run, intentId: a } = activeRun(t.db, t.dir);
		const [n] = add(t.db, run.id, ["none"]) as [number];
		pump(t.db, run.id);
		assert.deepEqual(targetBlockers(t.db, run.id, "exclusive").map((i) => i.id), [a], "a none intent blocks nothing");
		assert.deepEqual(targetBlockers(t.db, run.id, "shared"), []);
		assert.deepEqual(targetBlockers(t.db, run.id, "none"), []);
		assert.deepEqual(targetBlockers(t.db, run.id, "exclusive", a), [], "an intent does not block itself");
		end(t.db, a);
		const [x] = add(t.db, run.id, ["exclusive"]) as [number];
		pump(t.db, run.id);
		assert.deepEqual(targetBlockers(t.db, run.id, "shared").map((i) => i.id), [x]);
		assert.equal(state(t.db, n), "running");
	} finally {
		t.cleanup();
	}
});

test("add_intents refuses an unknown target_use", () => {
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		assert.throws(
			() => addIntents(t.db, run.id, [{ title: "Fuzz the login", objective: "o", done_when: "d", method: "mixed", target_use: "alone" as never }]),
			/target_use must be one of none, shared, exclusive/,
		);
	} finally {
		t.cleanup();
	}
});

test("the planner, the worker, and the page are told the use of the target and what a queued intent waits for", () => {
	const t = tempDb();
	try {
		const { run, intentId: a } = activeRun(t.db, t.dir);
		const [x, n] = add(t.db, run.id, ["exclusive", "none"]) as [number, number];
		pump(t.db, run.id);
		const seq = (id: number) => getNodeRow(t.db, id)!.seq;

		// The planner's run state.
		const o = runOverview(t.db, run.id);
		assert.deepEqual(o.intents.queued.map((i: any) => [i.id, i.target_use, i.waits_for_target]), [[seq(x), "exclusive", [`intent #${seq(a)}`]]]);
		assert.equal(o.intents.running.find((i: any) => i.id === seq(a)).target_use, undefined, "an intent without the field says nothing");
		const text = renderOverviewText(t.db, run.id);
		assert.match(text, new RegExp(`queued  intent #${seq(x)} \\[exclusive\\] .* · waits for the target: intent #${seq(a)}`));
		assert.match(text, new RegExp(`running intent #${seq(n)} \\[none\\] `));

		// The worker's assignment.
		const mine = getAssignment(t.db, x, "").intent;
		assert.equal(mine.target_use, "exclusive");
		assert.match(mine.target_use_means, /No other worker tests the live target/);
		assert.match(getAssignment(t.db, n, "").intent.target_use_means, /does not use the live target/);
		assert.equal(getAssignment(t.db, a, "").intent.target_use, undefined);

		// The page.
		const page = overview(t.db, run.id).intents;
		assert.deepEqual(page.map((i) => [i.id, i.target_use, i.waits_for]), [
			[seq(a), null, null],
			[seq(x), "exclusive", [seq(a)]],
			[seq(n), "none", null],
		]);
	} finally {
		t.cleanup();
	}
});

test("the words are plain, with correct plurals", () => {
	assert.deepEqual(TARGET_USE_LABEL, { none: "No target", shared: "Shared", exclusive: "Exclusive" });
	assert.equal(waitsForWords([5]), "waits for intent #5");
	assert.equal(waitsForWords([5, 7]), "waits for intents #5 and #7");
	assert.equal(waitsForWords([5, 7, 9]), "waits for intents #5, #7, and #9");
});

test("the panel marks Exclusive and Shared and says nothing of intents that do not touch the target", () => {
	const t = tempDb();
	// A theme that marks colors as tags, so the test can read which words are muted.
	const tagged = { fg: (c: string, s: string) => `<${c}>${s}</>`, bold: (s: string) => s };
	try {
		const { run, intentId: a } = activeRun(t.db, t.dir);
		const [x, n, s] = add(t.db, run.id, ["exclusive", "none", "shared"]) as [number, number, number];
		pump(t.db, run.id);
		const seq = (id: number) => getNodeRow(t.db, id)!.seq;
		const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 40 } } as never, tagged as never, () => t.db, () => run.id, "ctrl+]", () => {});
		try {
			panel.show("Intents");
			const out = panel.render(160).join("\n");
			const rowOf = (id: number) => out.split("\n").find((l) => l.includes(`#${seq(id)} `))!;
			// "Exclusive" alone is in the text color (DESIGN.md §8); the rest of the row is muted.
			assert.match(rowOf(x), new RegExp(`<muted>queued · mixed</><muted> · </>Exclusive<muted> · waits for intent #${seq(a)}</>`));
			assert.match(rowOf(s), new RegExp(`<muted>queued · mixed</><muted> · </><muted>Shared</><muted> · waits for intent #${seq(x)}</>`));
			// Most intents do not touch the target: the list says nothing of them, nor of records without a use.
			assert.doesNotMatch(rowOf(n), /target/);
			assert.doesNotMatch(rowOf(a), /target/);
			// The opened intent says no more. The newest running intent is first: the one that does not touch the target.
			panel.handleInput("\r");
			assert.match(panel.render(160).join("\n"), /<muted>running · mixed · \d/);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});
