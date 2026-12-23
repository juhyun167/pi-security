// The Work card's axis and the Usage card's curves (DESIGN.md §5.5): the time the axis shows, its
// marks, the whole run below it, and the run's totals over time as rates.
import assert from "node:assert/strict";
import { test } from "node:test";
import { addPlannerUsage, setLiveWorkerUsage, usageSamples } from "../src/core/runs.ts";
import { overview } from "../src/web/api.ts";
import { between, blur, heightsAt, rateNow, READING_DUE_MS, rates, smoothSegments } from "../web/src/curve.ts";
import { concurrency, rowAt, tickLabel, ticks, windowOf } from "../web/src/timeline.ts";
import { activeRun, tempDb } from "./helpers.ts";

const MIN = 60_000;

test("the axis shows the whole run while every row fits, then the time of the rows in view", () => {
	// Ten-minute intents, one starting every five minutes, six hours long.
	const rows = Array.from({ length: 70 }, (_x, i) => ({ from: i * 5 * MIN, to: (i * 5 + 10) * MIN }));
	const total = rows.at(-1)!.to;
	assert.deepEqual(windowOf(rows.slice(0, 10), 0, 10, 55 * MIN), { from: 0, to: 55 * MIN }, "no more rows than fit: the whole run, as before");

	// The last ten rows span 55 minutes: the axis takes the next step, an hour, and ends where they end.
	const last = windowOf(rows, 60, 10, total);
	assert.deepEqual(last, { from: total - 60 * MIN, to: total });
	// Scrolled to the start, it does not reach before the run.
	assert.deepEqual(windowOf(rows, 0, 10, total), { from: 0, to: 60 * MIN });
	// A scroll position past the end is the end.
	assert.deepEqual(windowOf(rows, 500, 10, total), last);
	// A row in view that runs for hours widens the axis by steps, up to the whole run.
	const long = [...rows.slice(0, 60), { from: 300 * MIN, to: total }, ...rows.slice(61)];
	assert.deepEqual(windowOf(long, 55, 10, total), { from: total - 90 * MIN, to: total });
	assert.deepEqual(windowOf([{ from: 0, to: total }, ...rows], 0, 10, total), { from: 0, to: total });
});

test("the axis is marked at round times, with fewer marks when their labels are long", () => {
	assert.deepEqual(ticks(0, 25 * MIN, 600).map((t) => t.label), ["0m", "5m", "10m", "15m", "20m", "25m"]);
	assert.deepEqual(ticks(338 * MIN, 372 * MIN, 600).map((t) => t.label), ["5h 40m", "5h 50m", "6h", "6h 10m"]);
	assert.deepEqual(ticks(0, 372 * MIN, 200).map((t) => t.label), ["0m", "2h", "4h", "6h"]);
	assert.equal(tickLabel(372 * MIN), "6h 12m");
	// Narrow or wide, early or days into the run: there is a mark, and no label reaches the next.
	for (const width of [60, 120, 180, 240, 320, 480, 800])
		for (const span of [5, 10, 20, 45, 60, 90, 120, 240, 720, 1440, 5760, 20_000])
			for (const from of [0, 7, 60, 338, 1433, 6000]) {
				const marks = ticks(from * MIN, (from + span) * MIN, width);
				assert.ok(marks.length >= 1 && marks.length <= 7, `${width} px, ${span} min from ${from}`);
				const px = (t: { at: number }) => ((t.at / MIN - from) / span) * width;
				marks.slice(1).forEach((t, k) => {
					const prev = marks[k]!;
					const right = px(prev) + prev.label.length * 7 * (prev.at === from * MIN ? 1 : 0.5);
					assert.ok(px(t) - t.label.length * 3.5 - right >= 8, `${prev.label} | ${t.label}: ${width} px, ${span} min from ${from}`);
				});
			}
});

test("the whole run: how many intents ran at once, and the row a time of the run leads to", () => {
	const rows = [
		{ from: 0, to: 40 * MIN },
		{ from: 10 * MIN, to: 20 * MIN },
		{ from: 30 * MIN, to: 40 * MIN },
	];
	assert.deepEqual(concurrency(rows, 40 * MIN, 4), [1, 2, 1, 2, 2], "the last moment counts what is still running");
	const many = Array.from({ length: 50 }, (_x, i) => ({ from: i * MIN, to: (i + 2) * MIN }));
	assert.equal(rowAt(many, 0, 10), 0);
	assert.equal(rowAt(many, 25 * MIN, 10), 21, "the row running then is in the middle of the ten");
	assert.equal(rowAt(many, 49 * MIN, 10), 40);
});

test("a smooth line passes through its points and stays between them", () => {
	const points = [[0, 10], [10, 10], [20, 0], [30, 5]] as const;
	const d = smoothSegments(points);
	const segments = d.split("C").slice(1).map((s) => s.split(/[ ,]/).map(Number));
	assert.equal(segments.length, 3);
	segments.forEach((s, i) => {
		assert.deepEqual(s.slice(4), [points[i + 1]![0], points[i + 1]![1]], "each segment ends on its point");
		const [lo, hi] = [Math.min(points[i]![1], points[i + 1]![1]), Math.max(points[i]![1], points[i + 1]![1])];
		for (const y of [s[1]!, s[3]!]) assert.ok(y >= lo - 1e-9 && y <= hi + 1e-9, `no swing past the points (${y} in ${lo}..${hi})`);
	});
	assert.equal(smoothSegments([[0, 1]]), "");
	assert.deepEqual(blur([3, 3, 3, 3], 1.6).map((v) => Math.round(v * 1e6) / 1e6), [3, 3, 3, 3]);
});

test("totals over time become rates per minute; the time before the first reading is left out", () => {
	// Two dollars a minute for an hour, read every half minute.
	const steady = Array.from({ length: 121 }, (_x, i) => ({ t: i * 30_000, v: i }));
	const r = rates([steady], 0, 60 * MIN)!;
	// An hour in steps of a round width: two minutes (75 seconds would make 48), so 30 of them.
	assert.equal(r.x.length, 30);
	for (const v of r.layers[0]!) assert.ok(Math.abs(v - 2) < 1e-6, `2 a minute, got ${v}`);
	assert.ok(Math.abs(rateNow(steady, 60 * MIN)! - 2) < 1e-9);

	// Readings that begin 30 minutes into the run (it was started before they were kept): nothing is drawn before.
	const late = steady.slice(60);
	const half = rates([late], 0, 60 * MIN)!;
	assert.ok(half.x[0]! >= 0.5 && half.x.length === 15, "only the second half");
	// Nothing read after the last reading means nothing was spent: the rate falls to zero.
	const quiet = rates([steady], 0, 120 * MIN)!;
	assert.ok(quiet.layers[0]!.at(-1)! < 1e-6);
	assert.equal(rateNow(steady, 120 * MIN), 0);

	// Too little to be a curve.
	assert.equal(rates([steady.slice(0, 4)], 0, 2 * MIN), undefined);
	assert.equal(rates([[]], 0, 60 * MIN), undefined);
	// Two totals are evened out alike and keep their order.
	const two = rates([steady, steady.map((s) => ({ t: s.t, v: s.v / 2 }))], 0, 60 * MIN)!;
	assert.ok(Math.abs(two.layers[1]![10]! - 1) < 1e-6);
});

test("a live curve keeps its steps while the run grows, and waits for a reading that is due", () => {
	const steady = Array.from({ length: 61 }, (_x, i) => ({ t: i * 30_000, v: i }));
	// A second later the steps are where they were: the same places in time, the same rates.
	const at = (to: number) => {
		const r = rates([steady], 0, to)!;
		return r.x.map((x, k) => [Math.round(x * to), Math.round(r.layers[0]![k]! * 1e6)]);
	};
	assert.deepEqual(at(30 * MIN + 21_000), at(30 * MIN + 20_000), "nothing moves between two readings");
	// 20 s after the last reading the next is still due: the end keeps the rate, it does not sink.
	const r = rates([steady], 0, 30 * MIN + 20_000)!;
	assert.ok(Math.abs(r.layers[0]!.at(-1)! - 2) < 0.05, `the end stays near 2 a minute, got ${r.layers[0]!.at(-1)}`);
	// Quiet for longer than a reading takes: that time counts as nothing spent.
	const quiet = rates([steady], 0, 30 * MIN + READING_DUE_MS + 10 * MIN)!;
	assert.ok(quiet.layers[0]!.at(-1)! < 0.1);
});

test("a changed curve is eased from the old line, read at the new points", () => {
	const old = [[0, 10], [10, 20]] as const;
	assert.deepEqual(heightsAt(old, [-5, 0, 5, 10, 15]), [10, 10, 15, 20, 20], "straight between points, level past the ends");
	const next = [[0, 0], [10, 0], [20, 40]] as const;
	assert.deepEqual(between(old, next, 0), [[0, 10], [10, 20], [20, 20]], "at the start: the old line, a new point grows out of its end");
	assert.deepEqual(between(old, next, 1), [[0, 0], [10, 0], [20, 40]]);
	assert.deepEqual(between(old, next, 0.5), [[0, 5], [10, 10], [20, 30]]);
});

test("the run's totals are kept over time as usage is written, one row per half minute", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const u = (cost: number, output: number) => ({ input: 10, output, cacheRead: 1000, cacheWrite: 90, cost, turns: 1 });
		addPlannerUsage(t.db, run.id, u(0.5, 100));
		setLiveWorkerUsage(t.db, run.id, intentId, "s.jsonl", u(1, 300));
		const rows = t.db.prepare("SELECT * FROM run_usage_samples WHERE run_id = ?").all(run.id) as Array<Record<string, number>>;
		// Both writes fall into one half minute (or two, when the clock crossed one in between): the latest row has the run's totals.
		assert.ok(rows.length === 1 || rows.length === 2);
		assert.deepEqual(usageSamples(t.db, run.id).at(-1), { at: rows.at(-1)!.at, cost: 1.5, written: 400, read: 200 });
		assert.deepEqual(overview(t.db, run.id).usage.samples.at(-1), usageSamples(t.db, run.id).at(-1));

		// A long run is thinned evenly; the first and the last reading stay.
		const insert = t.db.prepare("INSERT OR REPLACE INTO run_usage_samples(run_id, bucket, at, cost, input, output, cache_read, cache_write) VALUES (?,?,?,?,0,0,0,0)");
		for (let i = 0; i < 1000; i++) insert.run(run.id, i, new Date(i * 30_000).toISOString(), i);
		const thin = usageSamples(t.db, run.id, 100);
		// Every 16th of 1000 rows, and the last: 64. At most `max`, and never fewer than half of it.
		assert.equal(thin.length, 64);
		assert.equal(thin[0]!.cost, 0);
		assert.equal(thin.at(-1)!.cost, usageSamples(t.db, run.id, 5000).at(-1)!.cost);
		for (let i = 1; i < thin.length; i++) assert.ok(thin[i]!.at >= thin[i - 1]!.at);
		// A new row keeps the rows already kept: only the end changes.
		insert.run(run.id, 1000, new Date(1000 * 30_000).toISOString(), 1000);
		const grown = usageSamples(t.db, run.id, 100);
		assert.deepEqual(grown.slice(0, -1), thin.slice(0, -1));
		assert.deepEqual(grown.at(-1), usageSamples(t.db, run.id, 5000).at(-1));
	} finally {
		t.cleanup();
	}
});
