import assert from "node:assert/strict";
import { test } from "node:test";
import { highest, LABEL_H, LABEL_W, moneyMarks, mostSoFar, placeLabels, stretchAt, stretches, wave, waveWidth } from "../web/src/wave.ts";

const MIN = 60_000;
/** A dollar a minute for an hour. */
const steady = Array.from({ length: 61 }, (_x, i) => ({ t: i * MIN, v: i }));

test("the money between findings: one stretch each, the last one open", () => {
	const all = stretches(steady, [30 * MIN, 10 * MIN, 30 * MIN], 0, 60 * MIN);
	assert.deepEqual(all.map((s) => s.cost), [10, 20, 30], "in order, findings of one moment counted once");
	assert.equal(mostSoFar(all), true);
	assert.equal(mostSoFar(stretches(steady, [40 * MIN], 0, 60 * MIN)), false);
	assert.equal(mostSoFar(stretches(steady, [], 0, 60 * MIN)), false, "nothing to compare with");
	assert.equal(stretchAt(all, 12 * MIN), all[1]);
	assert.equal(stretchAt(all, 60 * MIN), all[2]);
	assert.equal(stretchAt(all, 0), all[0]);
});

test("the wave is a saw: to the exact cost at each finding, upright down to $0, and on from there", () => {
	const all = stretches(steady, [20 * MIN, 40 * MIN], 0, 60 * MIN);
	const w = wave(steady, all, 600);
	assert.deepEqual(w[0], [0, 0]);
	assert.deepEqual(w.at(-1), [600, 20], "the end is exact");
	for (const x of [200, 400]) assert.deepEqual(w.filter((p) => Math.abs(p[0] - x) < 1e-6).map((p) => p[1]), [20, 0], "two points at one place: a sharp top and a sharp foot");
	for (let i = 1; i < w.length; i++) {
		assert.ok(w[i]![0] >= w[i - 1]![0] - 1e-9, "never backward");
		if (w[i]![0] > w[i - 1]![0] + 1e-6) assert.ok(w[i]![1] >= w[i - 1]![1] - 1e-6, "between findings it only rises");
	}
	// Straight between round times: at each point the amount spent by then, none closer than can be seen.
	const uneven = Array.from({ length: 61 }, (_x, i) => ({ t: i * MIN, v: i < 30 ? i : 30 + (i - 30) * 3 }));
	const one = wave(uneven, stretches(uneven, [], 0, 60 * MIN), 600);
	for (const [x, v] of one) assert.ok(Math.abs(v - (x <= 300 ? x / 10 : 30 + ((x - 300) / 10) * 3)) < 1e-6);
	for (let i = 1; i < one.length; i++) assert.ok(one[i]![0] - one[i - 1]![0] >= 8);
	assert.equal(highest(w, 190, 230), 20, "over a drop");
	assert.ok(Math.abs(highest(w, 105, 111) - 11.1) < 1e-6, "between two points");
	// Many findings at nearly one moment, and one at the very end: still a line.
	const burst = stretches(steady, [...Array.from({ length: 20 }, (_x, i) => 30 * MIN + i * 500), 60 * MIN], 0, 60 * MIN);
	const b = wave(steady, burst, 300);
	for (const [x, v] of b) assert.ok(Number.isFinite(x) && Number.isFinite(v) && v >= 0 && v <= 31);
	assert.ok(b.at(-1)![1] < 1e-6, "a finding just now: back at nothing");
});

test("a run scrolls when an hour would get too narrow, not for a few px", () => {
	assert.equal(waveWidth(42 * MIN, 600), 600);
	assert.equal(waveWidth(5.5 * 60 * MIN, 600), 600, "660 px would scroll by a little only");
	assert.equal(waveWidth(5.5 * 60 * MIN, 420), 660);
	assert.equal(waveWidth(14 * 60 * MIN, 600), 1680);
});

test("two to four round amounts stand beside the wave", () => {
	const labels = (max: number) => moneyMarks(max).map((m) => m.label);
	assert.deepEqual(labels(1.53), ["$0.50", "$1.00", "$1.50"]);
	assert.deepEqual(labels(177), ["$50", "$100", "$150"]);
	assert.deepEqual(labels(4200), ["$1,000", "$2,000", "$3,000", "$4,000"]);
	assert.deepEqual(labels(0), []);
	for (let max = 0.1; max < 5000; max *= 1.13) assert.ok(labels(max).length >= 2 && labels(max).length <= 4 && new Set(labels(max)).size === labels(max).length, `${max}: ${labels(max)}`);
});

test("the labels stand right over the peaks, never on each other, and count the findings around them", () => {
	const peak = (id: number, x: number, y: number, rank: number) => ({ id, x, y, rank });
	const ids = (ls: ReturnType<typeof placeLabels>) => ls.map((l) => l.peaks.map((p) => p.id));
	const flat = () => 200;
	const apart = placeLabels([peak(1, 100, 100, 1), peak(2, 300, 100, 2)], 500, 200, flat);
	assert.deepEqual(ids(apart), [[1], [2]]);
	assert.ok(Math.abs(apart[0]!.left + LABEL_W / 2 - 100) < 1 && apart[0]!.top + LABEL_H < 100, "over its peak");
	// A severe finding at a low peak: its word is on the label of the high peak beside it.
	const near = placeLabels([peak(1, 200, 40, 2), peak(2, 230, 185, 0)], 500, 200, flat);
	assert.deepEqual(ids(near), [[2, 1]]);
	assert.ok(Math.abs(near[0]!.left + LABEL_W / 2 - 200) < 1 && near[0]!.top < 40);
	// A row of peaks does not run together into one: each counts at the nearest label, and the high far one has its own.
	const row = placeLabels([...Array.from({ length: 9 }, (_x, i) => peak(i, 100 + i * 25, 100 + i, 2)), peak(9, 340, 40, 1)], 500, 200, flat);
	assert.deepEqual(ids(row), [[0, 1], [2, 3, 4, 5], [6, 7, 8], [9]]);
	// Close to a much higher peak, but tall itself: it has its own label, clear of the other. A ripple there has not.
	const beside = placeLabels([peak(1, 200, 40, 2), peak(2, 260, 120, 2), peak(3, 230, 190, 3)], 500, 200, (a) => (a < 200 ? 40 : 120));
	assert.deepEqual(ids(beside).map((l) => l.filter((id) => id !== 3)), [[1], [2]]);
	// At the foot of a higher slope, with no place aside, a label would hide it or float: counted at the next one.
	const slope = placeLabels([peak(1, 100, 60, 2), peak(2, 300, 150, 1)], 500, 200, (_a, b) => (b > 280 ? 90 : 200));
	assert.deepEqual(ids(slope), [[2, 1]]);
	assert.equal(placeLabels([], 500, 200, flat).length, 0);
	assert.equal(placeLabels([peak(1, 30, 60, 1)], 60, 200, flat).length, 1, "a wave narrower than a label");
	let seed = 7;
	const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
	for (let round = 0; round < 60; round++) {
		const many = Array.from({ length: 1 + round }, (_x, i) => peak(i, random() * 560, 32 + random() * 120, Math.floor(random() * 5)));
		const labels = placeLabels(many, 560, 200, flat);
		assert.deepEqual(labels.flatMap((l) => l.peaks.map((p) => p.id)).sort((a, b) => a - b), many.map((p) => p.id), "each finding is on one card");
		for (const [k, l] of labels.entries()) {
			assert.ok(l.left >= 0 && l.left + LABEL_W <= 560 && l.top >= 0);
			assert.equal(l.peaks[0]!.rank, Math.min(...l.peaks.map((p) => p.rank)));
			for (const o of labels.slice(k + 1)) assert.ok(Math.abs(o.left - l.left) >= LABEL_W || Math.abs(o.top - l.top) >= LABEL_H, "not on each other");
			assert.ok(many.some((p) => Math.abs(p.y - 5 - LABEL_H - l.top) < 1e-6 && p.x >= l.left && p.x <= l.left + LABEL_W), "over a peak of its own");
		}
	}
});
