// The Cost card's wave (DESIGN.md §5.5): what was spent since the last finding, over the run. It rises
// while nothing is found and drops to nothing at every finding. No DOM here, so it is tested.
import { type Reading, totalAt } from "./curve.ts";

/** The time from one finding (or the start) to the next (or the end), and what was spent in it. */
export interface Stretch {
	from: number;
	to: number;
	cost: number;
}

/** The stretches between the findings, in order; the last one is still open. Findings of the same moment end one stretch. */
export function stretches(readings: readonly Reading[], finds: readonly number[], from: number, to: number): Stretch[] {
	const inside = [...new Set(finds)].filter((t) => t > from && t <= to).sort((a, b) => a - b);
	const edges = [from, ...inside, to];
	return edges.slice(1).map((end, i) => ({ from: edges[i]!, to: end, cost: Math.max(0, totalAt(readings, end) - totalAt(readings, edges[i]!)) }));
}

/** The stretch a time lies in. */
export function stretchAt(all: readonly Stretch[], t: number): Stretch {
	let k = all.length - 1;
	while (k > 0 && all[k]!.from > t) k--;
	return all[k]!;
}

/** True when more was spent since the last finding than before any earlier one. */
export function mostSoFar(all: readonly Stretch[]): boolean {
	return all.length > 1 && all.slice(0, -1).every((s) => s.cost < all.at(-1)!.cost);
}

/** The time between two points of a rise: round times, so the points stay where they are while the run grows. */
const FACETS_MS = [15, 30, 60, 120, 180, 300, 600, 900, 1200, 1800, 3600, 7200, 14_400].map((s) => s * 1000);
/** The points of a rise are at least this far apart, in px, so its edges can be seen as edges. */
const FACET_PX = 20;

/**
 * The wave as drawn, `width` px wide: [px from the left, dollars], a saw of straight lines. Each stretch
 * rises from $0 to exactly what was spent in it and drops upright at the finding. On its way it has a
 * point at every round time, with the amount spent by then, and nothing is rounded between them.
 */
export function wave(readings: readonly Reading[], all: readonly Stretch[], width: number): Array<readonly [number, number]> {
	const from = all[0]!.from;
	const span = all.at(-1)!.to - from;
	const px = (t: number) => ((t - from) / span) * width;
	const step = FACETS_MS.find((ms) => (ms / span) * width >= FACET_PX) ?? FACETS_MS.at(-1)!;
	const out: Array<readonly [number, number]> = [];
	for (const s of all) {
		out.push([px(s.from), 0]);
		const base = totalAt(readings, s.from);
		// A point close to either end would bend the line there for no reason.
		for (let t = Math.ceil((s.from + step * 0.4) / step) * step; t < s.to - step * 0.4; t += step) out.push([px(t), Math.max(0, totalAt(readings, t) - base)]);
		out.push([px(s.to), s.cost]);
	}
	return out;
}

/** The most the line reaches between two places on it. */
export function highest(line: ReadonlyArray<readonly [number, number]>, a: number, b: number): number {
	let top = 0;
	line.forEach(([x, v], k) => {
		if (x >= a && x <= b) top = Math.max(top, v);
		const next = line[k + 1];
		if (!next || next[0] === x) return;
		for (const at of [a, b]) if (at > x && at < next[0]) top = Math.max(top, v + ((next[1] - v) * (at - x)) / (next[0] - x));
	});
	return top;
}

/** An hour is at least this wide, in px: a run of some hours scrolls, so its peaks and their labels have room. */
const HOUR_PX = 120;

/** How wide the wave is drawn in a card `room` px wide: a long run scrolls, unless it would by a few px only. */
export function waveWidth(ms: number, room: number): number {
	const wanted = (ms / 3_600_000) * HOUR_PX;
	return wanted > room * 1.15 ? Math.round(wanted) : room;
}

/** The amounts marked beside the wave, above $0: two to four round ones. */
export function moneyMarks(max: number): Array<{ at: number; label: string }> {
	if (!(max >= 0.01)) return [];
	const power = 10 ** Math.floor(Math.log10(max / 4.5));
	const cents = (v: number) => Math.abs(v * 100 - Math.round(v * 100)) < 1e-6;
	const step = Math.max(0.01, [1, 2, 2.5, 5, 10].map((m) => m * power).find((x) => max / x <= 4.5 && cents(x)) ?? 0.01);
	const whole = Math.abs(step - Math.round(step)) < 1e-9;
	const out = [];
	for (let k = 1; k * step <= max * 1.0001; k++) out.push({ at: k * step, label: whole ? `$${Math.round(k * step).toLocaleString("en-US")}` : `$${(k * step).toFixed(2)}` });
	return out;
}

/** A finding at its peak: where the peak is, in px, and how severe it is (0 is the worst). */
export interface Peak {
	id: number;
	x: number;
	y: number;
	rank: number;
}

export interface PeakLabel {
	/** What it stands for, the most severe first: the first gives it its word, the others are counted ("High+2"). */
	peaks: Peak[];
	left: number;
	top: number;
}

export const LABEL_H = 24;
/** Every label is as wide as the longest one needs ("Medium+12"), so they line up and none stands out by its size. */
export const LABEL_W = 84;
const LABEL_LIFT = 5;
const LABEL_GAP = 4;
/** The wave may rise this much above a peak beside it, in px, before a label there would float or hide it. */
const RISE_PX = 10;
/** How far a label may stand beside its peak to keep clear of another label or of a higher slope, in px. */
const NUDGE_PX = 26;
/** A peak this high, as a part of the highest one, has a label of its own wherever one fits. */
const TALL = 0.25;

/**
 * The severity labels over the peaks, on a wave `width` px wide that stands on `ground` (its largest y).
 * A label always stands right over a real peak. Every tall peak has one unless it would lie on another;
 * low ones only where no label is near, so ripples do not fill the card. Every other finding is counted
 * at the nearest label, which has the word of the most severe ("High+2"). `highest` tells how high the
 * wave reaches between two places (its smallest y): a label moves aside from a higher slope, or is left out.
 */
export function placeLabels(peaks: readonly Peak[], width: number, ground: number, highest: (from: number, to: number) => number): PeakLabel[] {
	if (!peaks.length) return [];
	const anchors: Array<{ x: number; left: number; top: number; peaks: Peak[] }> = [];
	const inside = (left: number) => Math.max(0, Math.min(width - LABEL_W, left));
	const topOver = (y: number) => Math.max(0, y - LABEL_LIFT - LABEL_H);
	const order = [...peaks].sort((a, b) => a.y - b.y || a.rank - b.rank || a.x - b.x);
	const tall = ground - (ground - order[0]!.y) * TALL;
	for (const p of order) {
		if (anchors.some((a) => a.x === p.x)) continue;
		const middle = inside(p.x - LABEL_W / 2);
		if (p.y > tall && anchors.some((a) => Math.abs(a.left - middle) < LABEL_W + LABEL_GAP)) continue;
		for (let k = 0; k <= NUDGE_PX; k++) {
			// 0, 2, -2, 4, -4, ...: the place nearest to the peak that is free.
			const left = inside(p.x - LABEL_W / 2 + (k % 2 ? k + 1 : -k));
			const reach = Math.min(p.y, highest(left, left + LABEL_W));
			const top = topOver(reach);
			if (p.y - reach > RISE_PX) continue;
			if (anchors.some((a) => Math.abs(a.left - left) < LABEL_W + LABEL_GAP && Math.abs(a.top - top) < LABEL_H + LABEL_GAP)) continue;
			anchors.push({ x: p.x, left, top, peaks: [] });
			break;
		}
	}
	if (!anchors.length) {
		const left = inside(order[0]!.x - LABEL_W / 2);
		anchors.push({ x: order[0]!.x, left, top: topOver(Math.min(order[0]!.y, highest(left, left + LABEL_W))), peaks: [] });
	}
	for (const p of peaks) anchors.reduce((a, b) => (Math.abs(b.x - p.x) < Math.abs(a.x - p.x) ? b : a)).peaks.push(p);
	return anchors
		.map(({ left, top, peaks: near }) => ({ left, top, peaks: near.sort((a, b) => a.rank - b.rank || a.x - b.x || a.id - b.id) }))
		.sort((a, b) => a.left - b.left || a.top - b.top);
}
