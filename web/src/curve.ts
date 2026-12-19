// Smooth curves over the run (DESIGN.md §5.5): the run's totals over time become a rate per minute,
// evened out, and a line through the points that never overshoots them. No DOM here, so it is tested.

/** A Gaussian average over neighbours, `r` points wide; the ends repeat the outermost value. */
export function blur(values: number[], r: number): number[] {
	const reach = Math.ceil(3 * r);
	return values.map((_v, i) => {
		let sum = 0;
		let weight = 0;
		for (let k = -reach; k <= reach; k++) {
			const g = Math.exp(-(k * k) / (2 * r * r));
			sum += values[Math.min(values.length - 1, Math.max(0, i + k))]! * g;
			weight += g;
		}
		return sum / weight;
	});
}

const n2 = (v: number) => String(Math.round(v * 100) / 100);

/**
 * The curve segments ("C ...") of a smooth line through the points, after a move to the first one.
 * Monotone cubic: between two points the line stays between them, so a curve of amounts never dips
 * below zero or swings past a peak.
 */
export function smoothSegments(points: ReadonlyArray<readonly [number, number]>): string {
	const n = points.length;
	if (n < 2) return "";
	const d: number[] = [];
	for (let i = 0; i < n - 1; i++) d.push((points[i + 1]![1] - points[i]![1]) / (points[i + 1]![0] - points[i]![0]));
	const m: number[] = [d[0]!];
	for (let i = 1; i < n - 1; i++) m.push(d[i - 1]! * d[i]! <= 0 ? 0 : (d[i - 1]! + d[i]!) / 2);
	m.push(d[n - 2]!);
	for (let i = 0; i < n - 1; i++) {
		if (d[i] === 0) {
			m[i] = 0;
			m[i + 1] = 0;
			continue;
		}
		const a = m[i]! / d[i]!;
		const b = m[i + 1]! / d[i]!;
		const q = a * a + b * b;
		if (q > 9) {
			const t = 3 / Math.sqrt(q);
			m[i] = t * a * d[i]!;
			m[i + 1] = t * b * d[i]!;
		}
	}
	let out = "";
	for (let i = 0; i < n - 1; i++) {
		const [x0, y0] = points[i]!;
		const [x1, y1] = points[i + 1]!;
		const h = (x1 - x0) / 3;
		out += `C${n2(x0 + h)},${n2(y0 + m[i]! * h)} ${n2(x1 - h)},${n2(y1 - m[i + 1]! * h)} ${n2(x1)},${n2(y1)}`;
	}
	return out;
}

/** A total that only grows, at the times it was read. */
export interface Reading {
	t: number;
	v: number;
}

/** The total at `t`: between two readings it is taken to grow evenly; after the last one it stays. */
function totalAt(readings: readonly Reading[], t: number): number {
	const last = readings[readings.length - 1]!;
	if (t >= last.t) return last.v;
	let hi = readings.findIndex((r) => r.t > t);
	if (hi <= 0) hi = 1;
	const a = readings[hi - 1]!;
	const b = readings[hi]!;
	return a.v + ((b.v - a.v) * (t - a.t)) / (b.t - a.t);
}

export interface Rates {
	/** Where each value lies between `from` and `to`, 0 to 1. */
	x: number[];
	/** Per minute, evened out. One list per total, in the order given. */
	layers: number[][];
}

/** Fewer points than this, or less time than this, is not a curve yet. */
const MIN_POINTS = 6;
const MIN_SPAN_MS = 3 * 60_000;

/** Widths of a step of the curve: round times, so the steps stay where they are while the run grows. */
const STEPS_MS = [15, 30, 60, 120, 180, 300, 600, 900, 1200, 1800, 3600, 7200, 10800, 21600, 43200, 86400].map((s) => s * 1000);

/**
 * The time after the last reading that is still waiting for the next one (readings are kept every
 * half minute, so one is due): it is left out rather than counted as nothing spent, or the end of a
 * live curve would sink between readings and jump back at each one.
 */
export const READING_DUE_MS = 75_000;

/**
 * Totals over time as rates per minute, in steps of a round width (at most `bins` of them from `from`
 * to `to`), laid on a grid that starts at `from`: while the run grows the steps stay put and only the
 * last one changes, so the curve does not shift as a whole every second. The time before the first
 * reading is left out (nothing was read then); after the last one, the time while the next is due is
 * left out too, and longer quiet counts as nothing spent. Undefined while there is too little to draw.
 */
export function rates(totals: ReadonlyArray<readonly Reading[]>, from: number, to: number, bins = 48): Rates | undefined {
	const first = totals[0];
	if (!first || first.length < 2 || to - from <= 0) return undefined;
	const start = Math.max(from, first[0]!.t);
	if (to - start < MIN_SPAN_MS) return undefined;
	const lastRead = Math.max(...totals.map((r) => r.at(-1)?.t ?? from));
	const end = to - lastRead <= READING_DUE_MS ? Math.min(to, lastRead) : to;
	const step = STEPS_MS.find((s) => s * bins >= to - from) ?? (to - from) / bins;
	const x: number[] = [];
	const raw: number[][] = totals.map(() => []);
	for (let a = from + Math.floor((start - from) / step) * step; a < end; a += step) {
		const lo = Math.max(a, start);
		const b = Math.min(a + step, end);
		if (b - lo < 1000) continue;
		x.push(((lo + b) / 2 - from) / (to - from));
		totals.forEach((r, l) => raw[l]!.push(Math.max(0, (totalAt(r, b) - totalAt(r, lo)) / ((b - lo) / 60_000))));
	}
	if (x.length < MIN_POINTS) return undefined;
	return { x, layers: raw.map((r) => blur(r, 1.6)) };
}

type Point = readonly [number, number];

/**
 * The heights of a drawn line at other places along it: straight between its points, and level past
 * its ends. A curve that changes is eased from the old line read at the new points, so points that
 * are new grow out of the old end instead of jumping in.
 */
export function heightsAt(line: readonly Point[], xs: readonly number[]): number[] {
	return xs.map((x) => {
		if (!line.length) return 0;
		if (x <= line[0]![0]) return line[0]![1];
		const last = line[line.length - 1]!;
		if (x >= last[0]) return last[1];
		let hi = 1;
		while (line[hi]![0] < x) hi++;
		const [x0, y0] = line[hi - 1]!;
		const [x1, y1] = line[hi]!;
		return x1 === x0 ? y1 : y0 + ((y1 - y0) * (x - x0)) / (x1 - x0);
	});
}

/** The line `t` of the way (0 to 1) from `from` to `to`, at the places of `to`. */
export function between(from: readonly Point[], to: readonly Point[], t: number): Point[] {
	const old = heightsAt(from, to.map((p) => p[0]));
	return to.map(([x, y], k) => [x, old[k]! + (y - old[k]!) * t] as const);
}

/** What was spent per minute over the last `windowMs` before `to`. */
export function rateNow(readings: readonly Reading[], to: number, windowMs = 2 * 60_000): number | undefined {
	if (readings.length < 2) return undefined;
	const from = Math.max(readings[0]!.t, to - windowMs);
	if (to - from < 30_000) return undefined;
	return Math.max(0, (totalAt(readings, to) - totalAt(readings, from)) / ((to - from) / 60_000));
}
