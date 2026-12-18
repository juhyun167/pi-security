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

/**
 * Totals over time as rates per minute, in `bins` equal steps from `from` to `to`. The time before
 * the first reading is left out (nothing was read then), the time after the last one counts as
 * nothing spent. Undefined while there is too little to draw.
 */
export function rates(totals: ReadonlyArray<readonly Reading[]>, from: number, to: number, bins = 48): Rates | undefined {
	const first = totals[0];
	if (!first || first.length < 2 || to - from <= 0) return undefined;
	const start = Math.max(from, first[0]!.t);
	if (to - start < MIN_SPAN_MS) return undefined;
	const step = (to - from) / bins;
	const x: number[] = [];
	const raw: number[][] = totals.map(() => []);
	for (let k = 0; k < bins; k++) {
		const a = from + k * step;
		const b = a + step;
		if (b <= start) continue;
		const lo = Math.max(a, start);
		x.push(((lo + b) / 2 - from) / (to - from));
		totals.forEach((r, l) => raw[l]!.push(Math.max(0, (totalAt(r, b) - totalAt(r, lo)) / ((b - lo) / 60_000))));
	}
	if (x.length < MIN_POINTS) return undefined;
	return { x, layers: raw.map((r) => blur(r, 1.6)) };
}

/** What was spent per minute over the last `windowMs` before `to`. */
export function rateNow(readings: readonly Reading[], to: number, windowMs = 2 * 60_000): number | undefined {
	if (readings.length < 2) return undefined;
	const from = Math.max(readings[0]!.t, to - windowMs);
	if (to - from < 30_000) return undefined;
	return Math.max(0, (totalAt(readings, to) - totalAt(readings, from)) / ((to - from) / 60_000));
}
