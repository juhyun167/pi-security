// The Work card's time axis (DESIGN.md §5.5). A long run does not squeeze its bars into points: the
// axis shows the time of the rows in view, and a strip below it shows the whole run. No DOM here.

/** Height of a row and the gap under it, in px (overview.css: .tl, .timeline__rows). */
export const ROW_PX = 32;

/** The lengths the axis takes, in minutes: it changes in steps, so scrolling by a row seldom rescales the bars. */
const SPANS = [5, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 360, 480, 720, 1440, 2880, 5760];

export interface Span {
	/** Working milliseconds since the run started. */
	from: number;
	to: number;
}

/**
 * The time the axis shows: the whole run while every row fits, otherwise the shortest step that holds
 * the rows in view, ending where the latest of them ends. `rows` are in the order they are listed.
 */
export function windowOf(rows: readonly Span[], first: number, count: number, total: number): Span {
	if (rows.length <= count) return { from: 0, to: total };
	const at = Math.max(0, Math.min(first, rows.length - count));
	const shown = rows.slice(at, at + count);
	const start = Math.min(...shown.map((r) => r.from));
	const end = Math.min(total, Math.max(...shown.map((r) => r.to)));
	const span = (SPANS.find((s) => s * 60_000 >= end - start) ?? Infinity) * 60_000;
	if (span >= total) return { from: 0, to: total };
	const from = Math.max(0, end - span);
	return { from, to: from + span };
}

/** A time of the run as the axis writes it: "40m", "5h", "5h 40m". */
export function tickLabel(ms: number): string {
	const m = Math.round(ms / 60_000);
	return m >= 60 ? `${Math.floor(m / 60)}h${m % 60 ? ` ${m % 60}m` : ""}` : `${m}m`;
}

/** Steps between marks, in minutes. */
const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 240, 480, 720, 1440, 2880, 7200, 14_400];
/** An upper bound for the width of a label's character, and the least space between two labels, in px. */
const CHAR_PX = 7.5;
const LABEL_GAP_PX = 12;

/**
 * Marks on the axis at round times: at most `most` steps, and as few as it takes for their labels not to touch
 * on an axis `width` px wide. The mark at the axis' start is written to its right, not centered on it.
 */
export function ticks(from: number, to: number, width: number, most = 6): Array<{ at: number; label: string }> {
	const minutes = (to - from) / 60_000;
	let out: Array<{ at: number; label: string }> = [];
	for (const step of STEPS) {
		if (minutes / step > most) continue;
		const marks: Array<{ at: number; label: string }> = [];
		for (let m = Math.ceil(from / 60_000 / step) * step; m * 60_000 <= to; m += step) marks.push({ at: m * 60_000, label: tickLabel(m * 60_000) });
		// No round time of this step lies on the axis: one mark of the step before it is better than none.
		if (!marks.length) return out.slice(0, 1);
		out = marks;
		// Each label against the next, by their own lengths: "0m" and "30m" need less room than "2h 30m".
		const room = (step / minutes) * width - LABEL_GAP_PX;
		const wide = (t: { label: string }) => t.label.length * CHAR_PX;
		if (marks.slice(1).every((t, k) => wide(marks[k]!) * (marks[k]!.at === from ? 1 : 0.5) + wide(t) / 2 <= room)) return marks;
	}
	return out.slice(0, 1);
}

/** How many rows were running at `points` + 1 evenly spaced times of the run. */
export function concurrency(rows: readonly Span[], total: number, points = 96): number[] {
	const out: number[] = [];
	for (let k = 0; k <= points; k++) {
		const t = (k / points) * total;
		out.push(rows.filter((r) => r.from <= t && r.to > t).length);
	}
	// The last moment of a live run: what is running now, not the instant after.
	out[points] = rows.filter((r) => r.to >= total).length;
	return out;
}

/** The first row to list so that the row running at time `t` is in the middle of the `count` in view. */
export function rowAt(rows: readonly Span[], t: number, count: number): number {
	let i = 0;
	for (let k = 0; k < rows.length; k++) if (rows[k]!.from <= t) i = k;
	return Math.max(0, Math.min(rows.length - count, i - Math.floor((count - 1) / 2)));
}
