// The findings ring (DESIGN.md §5.5): where each part's arc lies when the arcs have round ends.

export interface RingArc {
	/** The part's index in the values given. */
	i: number;
	/** Where the stroke starts and how long it is, without its two round ends. */
	at: number;
	len: number;
}

/**
 * The line a gradient follows so that it runs along an arc, from its start to its end, on a circle
 * around (c, c) that starts at three o'clock. Past a half turn the ends come closer again, so the line
 * keeps the whole width of the ring.
 */
export function arcAxis(arc: RingArc, r: number, c: number): { x1: number; y1: number; x2: number; y2: number } {
	const mid = (arc.at + arc.len / 2) / r;
	const turn = arc.len / r;
	const half = turn >= Math.PI ? r : r * Math.sin(turn / 2);
	const near = turn >= Math.PI ? 0 : r * Math.cos(turn / 2);
	const [x, y] = [c + near * Math.cos(mid), c + near * Math.sin(mid)];
	const [dx, dy] = [-Math.sin(mid) * half, Math.cos(mid) * half];
	return { x1: x - dx, y1: y - dy, x2: x + dx, y2: y + dy };
}

/**
 * The arcs of the values that are not zero, in order, on a closed ring of the given length. Round ends
 * reach half the width past the stroke, so each arc is drawn shorter by that. A value too small for
 * that keeps the room of a dot, and the others share what is left in proportion.
 */
export function ringArcs(values: number[], length: number, width: number, gap: number): RingArc[] {
	const parts = values.map((n, i) => ({ n, i, slot: 0 })).filter((p) => p.n > 0);
	if (parts.length === 1) return [{ i: parts[0]!.i, at: 0, len: length }];
	const min = width + gap + 0.5;
	let open = parts;
	let left = length;
	for (;;) {
		const sum = open.reduce((n, p) => n + p.n, 0);
		const share = left / sum;
		const small = open.filter((p) => p.n * share < min);
		if (!small.length) {
			for (const p of open) p.slot = p.n * share;
			break;
		}
		for (const p of small) p.slot = min;
		left -= min * small.length;
		open = open.filter((p) => !small.includes(p));
	}
	let turn = 0;
	return parts.map((p) => {
		const arc = { i: p.i, at: turn + (gap + width) / 2, len: p.slot - gap - width };
		turn += p.slot;
		return arc;
	});
}
