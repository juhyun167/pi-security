// The findings ring (DESIGN.md §5.5): where each part's arc lies when the arcs have round ends.

export interface RingArc {
	/** The part's index in the values given. */
	i: number;
	/** Where the stroke starts and how long it is, without its two round ends. */
	at: number;
	len: number;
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
