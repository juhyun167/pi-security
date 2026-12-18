// The scheduled pause in words: the time the user names in /security-review pause in|at, and how the
// time left is said in pi's windows. The schedule itself is in the record (setPauseDue in store.ts).

/** "4h30m", "4h 30m", "90m", "2 hours", "45 min" as milliseconds; undefined when the text is not a span of time. */
export function parseSpan(text: string): number | undefined {
	const m = /^(?:(\d+)\s*h(?:(?:ou)?rs?)?)?\s*(?:(\d+)\s*m(?:in(?:ute)?s?)?)?$/i.exec(text.trim());
	if (!m || (m[1] === undefined && m[2] === undefined)) return undefined;
	const ms = (Number(m[1] ?? 0) * 60 + Number(m[2] ?? 0)) * 60_000;
	return ms > 0 ? ms : undefined;
}

export const PAUSE_USAGE = "use /security-review pause in 4h30m, /security-review pause at 18:30, or /security-review pause cancel";

/**
 * The time meant by what follows /security-review pause: "in 4h30m" from now, or "at 18:30", which is
 * today's while it is still ahead and tomorrow's otherwise. Throws with the usage for anything else.
 */
export function parsePauseTime(text: string, now = new Date()): Date {
	const t = text.trim();
	const span = /^in\s+/i.test(t) ? parseSpan(t.replace(/^in\s+/i, "")) : undefined;
	if (span !== undefined) return new Date(now.getTime() + span);
	const at = /^at\s+(\d{1,2}):(\d{2})$/i.exec(t);
	if (at && Number(at[1]) < 24 && Number(at[2]) < 60) {
		const d = new Date(now);
		d.setHours(Number(at[1]), Number(at[2]), 0, 0);
		if (d.getTime() <= now.getTime()) d.setDate(d.getDate() + 1);
		return d;
	}
	throw new Error(PAUSE_USAGE);
}

/** "18:42": the time of day, as the web UI writes it. */
export function clockWords(d: Date): string {
	return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

/** "4h 30m", "45m", "under 1m": the time left, in whole minutes rounded up. */
export function spanWords(ms: number): string {
	const min = Math.ceil(ms / 60_000);
	if (min < 1) return "under 1m";
	return min < 60 ? `${min}m` : `${Math.floor(min / 60)}h ${String(min % 60).padStart(2, "0")}m`;
}
