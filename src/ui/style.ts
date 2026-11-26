// Look shared by the control panel and the question dialog (docs/DESIGN.md §24). Every color is a pi
// theme token, so the windows follow the theme: a frame in the border color, the accent color for titles
// and the selection, no window background, and tinted badges (pastel text on a dark tint of the same hue).
import { visibleWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";

export interface ThemeLike {
	fg(color: any, text: string): string;
	bold(text: string): string;
	/** Absent in tests and plain themes: the windows are then drawn without backgrounds. */
	bg?(color: any, text: string): string;
	/** Changes when the frame color changes, so a window that keeps its drawn lines knows to redraw. */
	frameKey?(): string;
}

export const FRAME = "border";

/** The frame and the emphasis (titles, the selected entry, the open tab) both follow the thinking level. */
const THINKING_COLORS = new Set<unknown>([FRAME, "accent"]);

/**
 * The theme with the frame and the emphasis drawn in the color pi gives its input box for the current
 * thinking level, so the windows change with it. Falls back to the theme's own colors when pi's theme
 * has no such color.
 */

export function withThinkingFrame(theme: ThemeLike, level: () => string | undefined): ThemeLike {
	const source = theme as ThemeLike & { getThinkingBorderColor?: (level: string) => (text: string) => string };
	const current = () => {
		try {
			return level() || "off";
		} catch {
			return "off"; // pi's context is gone (session ended while a window was open)
		}
	};
	return {
		fg: (color, text) => {
			if (THINKING_COLORS.has(color) && typeof source.getThinkingBorderColor === "function") {
				try {
					return source.getThinkingBorderColor(current())(text);
				} catch {
					// unknown level or missing theme color: the plain border color below
				}
			}
			return theme.fg(color, text);
		},
		bold: (text) => theme.bold(text),
		...(theme.bg ? { bg: (color: any, text: string) => theme.bg!(color, text) } : {}),
		frameKey: current,
	};
}

export const RULE = "borderMuted";

const BG_RESET = "\x1b[49m";

/**
 * A background over the whole text. A background set inside the text (a badge) ends
 * with a reset to the terminal's own background, and so does a full reset; the outer background is
 * switched on again after each.
 */
export function fill(t: ThemeLike, token: string, text: string): string {
	if (!t.bg) return text;
	let open: string;
	try {
		open = t.bg(token, "\u0000").split("\u0000")[0] ?? "";
	} catch {
		return text; // the theme does not define this token
	}
	if (!open) return text;
	return `${open}${text.replaceAll(BG_RESET, BG_RESET + open).replaceAll("\x1b[0m", `\x1b[0m${open}`)}${BG_RESET}`;
}

const SEVERITY: Record<string, { label: string; fg: string; bg?: string; bold?: boolean }> = {
	critical: { label: "CRIT", fg: "error", bg: "toolErrorBg", bold: true },
	high: { label: "HIGH", fg: "error", bg: "toolErrorBg" },
	medium: { label: "MED", fg: "warning", bg: "searchMatchBg" },
	low: { label: "LOW", fg: "muted" },
	info: { label: "INFO", fg: "dim" },
};

/** Theme color of a severity, for text and for the bar beside an opened finding. */
export function severityColor(severity: string): string {
	return SEVERITY[severity]?.fg ?? "muted";
}

/** A six-column severity label. Critical, high, and medium get a tinted background; low and info are text only. */
export function severityBadge(t: ThemeLike, severity: string): string {
	const s = SEVERITY[severity] ?? { label: String(severity).toUpperCase().slice(0, 4), fg: "muted" };
	const text = t.fg(s.fg, ` ${s.label.padEnd(4)} `);
	const styled = s.bold ? t.bold(text) : text;
	return s.bg ? fill(t, s.bg, styled) : styled;
}

/** The severity label in its color without the tint: a severity that comes from somewhere else (below this entry). */
export function severityText(t: ThemeLike, severity: string): string {
	const s = SEVERITY[severity] ?? { label: String(severity).toUpperCase().slice(0, 4), fg: "muted" };
	return t.fg(s.fg, ` ${s.label.padEnd(4)} `);
}

/** One line of an opened entry. */
export interface DetailLine {
	text: string;
	/**
	 * label: a section title. meta: secondary facts. body: recorded text, shown as written.
	 * row: a line the caller already styled (icons, colors), indented under its section.
	 */
	style?: "label" | "meta" | "body" | "row";
	/** row: continuation lines start this many columns in from the row's text (aligned columns). */
	hang?: number;
}

export const label = (text: string): DetailLine => ({ text, style: "label" });
export const meta = (text: string): DetailLine => ({ text, style: "meta" });
export const row = (text: string): DetailLine => ({ text, style: "row" });
export const blank: DetailLine = { text: "" };

/** A label column and its value, as one row: "Facts       11 (2 inferred)". */
export const pair = (t: ThemeLike, name: string, value: string, width = 12): DetailLine => row(`${t.fg("muted", name.padEnd(width))}${value}`);

/** A titled section of recorded text; nothing when the text is empty. */
export function section(title: string, text: unknown): DetailLine[] {
	const value = typeof text === "string" ? text.trim() : "";
	return value ? [blank, label(title), { text: value, style: "body" }] : [];
}

/**
 * "1) first 2) second 3) third" on one line becomes one line per item. Only a run that starts at 1 and
 * counts up is split, so a lone "2)" inside a sentence stays where it is.
 */
export function splitEnumeration(line: string): string[] {
	const marks: number[] = [];
	let from = 0;
	for (let n = 1; n < 100; n++) {
		const m = new RegExp(`(^|\\s)${n}\\)\\s`).exec(line.slice(from));
		if (!m) break;
		marks.push(from + m.index + m[1]!.length);
		from += m.index + m[0].length;
	}
	if (marks.length < 2) return [line];
	const parts = marks.map((start, i) => line.slice(start, marks[i + 1]).trim());
	const lead = line.slice(0, marks[0]).trim();
	return lead ? [lead, ...parts] : parts;
}

const SGR = /\x1b\[([0-9;]*)m/g;

/** The codes that restore the colors and weight still switched on at the end of a text. */
function openStyles(text: string, before = ""): string {
	let fg = "";
	let bg = "";
	let bold = false;
	let dim = false;
	for (const m of (before + text).matchAll(SGR)) {
		const codes = m[1]!.split(";").map((c) => Number(c || 0));
		for (let i = 0; i < codes.length; i++) {
			const c = codes[i]!;
			if (c === 0) [fg, bg, bold, dim] = ["", "", false, false];
			else if (c === 1) bold = true;
			else if (c === 2) dim = true;
			else if (c === 22) bold = dim = false;
			else if (c === 39) fg = "";
			else if (c === 49) bg = "";
			else if (c === 38 || c === 48) {
				// 38;5;N and 38;2;R;G;B carry their arguments with them.
				const n = codes[i + 1] === 5 ? 3 : codes[i + 1] === 2 ? 5 : 1;
				const code = codes.slice(i, i + n).join(";");
				if (c === 38) fg = code;
				else bg = code;
				i += n - 1;
			} else if ((c >= 30 && c <= 37) || (c >= 90 && c <= 97)) fg = String(c);
			else if ((c >= 40 && c <= 47) || (c >= 100 && c <= 107)) bg = String(c);
		}
	}
	const codes = [bold ? "1" : "", dim ? "2" : "", fg, bg].filter(Boolean);
	return codes.length ? `\x1b[${codes.join(";")}m` : "";
}

/**
 * Wrap at spaces only, so a word is never split (pi-tui's wrapping may break between any two Korean
 * or Japanese characters, which leaves a syllable or a period alone on a line). A word longer than
 * the width is still broken. Colors switched on in the text continue on the following lines.
 */
export function wrapWords(text: string, width: number): string[] {
	const w = Math.max(4, width);
	const lines: string[] = [];
	let line = "";
	const flush = () => {
		if (line) lines.push(line);
		line = "";
	};
	// A word comes with the spaces before it, so spacing inside a line (aligned columns) is kept.
	for (const token of text.match(/ *[^ ]+/g) ?? []) {
		const word = token.trimStart();
		if (visibleWidth(word) > w) {
			flush();
			const parts = wrapTextWithAnsi(word, w);
			lines.push(...parts.slice(0, -1));
			line = parts.at(-1) ?? "";
		} else if (line && visibleWidth(line) + visibleWidth(token) > w) {
			flush();
			line = word;
		} else line = line ? line + token : lines.length ? word : token;
	}
	flush();
	if (!lines.length) return [""];
	// Each line starts with the styles the lines before it left switched on.
	let carried = "";
	return lines.map((l) => {
		const out = carried + l;
		carried = openStyles(l, carried);
		return out;
	});
}

/** Wrap one written line to the width: its indentation is kept, and continuation lines step in under the text. */
export function wrapLine(line: string, width: number, hangBy?: number): string[] {
	if (!line.trim()) return [""];
	const indent = /^\s*/.exec(line)![0].replace(/\t/g, "  ").slice(0, Math.floor(width / 3));
	const marker = /^(\d{1,2}\)|[-*•])\s+/.exec(line.trim());
	// A hang that would leave too little room for the text is not used.
	const by = hangBy !== undefined && hangBy <= width / 2 ? hangBy : marker ? visibleWidth(marker[0]) : 0;
	const hang = indent + " ".repeat(by);
	if (!by || hangBy === undefined) {
		const parts = wrapWords(line.trim(), Math.max(8, width - hang.length));
		return parts.map((p, i) => (i === 0 ? indent : hang) + p);
	}
	// Aligned columns: the first line uses the whole width, and only the rest moves in under the column.
	const [first = "", ...rest] = wrapWords(line.trim(), Math.max(8, width - indent.length));
	const tail = rest.length ? wrapWords(rest.join(" "), Math.max(8, width - hang.length)) : [];
	return [indent + first, ...tail.map((p) => hang + p)];
}

/**
 * The lines of an opened entry, wrapped to the width and set beside a bar in the entry's color. Recorded
 * text keeps its line breaks and indentation, long words are wrapped rather than cut, and code spans
 * are shown in the accent color.
 */
export function renderDetail(t: ThemeLike, lines: ReadonlyArray<DetailLine | string>, width: number, barColor = RULE): string[] {
	return renderLines(t, lines, width, `  ${t.fg(barColor, "┃")} `, 4);
}

/** renderDetail without the bar: the same sections as a whole tab (Overview). */
export function renderSections(t: ThemeLike, lines: ReadonlyArray<DetailLine | string>, width: number): string[] {
	return renderLines(t, lines, width, "", 0);
}

function renderLines(t: ThemeLike, lines: ReadonlyArray<DetailLine | string>, width: number, bar: string, barWidth: number): string[] {
	const room = Math.max(12, width - barWidth);
	const out: string[] = [];
	const push = (s: string) => out.push(bar + s);
	for (const item of lines) {
		const d = typeof item === "string" ? { text: item, style: "body" as const } : item;
		if (!d.text) push("");
		else if (d.style === "label") for (const l of wrapLine(d.text, room)) push(t.bold(t.fg("accent", l)));
		else if (d.style === "meta") for (const l of wrapLine(d.text, room)) push(t.fg("muted", l));
		else if (d.style === "row") for (const l of wrapLine(`  ${d.text}`, room, d.hang)) push(l);
		else
			for (const written of d.text.split("\n"))
				for (const piece of splitEnumeration(written))
					for (const l of wrapLine(`  ${piece}`, room)) push(l.replace(/`[^`\n]+`/g, (code) => t.fg("accent", code)));
	}
	// No empty line at the start or the end, and never two in a row.
	return out.filter((l, i) => l !== bar || (i > 0 && i < out.length - 1 && out[i - 1] !== bar));
}
