// Question dialog of pi-security (docs/DESIGN.md §21): a long text that scrolls, above a question and its
// choices that always stay on screen. Replaces pi's confirm and select dialogs, which print the whole text
// at once and push the choices off a terminal that is too short.
import type { Component, Focusable, TUI } from "@earendil-works/pi-tui";
import { Input, matchesKey, truncateToWidth, visibleWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";

import type { AskWeb } from "../core/asks.ts";
import { type DetailLine, FRAME, renderSections, RULE, type ThemeLike, wrapWords } from "./style.ts";

export interface DialogSpec {
	title: string;
	/** The text the user decides on. Scrolls when it does not fit. May be empty. */
	body: string;
	/**
	 * The same content drawn in titled sections, like the control panel's tabs. When given, the window
	 * shows it instead of body; body stays the plain text (what other front ends show, and what is recorded).
	 */
	sections?: (theme: ThemeLike) => DetailLine[];
	/** Asked right above the choices; always visible. */
	question?: string;
	choices: string[];
	/** List the choices one per line even when they would fit on one line. */
	vertical?: boolean;
	/** Choice selected at first (default 0). */
	initial?: number;
	/** Choice that Esc gives. Without it Esc gives no choice at all. */
	cancel?: number;
	/** After this choice, ask for one line of text in the same dialog, with the body still readable. */
	feedback?: { choice: number; prompt: string; /** The web UI does not send this choice without text. */ required?: boolean };
	/**
	 * Auto mode (docs/DESIGN.md §36): how this question is answered when nobody answers it in time: by
	 * the reviewer (src/orchestrator/auto.ts), or with a fixed answer (a login nobody is there for).
	 * Without it the question always waits for the user.
	 */
	auto?: { review: "rules" | "scope" | "question"; askedBy: "planner" | "front" } | { answer: DialogResult };
	/** Shown under the choices: that and when the question is answered automatically. */
	autoNote?: string;
	/** How the web UI shows this question in its own window, where that differs from the terminal (src/core/asks.ts). */
	web?: AskWeb;
}

export interface DialogResult {
	/** Index into choices; undefined when the dialog was dismissed without one. */
	choice: number | undefined;
	feedback?: string;
	/** Where the answer was given: in pi, in the web UI's window, or by auto mode's reviewer. */
	via?: "pi" | "web" | "auto";
	/** Auto mode: the reviewer's reason, and what it tells the one who asked. */
	reason?: string;
}

export const YES_NO = ["Yes", "No"];

/** Share of the terminal height the dialog may take (the overlay is opened with maxHeight 90%). */
const HEIGHT = 0.85;

function wrapBody(text: string, width: number): string[] {
	const out: string[] = [];
	for (const line of text.split("\n")) {
		if (!line.trim()) {
			out.push("");
			continue;
		}
		// Continuation lines keep the indentation of the line and step in a little further.
		const indent = /^\s*/.exec(line)![0].replace(/\t/g, "  ").slice(0, Math.floor(width / 3));
		const hang = `${indent}  `;
		const parts = wrapWords(line.trim(), Math.max(8, width - hang.length));
		parts.forEach((p, i) => out.push((i === 0 ? indent : hang) + p));
	}
	while (out.length && !out.at(-1)) out.pop();
	return out;
}

export class SecurityDialog implements Component, Focusable {
	readonly spec: DialogSpec;
	private tui: TUI;
	private theme: ThemeLike;
	private done: (result: DialogResult) => void;
	private selected: number;
	private scroll = 0;
	/** Number of body lines that have been on screen. */
	private seen = 0;
	private total = 0;
	private visible = 1;
	private input: Input | undefined;
	private closed = false;
	private _focused = false;

	constructor(tui: TUI, theme: ThemeLike, spec: DialogSpec, done: (result: DialogResult) => void) {
		this.tui = tui;
		this.theme = theme;
		this.spec = spec;
		this.done = done;
		this.selected = Math.min(Math.max(0, spec.initial ?? 0), spec.choices.length - 1);
	}

	get focused(): boolean {
		return this._focused;
	}
	set focused(value: boolean) {
		this._focused = value;
		if (this.input) this.input.focused = value;
	}

	invalidate(): void {}

	private finish(result: DialogResult): void {
		if (this.closed) return;
		this.closed = true;
		this.done(result);
	}

	private scrollBy(delta: number): boolean {
		const max = Math.max(0, this.total - this.visible);
		const next = Math.min(max, Math.max(0, this.scroll + delta));
		if (next === this.scroll) return false;
		this.scroll = next;
		return true;
	}

	private scrollKey(data: string): boolean {
		const page = Math.max(1, this.visible - 1);
		if (matchesKey(data, "pageUp" as never)) this.scrollBy(-page);
		else if (matchesKey(data, "pageDown" as never)) this.scrollBy(page);
		else if (matchesKey(data, "up")) this.scrollBy(-1);
		else if (matchesKey(data, "down")) this.scrollBy(1);
		else return false;
		return true;
	}

	private choose(index: number): void {
		const fb = this.spec.feedback;
		if (fb && fb.choice === index) {
			this.selected = index;
			this.input = new Input({ prompt: "> " });
			this.input.focused = this._focused;
			this.input.onSubmit = (value) => this.finish({ choice: index, feedback: value.trim() });
			return;
		}
		this.finish({ choice: index });
	}

	handleInput(data: string): void {
		if (this.closed) return;
		const n = this.spec.choices.length;
		if (this.input) {
			// Typing the feedback: the body still scrolls; Esc returns to the choices.
			if (matchesKey(data, "escape")) this.input = undefined;
			else if (!this.scrollKey(data)) this.input.handleInput(data);
			this.tui.requestRender();
			return;
		}
		const scrolls = this.total > this.visible;
		if (matchesKey(data, "escape")) {
			this.finish({ choice: this.spec.cancel });
			return;
		}
		if (matchesKey(data, "enter") || data === "\n") {
			this.choose(this.selected);
			if (this.closed) return;
		} else if (matchesKey(data, "left") || matchesKey(data, "shift+tab" as never)) this.selected = (this.selected - 1 + n) % n;
		else if (matchesKey(data, "right") || matchesKey(data, "tab")) this.selected = (this.selected + 1) % n;
		else if (/^[1-9]$/.test(data) && Number(data) <= n) this.selected = Number(data) - 1;
		else if (matchesKey(data, "home" as never) || data === "g") this.scrollBy(-this.total);
		else if (matchesKey(data, "end" as never) || data === "G") this.scrollBy(this.total);
		else if (data === " ") this.scrollBy(Math.max(1, this.visible - 1));
		else if (scrolls && (data === "k" || data === "j")) this.scrollBy(data === "k" ? -1 : 1);
		else if (scrolls) this.scrollKey(data);
		// Nothing to scroll: the arrow keys choose, as in pi's own dialogs.
		else if (matchesKey(data, "up") || data === "k") this.selected = Math.max(0, this.selected - 1);
		else if (matchesKey(data, "down") || data === "j") this.selected = Math.min(n - 1, this.selected + 1);
		this.tui.requestRender();
	}

	/** Choices on one line when they fit, else one per line. */
	private choiceLines(width: number): string[] {
		const t = this.theme;
		const cell = (c: string, i: number) => (i === this.selected ? t.bold(t.fg("accent", ` → ${c} `)) : `   ${c} `);
		const cells = this.spec.choices.map(cell);
		const row = cells.join(" ");
		return !this.spec.vertical && visibleWidth(row) <= width ? [row] : cells;
	}

	render(width: number): string[] {
		const t = this.theme;
		const inner = Math.max(20, width - 4);
		const rows = (this.tui as unknown as { terminal?: { rows?: number } }).terminal?.rows ?? 40;
		// The overlay is at most 90% of the terminal and keeps a margin of one line above and below.
		const budget = Math.max(6, Math.min(Math.floor(rows * HEIGHT), rows - 2));
		const body = this.spec.sections ? renderSections(t, this.spec.sections(t), inner) : wrapBody(this.spec.body ?? "", inner);
		this.total = body.length;

		// The part below the body is laid out first; the body gets the lines that remain.
		const fixed: string[] = [];
		if (this.spec.question) fixed.push(...wrapTextWithAnsi(t.bold(this.spec.question), inner));
		let hint: string;
		if (this.input) {
			fixed.push(t.fg("accent", `${this.spec.choices[this.selected]}: ${this.spec.feedback!.prompt}`), ...this.input.render(inner).slice(0, 1));
			hint = "Enter send · Esc back to the choices";
		} else {
			const choices = this.choiceLines(inner);
			fixed.push(...choices);
			// A list is chosen from with the up and down keys, unless they are needed to scroll the text.
			const keys = choices.length > 1 && body.length + fixed.length + 4 <= budget ? "↑↓" : "←→";
			hint = `${keys} choose · Enter confirm · Esc ${this.spec.cancel === undefined ? "cancel" : `= ${this.spec.choices[this.spec.cancel]}`}`;
		}
		if (this.spec.autoNote) fixed.push(...wrapTextWithAnsi(t.fg("warning", this.spec.autoNote), inner));
		// Frame: top border, separator (when there is a body), hint, bottom border. On a terminal too short
		// for everything the key hint goes first, then the start of the question; the choices always stay.
		const borders = 2 + (body.length ? 1 : 0);
		const showHint = budget >= borders + 1 + fixed.length + (body.length ? 1 : 0);
		const frame = borders + (showHint ? 1 : 0);
		const room = Math.max(1, budget - frame - (body.length ? 1 : 0));
		const kept = fixed.length > room ? [...fixed.slice(0, Math.max(0, room - 2)), ...fixed.slice(-Math.min(2, room))] : fixed;
		this.visible = Math.max(1, budget - frame - kept.length);
		this.scroll = Math.min(this.scroll, Math.max(0, body.length - this.visible));
		const shown = body.slice(this.scroll, this.scroll + this.visible);
		this.seen = Math.max(this.seen, Math.min(body.length, this.scroll + this.visible));
		const scrolls = body.length > this.visible;
		if (scrolls) hint = `↑↓ PgUp PgDn scroll · ${hint}`;

		const below = body.length - (this.scroll + shown.length);
		const unseen = body.length - this.seen;
		const position = scrolls
			? ` lines ${this.scroll + 1}-${this.scroll + shown.length} of ${body.length}${below ? ` · ↓ ${below} more` : " · end"}${unseen > 0 ? ` · ${unseen} not shown yet` : ""} `
			: "";
		// Same look as the control panel (docs/DESIGN.md §24): theme border and a quiet inner rule.
		const edge = t.fg(FRAME, "│");
		const pad = (s: string) => {
			const clipped = truncateToWidth(s, inner);
			return `${edge} ${clipped}${" ".repeat(Math.max(0, inner - visibleWidth(clipped)))} ${edge}`;
		};
		const rule = (left: string, label: string, right: string, labelColor = "muted", lineColor = FRAME) => {
			const text = truncateToWidth(label, inner);
			const styled = labelColor === "title" ? t.bold(t.fg("accent", text)) : t.fg(labelColor, text);
			return `${t.fg(FRAME, left)}${t.fg(lineColor, "─")}${styled}${t.fg(lineColor, `${"─".repeat(Math.max(0, inner - visibleWidth(text)))}─`)}${t.fg(FRAME, right)}`;
		};
		const color = (line: string) => (this.spec.sections ? line : /^\s*\+ /.test(line) ? t.fg("success", line) : /^\s*- /.test(line) && /^Changes from/m.test(this.spec.body) ? t.fg("error", line) : line);
		const lines = [
			rule("╭", ` ${this.spec.title} `, "╮", "title"),
			...shown.map((l) => pad(color(l))),
			// Lines the user has not had on screen yet are announced in the warning color, next to the choices.
			...(body.length ? [rule("├", position, "┤", unseen > 0 ? "warning" : "muted", RULE)] : []),
			...kept.map(pad),
			...(showHint ? [pad(t.fg("dim", hint))] : []),
			rule("╰", "", "╯"),
		];
		return lines.map((l) => truncateToWidth(l, width));
	}
}
