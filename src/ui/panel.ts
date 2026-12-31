// Control panel overlay (docs/DESIGN.md §9.2, §19). A view over the DB: six tabs show one run (the
// Constraints tab also lets the user switch rules of engagement on and off), the Components tab shows
// what every run found the target to be made of, and the Runs tab lists every run of this directory
// (and deletes them).
import type { Component, TUI } from "@earendil-works/pi-tui";
import { matchesKey, truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";
import type { Db } from "../core/db.ts";
import { rulesOfEngagement } from "../core/overview.ts";
import { labelsOf, seqOf, seqsOf } from "../core/refs.ts";
import { allRuns, runUsage, type Usage } from "../core/runs.ts";
import { getEnforcement, getPolicy, listBlocks } from "../core/policy-store.ts";
import { INSPECTION_NOTES, needsInspection, type PolicyRule, ruleLine } from "../policy/policy.ts";
import {
	componentCounts,
	getNodeRow,
	getRun,
	getRunLanguage,
	getScope,
	intentCounts,
	listFacts,
	listFindings,
	listGoals,
	listIntents,
	listPlan,
	leadsOf,
	maxEventId,
	openLeadsOf,
	type RunRow,
	type NodeRow,
	severityCounts,
	derivedIntents,
	shownStatus,
	targetQueue,
	targetUseOf,
	workingMs,
	yieldedBy,
	listContinuations,
} from "../core/store.ts";
import { TARGET_USE_LABEL, waitsForWords } from "../core/target-use.ts";

import { ComponentsView } from "./components-view.ts";
import { blank, type DetailLine, FRAME, label, meta, pair, renderDetail, renderSections, row, RULE, section, severityBadge, severityColor, type ThemeLike, wrapWords } from "./style.ts";

// In reading order: the run at a glance, its progress, what it recorded, its rules, then every run.
// The keys are 1 to 8, as the number row has them from the left.
const TABS = ["Overview", "Plan", "Intents", "Facts", "Findings", "Components", "Constraints", "Runs"] as const;
const TAB_KEYS = `1-${TABS.length}`;
/** Tabs that are not about one run. */
const RUNLESS = new Set<string>(["Runs", "Components"]);
type Tab = (typeof TABS)[number];
export type PanelTab = Tab;

interface Item {
	line: string;
	detail: () => Array<DetailLine | string>;
	/** Theme color of the bar beside the opened detail (severity, state). */
	bar?: string;
	/** Constraints tab: what Space switches. */
	toggle?: { kind: "rule" | "advisory"; key: string; off: boolean };
	/** A heading or note between selectable rows; shown as is, never selected. */
	heading?: boolean;
}

/** What the panel may change, through the controller. Absent or not live: read-only. */
export interface ConstraintControl {
	/** True when runId is the live run of this session. */
	live: (runId: number) => boolean;
	apply: (change: { rules: Record<string, boolean>; advisories: Record<string, boolean> }) => { version?: number; error?: string };
	/** Runs tab: what deleting the run removes (shown in the yes/no prompt). */
	deletion?: (runId: number) => string;
	/** Runs tab: delete the run after the user answered yes. */
	remove?: (runId: number) => { message?: string; error?: string };
	/**
	 * This directory's web UI, shown in the box at the bottom: its addresses, whether this session or
	 * another pi session serves it.
	 */
	web?: () => WebEntry | undefined;
	/** The run chosen in the Runs tab, kept by the extension across panel openings (docs/DESIGN.md §32). */
	view?: { get: () => number | undefined; set: (runId: number | undefined) => void };
	/** Runs tab: pi-security's IDA directory, shared by all runs (docs/DESIGN.md §34.4); summary is undefined when there is none. */
	ida?: { summary: () => string | undefined; remove: () => { message?: string; error?: string } };
}

/** The web UI's addresses: on this machine, and from other hosts; pid when another pi session serves it. */
export type WebEntry = { url: string; network: string[]; pid?: number };

export function formatTokens(n: number): string {
	if (n < 1000) return String(n);
	if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
	return `${(n / 1_000_000).toFixed(1)}M`;
}

export function formatCost(n: number): string {
	if (!n) return "$0";
	return n >= 1 ? `$${n.toFixed(2)}` : `$${n.toFixed(3)}`;
}

/** Run time as "42m 18s" or "1h 02m". */
export function formatDuration(fromIso: string, toIso?: string | null): string {
	const ms = (toIso ? Date.parse(toIso) : Date.now()) - Date.parse(fromIso);
	if (!Number.isFinite(ms) || ms < 0) return "?";
	const s = Math.floor(ms / 1000);
	if (s < 3600) return `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, "0")}s`;
	return `${Math.floor(s / 3600)}h ${String(Math.floor((s % 3600) / 60)).padStart(2, "0")}m`;
}

function usageLine(u: Usage): string {
	const input = u.input + u.cacheRead + u.cacheWrite;
	return `in ${formatTokens(input)}${u.cacheRead ? ` (cached ${formatTokens(u.cacheRead)})` : ""} · out ${formatTokens(u.output)} · ${formatCost(u.cost)}`;
}

function localTime(iso: string | null | undefined): string {
	if (!iso) return "";
	const d = new Date(iso);
	if (Number.isNaN(d.getTime())) return iso;
	const p = (n: number) => String(n).padStart(2, "0");
	return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

const STATUS_COLOR: Record<string, string> = { scoping: "accent", active: "accent", paused: "muted", needs_attention: "warning", completed: "success", aborted: "dim" };

const INTENT_COLOR: Record<string, string> = { running: "accent", queued: "accent", done: "success", blocked: "warning", exhausted: "warning", failed: "error" };

const STATE_ICON: Record<string, string> = {
	open: "○",
	queued: "⧗",
	running: "▶",
	done: "✔",
	blocked: "■",
	exhausted: "◌",
	failed: "✕",
	cancelled: "–",
	met: "✔",
	abandoned: "–",
	pending: "○",
	in_progress: "▶",
	dropped: "✕",
};

/** Which queued intents wait for the target, and for which intents (by their numbers). */
function targetWaits(db: Db, runId: number): Map<number, number[]> {
	return new Map(targetQueue(db, runId).waiting.map((w) => [w.id, seqsOf(db, w.for)]));
}

/**
 * An intent's use of the target in its meta row, with the labels of the page (DESIGN.md §6.10, §8):
 * "Exclusive" and "Shared", and nothing for an intent that does not touch the target. In the list
 * (a theme is given) "Exclusive" is in the text color and "Shared" muted; pi's theme has no hue for
 * it. A queued intent names the intents it waits for.
 */
function targetWords(t: ThemeLike | undefined, i: NodeRow, waits?: Map<number, number[]>): string {
	const muted = (s: string) => (t ? t.fg("muted", s) : s);
	const use = i.body.target_use ? targetUseOf(i.body) : undefined;
	const shown = use === "exclusive" || use === "shared";
	const waitsFor = i.state === "queued" && !i.body.hold ? waits?.get(i.id) : undefined;
	return `${shown ? `${muted(" · ")}${use === "exclusive" ? TARGET_USE_LABEL[use] : muted(TARGET_USE_LABEL[use])}` : ""}${waitsFor ? muted(` · ${waitsForWords(waitsFor)}`) : ""}`;
}

function elapsed(fromIso: string | undefined, toIso?: string | null): string {
	if (!fromIso) return "";
	return minutes((toIso ? Date.parse(toIso) : Date.now()) - Date.parse(fromIso));
}

/** A run's working time: time paused is not counted (docs/DESIGN.md §31). */
function runElapsed(run: RunRow): string {
	return minutes(workingMs(run));
}

function minutes(ms: number): string {
	if (!Number.isFinite(ms) || ms < 0) return "";
	const m = Math.floor(ms / 60000);
	return m >= 60 ? `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}m` : `${String(m).padStart(2, "0")}m`;
}

/**
 * Wrap to the width; continuation lines start with `indent`. Colors set in the text carry over to the
 * lines it is wrapped into (wrapping word by word left only the first line colored).
 */
function wrap(text: string, width: number, indent = "  "): string[] {
	const out: string[] = [];
	for (const para of String(text ?? "").split("\n")) {
		if (!para.trim()) {
			out.push("");
			continue;
		}
		// The text's own indentation, which may stand after the code that sets its color.
		const lead = indent || /^(?:\x1b\[[0-9;]*m)*(\s*)/.exec(para)![1]!;
		wrapWords(para.replace(/^((?:\x1b\[[0-9;]*m)*)\s+/, "$1").trimEnd(), Math.max(8, width - lead.length)).forEach((l) => out.push(lead + l));
	}
	return out;
}

export class SecurityPanel implements Component {
	private tab: Tab = "Overview";
	/** Run chosen in the Runs tab for the other tabs; undefined shows the default (live or latest) run. */
	private localView: number | undefined;
	private get viewRunId(): number | undefined {
		return this.control?.view ? this.control.view.get() : this.localView;
	}
	private set viewRunId(runId: number | undefined) {
		if (this.control?.view) this.control.view.set(runId);
		else this.localView = runId;
	}
	/** Runs tab: run waiting for a yes/no answer to delete it. */
	private confirmDelete: number | undefined;
	/** Runs tab: the IDA directory is waiting for a yes/no answer to delete it. */
	private confirmIda = false;
	private runsStatus = "";
	private selected = 0;
	private expanded = new Set<string>();
	private scroll = 0;
	/** PgUp/PgDn moved the view away from the selection; it follows the selection again on the next selection key. */
	private manualScroll = false;
	private page = 10;
	private cursor = -1;
	private cache: string[] | undefined;
	private cacheWidth = 0;
	private cacheFrame = "";
	private timer: ReturnType<typeof setInterval>;
	private lastWeb: string | undefined;

	private readonly tui: TUI;
	private readonly theme: ThemeLike;
	private readonly db: () => Db | undefined;
	private readonly runId: () => number | undefined;
	private readonly shortcut: string;
	private readonly done: () => void;
	private readonly control: ConstraintControl | undefined;
	/** Constraints tab: switches made but not applied yet (true = off), for one policy version. */
	private pendingRules = new Map<string, boolean>();
	private pendingAdvisories = new Map<string, boolean>();
	private pendingVersion = 0;
	private constraintStatus = "";
	private lastItems: Item[] = [];
	private readonly components = new ComponentsView();

	constructor(
		tui: TUI,
		theme: ThemeLike,
		db: () => Db | undefined,
		runId: () => number | undefined,
		shortcut: string,
		done: () => void,
		control?: ConstraintControl,
		tab?: Tab,
	) {
		this.control = control;
		if (tab) this.tab = tab;
		this.tui = tui;
		this.theme = theme;
		this.db = db;
		this.runId = runId;
		this.shortcut = shortcut;
		this.done = done;
		this.timer = setInterval(() => this.refreshIfChanged(), 1000);
	}

	dispose(): void {
		clearInterval(this.timer);
	}

	/** Switch to a tab (e.g. /security-review runs while the panel is open). */
	show(tab: Tab): void {
		this.tab = tab;
		this.selected = 0;
		this.scroll = 0;
		this.confirmDelete = undefined;
		if (tab === "Runs") this.selectShownRun();
		this.invalidate();
		this.tui.requestRender();
	}

	/** The run the run tabs show: the one opened from the Runs tab while it exists, else the default. */
	private shownRunId(): number | undefined {
		const db = this.db();
		if (this.viewRunId !== undefined && db && getRun(db, this.viewRunId)) return this.viewRunId;
		this.viewRunId = undefined;
		return this.runId();
	}

	private selectShownRun(): void {
		const db = this.db();
		const shown = this.shownRunId();
		if (!db || shown === undefined) return;
		this.selected = Math.max(0, allRuns(db).findIndex((r) => r.id === shown));
	}

	invalidate(): void {
		this.cache = undefined;
	}

	private refreshIfChanged(): void {
		// The web UI's link changes once it is used or about to expire: redraw so the one shown works.
		const web = this.webKey();
		if (web !== this.lastWeb) {
			this.lastWeb = web;
			this.invalidate();
			this.tui.requestRender();
		}
		const db = this.db();
		const runId = RUNLESS.has(this.tab) ? undefined : this.shownRunId();
		if (!db || (!runId && !RUNLESS.has(this.tab))) return;
		try {
			const c = maxEventId(db, runId);
			if (c !== this.cursor) {
				this.cursor = c;
				this.invalidate();
				this.tui.requestRender();
			} else if (this.tab === "Overview" || this.tab === "Intents" || this.tab === "Runs") {
				// elapsed timers
				this.invalidate();
				this.tui.requestRender();
			}
		} catch {
			// DB busy or closed: try again next tick
		}
	}

	handleInput(data: string): void {
		if (this.confirmIda) {
			this.confirmIda = false;
			if (data === "y" || data === "Y") {
				const result = this.control?.ida?.remove() ?? { error: "not available here" };
				this.runsStatus = result.error ? `IDA data not deleted: ${result.error}` : (result.message ?? "IDA data deleted.");
			} else this.runsStatus = "IDA data kept.";
			this.invalidate();
			this.tui.requestRender();
			return;
		}
		if (this.confirmDelete !== undefined) {
			// Yes/no prompt: only y deletes; any other key keeps the run.
			const id = this.confirmDelete;
			this.confirmDelete = undefined;
			if (data === "y" || data === "Y") {
				const result = this.control?.remove?.(id) ?? { error: "deleting runs is not available here" };
				this.runsStatus = result.error ? `Not deleted: ${result.error}` : (result.message ?? `Run #${id} deleted.`);
			} else this.runsStatus = `Run #${id} kept.`;
			this.invalidate();
			this.tui.requestRender();
			return;
		}
		// Components tab: while the search is typed every key is text, and Esc first clears a search.
		if (this.tab === "Components" && (this.components.capturing || (this.components.filtered && matchesKey(data, "escape")))) {
			this.components.key(data);
			this.manualScroll = false;
			this.invalidate();
			this.tui.requestRender();
			return;
		}
		if (matchesKey(data, "escape") || data === "q" || matchesKey(data, this.shortcut as never)) {
			this.done();
			return;
		}
		const idx = TABS.indexOf(this.tab);
		let next: Tab | undefined;
		if (/^[1-9]$/.test(data) && Number(data) <= TABS.length) next = TABS[Number(data) - 1];
		else if (matchesKey(data, "tab") || matchesKey(data, "right")) next = TABS[(idx + 1) % TABS.length];
		else if (matchesKey(data, "shift+tab") || matchesKey(data, "left")) next = TABS[(idx + TABS.length - 1) % TABS.length];
		// Overview has nothing to select, so the arrow keys scroll it line by line.
		const up = matchesKey(data, "up") || data === "k";
		const lineScroll = this.tab === "Overview" && (up || matchesKey(data, "down") || data === "j");
		if (lineScroll || matchesKey(data, "pageUp") || matchesKey(data, "pageDown")) {
			this.manualScroll = true;
			this.scroll = Math.max(0, this.scroll + (lineScroll ? (up ? -1 : 1) : (matchesKey(data, "pageUp") ? -1 : 1) * Math.max(1, this.page - 1)));
			this.invalidate();
			this.tui.requestRender();
			return;
		}
		this.manualScroll = false;
		if (next) {
			this.tab = next;
			this.selected = 0;
			this.scroll = 0;
			this.runsStatus = "";
			if (next === "Runs") this.selectShownRun();
		} else if (this.tab === "Components") {
			if (!this.components.key(data)) return;
		} else if (matchesKey(data, "up") || data === "k") this.selected = Math.max(0, this.selected - 1);
		else if (matchesKey(data, "down") || data === "j") this.selected += 1;
		else if (this.tab === "Constraints" && (data === " " || data === "a" || data === "u")) this.constraintKey(data);
		else if (this.tab === "Runs" && (matchesKey(data, "enter") || data === "d")) this.runsKey(data === "d" ? "d" : "enter");
		else if (this.tab === "Runs" && data === "i" && this.control?.ida?.summary()) {
			this.confirmIda = true;
			this.runsStatus = "";
		}
		else if (matchesKey(data, "enter") || data === " ") {
			const key = `${this.tab}:${this.selected}`;
			if (this.expanded.has(key)) this.expanded.delete(key);
			else this.expanded.add(key);
		} else return;
		this.invalidate();
		this.tui.requestRender();
	}

	private runsKey(key: "enter" | "d"): void {
		const db = this.db();
		const run = db ? allRuns(db)[this.selected] : undefined;
		if (!db || !run) return;
		if (key === "enter") {
			this.viewRunId = run.id === this.runId() ? undefined : run.id;
			this.tab = "Overview";
			this.selected = 0;
			this.scroll = 0;
			this.runsStatus = "";
			return;
		}
		if (!this.control?.remove) {
			this.runsStatus = "Deleting runs is not available here.";
			return;
		}
		if (this.control.live(run.id)) {
			this.runsStatus = `Run #${run.id} is running in this session. Use /security-review stop and choose to delete it.`;
			return;
		}
		this.confirmDelete = run.id;
		this.runsStatus = "";
	}

	private pendingCount(): number {
		return this.pendingRules.size + this.pendingAdvisories.size;
	}

	private constraintKey(key: string): void {
		const shown = this.shownRunId();
		const editable = shown !== undefined && !!this.control?.live(shown);
		if (!editable) {
			this.constraintStatus = "Read-only: constraints can be changed only for the live run of this session.";
			return;
		}
		if (key === " ") {
			const t = this.lastItems.filter((i) => !i.heading)[this.selected]?.toggle;
			if (!t) return;
			const pending = t.kind === "rule" ? this.pendingRules : this.pendingAdvisories;
			// A second press takes the pending switch back.
			if (pending.has(t.key)) pending.delete(t.key);
			else pending.set(t.key, !t.off);
			this.constraintStatus = "";
		} else if (key === "u") {
			this.pendingRules.clear();
			this.pendingAdvisories.clear();
			this.constraintStatus = "";
		} else if (key === "a") {
			if (!this.pendingCount()) return;
			const result = this.control!.apply({ rules: Object.fromEntries(this.pendingRules), advisories: Object.fromEntries(this.pendingAdvisories) });
			if (result.error) this.constraintStatus = `Not applied: ${result.error}`;
			else {
				this.pendingRules.clear();
				this.pendingAdvisories.clear();
				this.constraintStatus = result.version ? `Applied as policy v${result.version}. In force now; the planner has been told.` : "";
			}
		}
	}

	render(width: number): string[] {
		const frameKey = this.theme.frameKey?.() ?? "";
		if (this.cache && this.cacheWidth === width && this.cacheFrame === frameKey) return this.cache;
		this.cacheFrame = frameKey;
		const t = this.theme;
		const inner = Math.max(20, width - 4);
		const db = this.db();
		const runId = this.shownRunId();
		const run = db && runId ? getRun(db, runId) : undefined;
		const body: string[] = [];
		let fixed: string[] = [];
		let head: string[] = [];
		let selectedLine = 0;
		let selectedEnd = 0;
		if (this.tab === "Components") {
			if (!db) body.push(t.fg("muted", "No review records in this directory yet."));
			else {
				const r = this.components.render(t, db, run?.id, inner);
				body.push(...r.body);
				({ head, selectedLine, selectedEnd } = r);
			}
		} else if (this.tab === "Runs") {
			const runs = db ? allRuns(db) : [];
			if (!runs.length) body.push(t.fg("muted", "No security review runs in this directory yet. Start one with /security-review <request>."));
			this.selected = Math.min(this.selected, Math.max(0, runs.length - 1));
			runs.forEach((r, i) => {
				if (i === this.selected) selectedLine = body.length;
				const line = this.runLine(db!, r);
				body.push(i === this.selected ? t.fg("accent", `› ${line}`) : `  ${line}`);
			});
			const sel = runs[this.selected];
			if (this.confirmIda) fixed = this.idaPrompt(inner);
			else if (db && sel) fixed = this.runDetail(db, sel, inner);
			else if (this.runsStatus) fixed = wrap(t.fg("accent", this.runsStatus), inner, "");
			const ida = this.confirmIda ? undefined : this.idaSummary();
			if (ida) fixed = [...fixed, ...wrap(`${t.bold(t.fg("accent", "IDA".padEnd(9)))}${ida}${t.fg("dim", " · i delete")}`, inner, " ".repeat(9))];
		} else if (!db || !run) body.push(t.fg("muted", "No security review run in this session. Start one with /security-review <request>."));
		else if (this.tab === "Overview") body.push(...this.overview(db, run.id, inner));
		else {
			const all = this.items(db, run.id);
			this.lastItems = all;
			const items = all.filter((i) => !i.heading);
			if (!items.length && !all.length) body.push(t.fg("muted", "Nothing recorded yet."));
			this.selected = Math.min(this.selected, Math.max(0, items.length - 1));
			all.forEach((item) => {
				if (item.heading) {
					body.push(...wrap(item.line, inner, ""));
					return;
				}
				const i = items.indexOf(item);
				const isSel = i === this.selected;
				if (isSel) selectedLine = body.length;
				// A long row wraps under its text instead of being cut at the window's edge.
				wrapWords(item.line, Math.max(8, inner - 6)).forEach((part, n) => body.push(n ? `      ${isSel ? t.fg("accent", part) : part}` : isSel ? t.fg("accent", `› ${part}`) : `  ${part}`));
				if (this.expanded.has(`${this.tab}:${i}`)) body.push(...renderDetail(t, item.detail(), inner, item.bar), "");
				if (isSel) selectedEnd = body.length;
			});
		}

		const rows = (this.tui as unknown as { terminal?: { rows?: number } }).terminal?.rows ?? 40;
		// The web UI's box at the bottom takes two lines (its rule and the address) when there is a control.
		const webBox = this.control?.web ? 2 : 0;
		const budget = Math.floor(rows * 0.85) - 6 - webBox;
		// Runs tab: the detail area never pushes the frame past the terminal. The list keeps three lines, and
		// a detail that is still too long loses its middle (its last line is the delete prompt's key hint).
		const room = Math.max(2, budget - 4);
		if (fixed.length > room) fixed = [...fixed.slice(0, room - 1), fixed.at(-1)!];
		const visible = Math.max(fixed.length ? 3 : 6, budget - (fixed.length ? fixed.length + 1 : 0) - head.length);
		this.page = visible;
		if (!this.manualScroll) {
			// The view follows the selection: an opened entry is shown whole when it fits, else from its first line.
			const end = Math.max(selectedEnd, selectedLine + 1);
			if (end > this.scroll + visible) this.scroll = end - visible;
			if (selectedLine < this.scroll) this.scroll = selectedLine;
		}
		this.scroll = Math.max(0, Math.min(this.scroll, Math.max(0, body.length - visible)));
		const shown = body.slice(this.scroll, this.scroll + visible);

		const viewing = this.viewRunId !== undefined && this.viewRunId !== this.runId() ? " · viewing" : "";
		const title = run ? ` pi-security · Run #${run.id} · ${shownStatus(run)} · ${runElapsed(run)}${viewing} ` : " pi-security ";
		// On a narrow window the other tabs lose letters, then their names, so the open tab is always readable.
		const tabBar = (short: number | undefined) =>
			TABS.map((name, i) => (name === this.tab ? t.bold(t.fg("accent", `[${i + 1} ${name}]`)) : t.fg("muted", short === 0 ? String(i + 1) : `${i + 1} ${short ? name.slice(0, short) : name}`))).join("  ");
		const tabs = [undefined, 4, 0].map(tabBar).find((bar) => visibleWidth(bar) <= inner) ?? tabBar(0);
		const below = body.length - Math.min(body.length, this.scroll + visible);
		const more = body.length > visible ? ` lines ${this.scroll + 1}-${body.length - below} of ${body.length}${below ? ` · ↓ ${below} more` : " · end"} ` : "";
		const hint =
			t.fg(
				"dim",
				this.confirmDelete !== undefined
					? "y delete · any other key keeps the run"
					: this.confirmIda
					? "y delete · any other key keeps the IDA data"
					: this.tab === "Components"
						? this.components.hint(this.shortcut, TAB_KEYS)
						: this.tab === "Runs"
						? `↑↓ select · Enter open in tabs · d delete · ${TAB_KEYS}/Tab switch · Esc/${this.shortcut} close`
						: this.tab === "Constraints"
							? `Space on/off · a apply · u undo · Enter details · Tab · Esc/${this.shortcut} close`
							: `${TAB_KEYS}/Tab tabs · ↑↓ select · Enter open · PgUp/PgDn scroll · Esc close`,
			);
		// Frame in the theme's border color and inner rules a step quieter; no background (docs/DESIGN.md §24).
		const edge = t.fg(FRAME, "│");
		const pad = (s: string) => {
			const clipped = truncateToWidth(s, inner);
			return `${edge} ${clipped}${" ".repeat(Math.max(0, inner - visibleWidth(clipped)))} ${edge}`;
		};
		const shownTitle = truncateToWidth(title, inner);
		const top = `${t.fg(FRAME, "╭─")}${t.bold(t.fg("accent", shownTitle))}${t.fg(FRAME, `${"─".repeat(Math.max(0, inner - visibleWidth(shownTitle)))}─╮`)}`;
		const sep = `${t.fg(FRAME, "├")}${t.fg(RULE, "─".repeat(inner + 2))}${t.fg(FRAME, "┤")}`;
		const lines = [
			top,
			pad(tabs),
			sep,
			...head.map((l) => pad(l)),
			...shown.map((l) => pad(l)),
			...(fixed.length ? [sep, ...fixed.map((l) => pad(l))] : []),
			// Where the view is in a list longer than the window, on the rule above the key hints.
			more ? `${t.fg(FRAME, "├")}${t.fg(RULE, "─")}${t.fg("muted", more)}${t.fg(RULE, "─".repeat(Math.max(0, inner + 1 - visibleWidth(more))))}${t.fg(FRAME, "┤")}` : sep,
			pad(hint),
			...(webBox ? [sep, pad(this.webLine())] : []),
			t.fg(FRAME, `╰${"─".repeat(inner + 2)}╯`),
		].map((l) => truncateToWidth(l, width));
		this.cache = lines;
		this.cacheWidth = width;
		return lines;
	}

	private webKey(): string | undefined {
		try {
			const w = this.control?.web?.();
			return w ? [w.url, ...w.network, w.pid ?? ""].join(" ") : undefined;
		} catch {
			return undefined;
		}
	}

	/**
	 * The web UI's own box under the key hints: its addresses while this or another pi session serves
	 * it (no key is needed), otherwise how to start it.
	 */
	private webLine(): string {
		const t = this.theme;
		let w: WebEntry | undefined;
		try {
			w = this.control?.web?.();
		} catch {
			w = undefined;
		}
		this.lastWeb = w ? [w.url, ...w.network, w.pid ?? ""].join(" ") : undefined;
		if (w) {
			const where = w.network.length ? `  ${t.fg("dim", "· other hosts:")} ${w.network.map((u) => t.fg("accent", u)).join(t.fg("dim", ", "))}` : "";
			const who = w.pid ? `  ${t.fg("dim", `· served by pi pid ${w.pid}`)}` : "";
			return `${t.bold("Web UI")}  ${t.fg("accent", w.url)}${where}${who}`;
		}
		return `${t.bold("Web UI")}  ${t.fg("muted", "off")}  ${t.fg("dim", "· start it with /security-review web")}`;
	}

	private runLine(db: Db, r: RunRow): string {
		const t = this.theme;
		const sev = severityCounts(db, r.id);
		const f = [
			sev.critical ? `${sev.critical}C` : "",
			sev.high ? `${sev.high}H` : "",
			sev.medium ? `${sev.medium}M` : "",
			sev.low ? `${sev.low}L` : "",
		].filter(Boolean);
		const status = t.fg(STATUS_COLOR[shownStatus(r)] ?? "muted", shownStatus(r).replace("_", " ").padEnd(15));
		const shown = r.id === this.shownRunId() ? t.fg("accent", " ◂") : "";
		return `#${String(r.id).padEnd(4)}${status} ${runElapsed(r).padStart(6)}  ${r.request.replace(/\s+/g, " ")}${f.length ? t.fg("muted", `  F ${f.join(" ")}`) : ""}${shown}`;
	}

	private idaSummary(): string | undefined {
		try {
			return this.control?.ida?.summary();
		} catch {
			return undefined;
		}
	}

	/** Runs tab: the yes/no prompt for deleting pi-security's IDA directory. */
	private idaPrompt(width: number): string[] {
		const t = this.theme;
		return [
			t.bold(t.fg("warning", "Delete pi-security's IDA data?")),
			...wrap(this.idaSummary() ?? "", width, ""),
			...wrap(
				"Removes the analysis copies, their IDA databases with every name and comment workers added, ida-mcp's logs of the Python calls, and the server's environment (prepared again on next use). Run records and reports stay.",
				width,
				"",
			),
			t.fg("accent", "Press y to delete it. Any other key keeps it."),
		];
	}

	/** Fixed area under the run list: the selected run's status and usage, or the delete prompt. */
	private runDetail(db: Db, r: RunRow, width: number): string[] {
		const t = this.theme;
		if (this.confirmDelete === r.id) {
			const live = ["scoping", "active", "needs_attention"].includes(r.status);
			return [
				t.bold(t.fg("warning", `Delete run #${r.id}?`)),
				...(live
					? wrap(t.fg("warning", `Run #${r.id} is still marked ${r.status} by another or an ended pi session. If that session is still running it, it will fail.`), width, "")
					: []),
				...wrap(this.control?.deletion?.(r.id) ?? "", width, ""),
				t.fg("accent", "Press y to delete it. Any other key keeps it."),
			];
		}
		const u = runUsage(db, r.id);
		const goals = listGoals(db, r.id);
		const sev = severityCounts(db, r.id);
		const ic = intentCounts(db, r.id);
		const facts = listFacts(db, { runId: r.id, limit: 1 }).total;
		const scope = getScope(db, r.id);
		// The same look as an opened entry, kept compact because this area takes lines from the list: a
		// title, then one row per topic with its name in the accent color. Long rows wrap instead of being cut.
		const name = (text: string) => t.bold(t.fg("accent", text.padEnd(9)));
		const more = (text: string) => t.fg("muted", `${" ".repeat(9)}${text}`);
		const language = getRunLanguage(db, r.id)?.name;
		const out = [
			`${t.bold(t.fg("accent", `Run #${r.id}`))} · ${t.fg(STATUS_COLOR[shownStatus(r)] ?? "muted", shownStatus(r))}${r.end_reason ? t.fg("muted", ` · ${r.end_reason}`) : ""}${language ? t.fg("muted", ` · ${language}`) : ""}`,
			`${name("Time")}started ${localTime(r.created_at)}${r.ended_at ? ` · ended ${localTime(r.ended_at)}` : ""} · ${r.ended_at ? "took" : "running for"} ${formatDuration(r.created_at, r.ended_at)}`,
		];
		if (!u.recorded) out.push(`${name("Usage")}${t.fg("muted", r.ended_at ? "not recorded (this run predates usage tracking)" : "nothing recorded yet")}`);
		else
			out.push(
				`${name("Usage")}${usageLine(u.total)}`,
				// Runs from before planner rounds have no front session: their one session was the planner.
				...(u.front.turns ? [more(`front session ${usageLine(u.front)} · ${u.front.turns} replies`)] : []),
				more(`planner ${usageLine(u.planner)} · ${u.planner.turns} replies`),
				more(`workers ${usageLine(u.workers)} · ${u.workerSessions} session(s)`),
			);
		const total = Object.values(ic).reduce((a, b) => a + b, 0);
		out.push(`${name("Results")}goals ${goals.filter((g) => g.state === "met").length}/${goals.length} met · findings ${sev.critical} critical, ${sev.high} high, ${sev.medium} medium, ${sev.low} low · facts ${facts} · intents ${total}`);
		if (scope?.targets.length) out.push(`${name("Targets")}${scope.targets.map((x) => `${x.kind} ${x.locator}`).join(" · ")}`);
		if (r.report_path) out.push(`${name("Report")}${r.report_path}`);
		const lines = out.flatMap((l) => wrap(l, width, "").map((part, n) => (n ? `${" ".repeat(9)}${part}` : part)));
		if (this.runsStatus) lines.push(...wrap(t.fg("accent", this.runsStatus), width, ""));
		return lines.map((l) => truncateToWidth(l, width));
	}

	/** The run at a glance, in the sections an opened entry uses (docs/DESIGN.md §24.4). */
	private overview(db: Db, runId: number, width: number): string[] {
		const t = this.theme;
		const run = getRun(db, runId)!;
		const scope = getScope(db, runId);
		const language = getRunLanguage(db, runId)?.name;
		const lines: DetailLine[] = [label("Request"), { text: run.request, style: "body" }, ...(language ? [pair(t, "language", language)] : [])];
		// The times the run was reopened with /security-review continue (docs/DESIGN.md §32).
		for (const c of listContinuations(db, runId)) {
			const state = c.confirmed_at ? (c.goal_ids.length ? `${c.goal_ids.length} goal(s) added` : "") : "waiting for your confirmation";
			lines.push(blank, label(`Continued ${localTime(c.at)}${t.fg("muted", ` from ${c.previous_status}${state ? ` · ${state}` : ""}`)}`), { text: c.message || t.fg("muted", "(no message)"), style: "body" });
		}
		lines.push(blank, label("Scope"));
		if (scope) {
			for (const x of scope.targets) lines.push(row(`${x.kind} ${x.locator}${x.notes ? t.fg("muted", `  ${x.notes}`) : ""}`));
			lines.push(pair(t, "modes", scope.modes.join(", ")));
			if (scope.in_scope.length) lines.push(pair(t, "in scope", scope.in_scope.join("; ")));
			if (scope.out_of_scope.length) lines.push(pair(t, "out of scope", scope.out_of_scope.join("; "), 14));
			if (scope.assumptions.length) lines.push(pair(t, "assumptions", scope.assumptions.join("; ")));
		} else lines.push(row(t.fg("muted", "not confirmed yet")));

		const roe = rulesOfEngagement(db, runId, { recent: 5 });
		lines.push(
			blank,
			label("Rules of engagement"),
			row(
				`${roe.policy_version ? `policy v${roe.policy_version}` : t.fg("warning", "no approved policy (all connections refused)")} · ${
					roe.sandbox === "disabled" ? t.fg("error", `⚠ sandbox NOT enforced (${roe.sandbox_disabled_reason})`) : t.fg("success", "sandbox enforced")
				}`,
			),
		);
		for (const r of roe.rules as string[]) lines.push(row(r));
		for (const a of roe.advisories as string[]) lines.push(row(t.fg("muted", `advisory (not enforced): ${a}`)));
		if (roe.refused.total) {
			lines.push(row(t.fg("warning", `refused ${roe.refused.total}:`)));
			for (const b of roe.refused.recent as string[]) lines.push(row(t.fg("muted", `  ${b}`)));
		}

		lines.push(blank, label("Goals"));
		const goals = listGoals(db, runId);
		if (!goals.length) lines.push(row(t.fg("muted", "none yet")));
		for (const g of goals) {
			const ev = labelsOf(db, (g.body.resolution?.evidence_ids as number[] | undefined) ?? []).join(", ");
			const icon = g.state === "met" ? t.fg("success", "✔") : g.state === "abandoned" ? t.fg("muted", "–") : "○";
			lines.push(row(`${icon} #${g.seq} ${g.title}${ev ? t.fg("muted", `  met by ${ev}`) : ""}`));
		}

		lines.push(blank, label("Workers"));
		const active = listIntents(db, runId, ["running", "queued"]);
		if (!active.length) lines.push(row(t.fg("muted", "none running")));
		for (const i of active)
			lines.push(
				row(
					`${i.state === "running" ? t.fg("accent", "▶") : "⧗"} #${i.seq} ${i.title}${i.state === "running" ? t.fg("muted", `  ${elapsed(i.body.started_at)}`) : t.fg("muted", i.body.hold ? " (paused)" : " (queued)")}${i.state === "running" && i.body.attention ? t.fg("warning", "  ⚠ needs attention") : ""}`,
				),
			);

		const sev = severityCounts(db, runId);
		const c = componentCounts(db, runId);
		const facts = listFacts(db, { runId, limit: 1 });
		const inferred = listFacts(db, { runId, limit: 1, confidence: "inferred" }).total;
		const ic = intentCounts(db, runId);
		lines.push(
			blank,
			label("Results"),
			pair(t, "findings", `${t.fg("error", `${sev.critical} critical`)} · ${t.fg("error", `${sev.high} high`)} · ${t.fg("warning", `${sev.medium} medium`)} · ${sev.low} low · ${sev.info} info`),
			pair(t, "facts", `${facts.total} (${inferred} inferred)`),
			pair(t, "intents", `done ${ic.done} · blocked ${ic.blocked} · exhausted ${ic.exhausted} · failed ${ic.failed} · cancelled ${ic.cancelled}`),
			pair(t, "components", `web ${c.web} · code ${c.code} · mobile ${c.mobile} · binary ${c.binary}`),
		);
		if (run.report_path) lines.push(blank, label("Report"), row(run.report_path));
		return renderSections(t, lines, width);
	}

	private items(db: Db, runId: number): Item[] {
		const t = this.theme;
		switch (this.tab) {
			case "Plan":
				return listPlan(db, runId).map((s) => ({
					line: `${STATE_ICON[s.status] ?? "○"} ${s.ord}. ${s.text}${s.intent_ids.length ? t.fg("muted", `  (${s.intent_ids.map((i) => `#${seqOf(db, i) ?? "?"}`).join(", ")})`) : ""}`,
					detail: () =>
						s.intent_ids.length
							? s.intent_ids.flatMap((id) => {
									const n = getNodeRow(db, id);
									return n ? [`#${n.seq} [${n.state}] ${n.title}`] : [];
								})
							: ["No intents linked."],
				}));
			case "Intents": {
				const order = ["running", "queued", "open", "blocked", "exhausted", "failed", "done", "cancelled"];
				const intents = listIntents(db, runId).sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || b.id - a.id);
				const waits = targetWaits(db, runId);
				return intents.map((i) => ({
					line: `${STATE_ICON[i.state] ?? "?"} #${i.seq} ${i.title} ${t.fg("muted", `${i.body.hold ? "paused" : i.state} · ${i.body.method}`)}${targetWords(t, i, waits)}${t.fg("muted", `${i.state === "running" ? ` · ${elapsed(i.body.started_at)}` : ""}${i.body.completion?.diagnosis ? ` · ${i.body.completion.diagnosis.cause}` : ""}`)}${i.state === "running" && i.body.attention ? t.fg("warning", " ⚠") : ""}`,
					bar: INTENT_COLOR[i.state] ?? RULE,
					detail: () => this.intentDetail(db, i),
				}));
			}
			case "Facts":
				return listFacts(db, { runId, limit: 100 }).facts.map((f) => ({
					line: `${f.confidence === "observed" ? "●" : "◐"} #${seqOf(db, f.id)} ${f.title} ${t.fg("muted", `intent #${seqOf(db, f.from_intent) ?? "?"}`)}`,
					bar: f.confidence === "observed" ? "success" : "warning",
					detail: () => {
						const n = getNodeRow(db, f.id)!;
						const components = this.componentNames(db, f.id);
						return [
							meta(`${n.body.confidence}${f.from_intent ? ` · from intent #${seqOf(db, f.from_intent)}` : ""}${n.created_at ? ` · ${localTime(n.created_at)}` : ""}`),
							...(components ? [meta(`About     ${components}`)] : []),
							...section("Detail", n.body.detail),
							...section("Evidence", n.body.evidence),
							...this.artifactLine(n),
						];
					},
				}));
			case "Findings":
				return listFindings(db, { runId }).map((f) => ({
					line: `${severityBadge(t, String(f.severity))} #${seqOf(db, f.id)} ${f.title} ${t.fg("muted", f.verification_status)}`,
					bar: severityColor(String(f.severity)),
					detail: () => {
						const n = getNodeRow(db, f.id)!;
						const comps = (f.affected_components as Array<{ kind: string; name: string }>).map((c) => `${c.kind}: ${c.name}`).join(" · ");
						const proves = (db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'proves'").all(f.id) as Array<{ dst: number }>).map((r) => `goal #${seqOf(db, r.dst)}`);
						const origin = [f.from_intent ? `intent #${seqOf(db, f.from_intent)}` : "", proves.length ? `proves ${proves.join(", ")}` : ""].filter(Boolean).join(" · ");
						const triage = n.body.triage as { duplicate_of?: number; reason?: string } | undefined;
						return [
							meta(`${f.severity} · ${f.category}${f.cwe ? ` · ${f.cwe}` : ""} · ${f.verification_status} (${f.verification_method})`),
							...(comps ? [meta(`Affected  ${comps}`)] : []),
							...(origin ? [meta(`Origin    ${origin}`)] : []),
							...(n.state !== "reported" ? [meta(`Triage    ${n.state}${triage?.duplicate_of ? ` of #${seqOf(db, triage.duplicate_of)}` : ""}${triage?.reason ? ` · ${triage.reason}` : ""}`)] : []),
							...section("Description", n.body.description),
							...section("Impact", n.body.impact),
							...section("Evidence", n.body.evidence),
							...this.artifactLine(n),
							...section("Verification", n.body.verification?.summary),
							...section("Remediation", n.body.remediation),
						];
					},
				}));
			case "Constraints":
				return this.constraints(db, runId);
			default:
				return [];
		}
	}

	private constraints(db: Db, runId: number): Item[] {
		const t = this.theme;
		const pv = getPolicy(db, runId);
		const heading = (line: string): Item => ({ line, detail: () => [], heading: true });
		if (!pv) return [heading(t.fg("warning", "No policy has been approved yet: every network connection from bash is refused."))];
		if (this.pendingVersion !== pv.version) {
			// A new version arrived (planner proposal approved, or applied here): pending switches referred to the old one.
			this.pendingRules.clear();
			this.pendingAdvisories.clear();
			this.pendingVersion = pv.version;
		}
		const editable = !!this.control?.live(runId);
		const sandboxOff = getEnforcement(db, runId)?.sandbox === "disabled";
		const blocks = listBlocks(db, runId);
		const refusedBy = (id: string) => blocks.filter((b) => b.rule_id === id && b.policy_version === pv.version).reduce((n, b) => n + b.count, 0);
		const box = (off: boolean, pending: boolean) => `${off ? "[ ]" : t.fg("success", "[x]")}${pending ? t.fg("warning", "*") : " "}`;
		const out: Item[] = [
			heading(
				`${t.bold(`Policy v${pv.version}`)} · ${sandboxOff ? t.fg("error", "sandbox NOT enforced") : t.fg("success", "sandbox enforced")}${needsInspection(pv.policy) ? ` · ${t.fg("accent", "HTTP inspection on")}` : ""}${editable ? "" : t.fg("muted", " · read-only")}`,
			),
			heading(t.fg("muted", `  ${pv.reason}`)),
			heading(""),
			heading(t.bold("Rules") + t.fg("muted", "  enforced: a matching deny wins, then a matching allow, otherwise denied")),
		];
		if (!pv.policy.rules.length) out.push(heading(t.fg("muted", "  (none: every connection is denied)")));
		for (const r of pv.policy.rules) {
			const off = this.pendingRules.get(r.id) ?? !!r.disabled;
			const pending = this.pendingRules.has(r.id);
			const text = ruleLine({ ...r, disabled: false });
			out.push({
				line: `${box(off, pending)} ${off ? t.fg("muted", `${text}  (off)`) : text}`,
				toggle: { kind: "rule", key: r.id, off },
				detail: () => this.ruleDetail(r, off, refusedBy(r.id)),
			});
		}
		out.push(heading(""), heading(t.bold("Advisories") + t.fg("muted", "  instructions to the model, NOT enforced")));
		if (!pv.policy.advisories.length) out.push(heading(t.fg("muted", "  (none)")));
		for (const a of pv.policy.advisories) {
			const off = this.pendingAdvisories.get(a) ?? pv.policy.advisories_off.includes(a);
			out.push({
				line: `${box(off, this.pendingAdvisories.has(a))} ${off ? t.fg("muted", `${a}  (off)`) : a}`,
				toggle: { kind: "advisory", key: a, off },
				detail: () => [off ? "Off: this advisory is not given to the planner or workers." : "On: the planner and workers are told to follow this. Nothing enforces it."],
			});
		}
		const other = blocks.filter((b) => !b.rule_id && b.action !== "sandbox").reduce((n, b) => n + b.count, 0);
		if (other) out.push(heading(""), heading(t.fg("muted", `Refused because no rule allowed it (default deny): ${other}`)));
		if (this.pendingCount())
			out.push(
				heading(""),
				heading(t.fg("warning", `${this.pendingCount()} change(s) marked * are not applied yet. Press a to apply: they take effect at once for the planner and every worker. Press u to undo.`)),
			);
		if (this.constraintStatus) out.push(heading(""), heading(t.fg("accent", this.constraintStatus)));
		if (needsInspection(pv.policy)) out.push(heading(""), ...INSPECTION_NOTES.map((n) => heading(t.fg("muted", n))));
		return out;
	}

	private ruleDetail(r: PolicyRule, off: boolean, refused: number): string[] {
		const effect =
			r.action === "ida.use"
				? r.effect === "allow"
					? "Gives workers dispatched while it is on IDA Pro (the ida_* tools). Their Python runs outside the sandbox, so the network rules do not reach it. Workers already running keep the tools they started with, but their IDA calls are refused while it is off."
					: "Refuses IDA for every worker, whatever other rules allow."
				: r.action === "browser.use"
				? r.effect === "allow"
					? "Gives workers dispatched while it is on a headless browser (the browser tool). Its traffic follows the network rules. Workers already running keep the tool they started with, but their browser commands are refused while it is off."
					: "Refuses the browser for every worker, whatever other rules allow."
				: r.action === "http.request"
				? r.effect === "allow"
					? "Allows matching HTTP(S) requests to this destination; other requests to it are refused unless another rule allows them."
					: "Refuses matching HTTP(S) requests to this destination, whatever other rules allow."
				: r.effect === "allow"
					? "Allows connections to this destination."
					: "Refuses connections to this destination, whatever other rules allow.";
		return [
			effect,
			off ? `Off: the rule is not applied. ${r.effect === "deny" ? "What it refused is now decided by the other rules." : "What only it allowed is now refused."}` : "On.",
			r.note ? `Source: ${r.note}` : "",
			refused ? `Refused by this rule in this policy version: ${refused}` : "",
		].filter(Boolean);
	}

	private componentNames(db: Db, nodeId: number): string {
		return (db.prepare("SELECT c.kind, c.name FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ? GROUP BY c.id ORDER BY c.id").all(nodeId) as Array<{ kind: string; name: string }>)
			.map((c) => `${c.kind}: ${c.name}`)
			.join(" · ");
	}

	private artifactLine(n: NodeRow): DetailLine[] {
		const paths = (n.body.artifact_paths ?? []) as string[];
		return paths.length ? [meta(`  artifacts: ${paths.join(", ")}`)] : [];
	}

	private intentDetail(db: Db, i: NodeRow): DetailLine[] {
		const recorded = yieldedBy(db, i.id)
			.map((r) => labelsOf(db, [r.id])[0])
			.join(", ");
		const followed = derivedIntents(db, i.id)
			.map((x) => `#${seqOf(db, x)}`)
			.join(", ");
		const open = new Set(openLeadsOf(db, i));
		const leads = leadsOf(i).map((l, n) => {
			const state = l.disposition ? `not pursued: ${l.disposition.reason}` : open.has(n + 1) ? "not followed up yet" : "followed up";
			return `- L${n + 1} ${l.title} (${l.evidence}) · ${state}`;
		});
		const history = [
			...((i.body.steers ?? []) as Array<{ at: string; message: string }>).map((m) => `- ${localTime(m.at)} steered: ${m.message}`),
			...((i.body.resumes ?? []) as Array<{ at: string; message: string; previous_state: string }>).map((r) => `- ${localTime(r.at)} resumed (was ${r.previous_state}): ${r.message}`),
		];
		const diagnosis = i.body.completion?.diagnosis as { cause: string; detail: string } | undefined;
		const body = (text: string): DetailLine => ({ text, style: "body" });
		return [
			meta(`${i.state} · ${i.body.method}${targetWords(undefined, i, targetWaits(db, i.run_id))}${i.body.started_at ? ` · ${elapsed(i.body.started_at, i.body.ended_at)}` : ""}${i.body.outcome ? ` · outcome: ${i.body.outcome.outcome}` : ""}`),
			...(recorded ? [meta(`Recorded  ${recorded}`)] : []),
			...(followed ? [meta(`Followed up by  ${followed}`)] : []),
			...(i.state === "running" && i.body.attention ? [blank, label("Needs attention"), body(`${i.body.attention.message} (${localTime(i.body.attention.at)})`)] : []),
			...(diagnosis ? [blank, label("Failure cause"), body(`${diagnosis.cause}: ${diagnosis.detail}`)] : []),
			...section("Objective", i.body.objective),
			...section("Done when", i.body.done_when),
			...(i.body.outcome ? section("Outcome", i.body.outcome.summary) : section("Worker output", i.body.completion?.summary)),
			...(leads.length ? [blank, label("Leads"), body(leads.join("\n"))] : []),
			...(history.length ? [blank, label("History"), body(history.join("\n"))] : []),
			...(i.body.completion?.session_file ? [blank, meta(`Worker session  ${i.body.completion.session_file}`)] : []),
		];
	}
}
