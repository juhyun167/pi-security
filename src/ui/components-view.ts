// Components tab of the control panel (docs/DESIGN.md §24.7): every component recorded in this
// directory as a tree that folds, with the findings on each branch, a search, and an opened entry
// that shows what the component is and what was recorded about it.
import { matchesKey, truncateToWidth, visibleWidth } from "@earendil-works/pi-tui";
import { COMPONENT_KINDS } from "../core/components.ts";
import type { Db } from "../core/db.ts";
import { componentRecords, componentTree, type ComponentTreeRow, SEVERITIES, type Severity } from "../core/store.ts";
import { blank, type DetailLine, label, meta, pair, renderDetail, row, RULE, severityBadge, severityColor, severityText, type ThemeLike } from "./style.ts";

const CATEGORIES = ["web", "code", "mobile", "binary"] as const;
/** Columns kept at the right edge of every row: the severity label and the number of findings. */
const BADGE = 6;
const COUNT = 5;
const FACTS_SHOWN = 10;

interface TreeNode {
	c: ComponentTreeRow;
	children: TreeNode[];
	depth: number;
	/** Distinct findings on this component and everything under it. */
	findings: Map<number, Severity>;
	/** Number of components under it. */
	below: number;
}

interface Shown {
	node: TreeNode;
	/** Under a search: shown only because something below it matches. */
	context: boolean;
	open: boolean;
}

const worst = (severities: Iterable<Severity>): Severity | undefined => {
	let best: Severity | undefined;
	for (const s of severities) if (best === undefined || SEVERITIES.indexOf(s) < SEVERITIES.indexOf(best)) best = s;
	return best;
};

/** What a row calls the component: a quiet lead (method, location, kind) and the name. */
function naming(c: ComponentTreeRow): { lead: string; name: string } {
	const a = c.attrs as Record<string, unknown>;
	const str = (v: unknown) => (typeof v === "string" ? v : "");
	switch (c.kind) {
		case "web.endpoint":
			return str(a.method) && str(a.path) ? { lead: str(a.method).padEnd(6), name: str(a.path) } : { lead: "", name: c.name };
		case "web.parameter":
			return str(a.location) && str(a.name) ? { lead: str(a.location).padEnd(6), name: str(a.name) } : { lead: "", name: c.name };
		case "code.repository":
			return { lead: "repo", name: c.name };
		case "code.function":
		case "binary.function":
			return { lead: "fn", name: c.name };
		case "code.dependency":
			return { lead: "dep", name: c.name };
		case "mobile.component":
			return str(a.type) && str(a.name) ? { lead: str(a.type), name: str(a.name) } : { lead: "", name: c.name };
		default:
			return { lead: "", name: c.name };
	}
}

function buildTree(rows: ComponentTreeRow[]): TreeNode[] {
	const nodes = new Map<number, TreeNode>(rows.map((c) => [c.id, { c, children: [], depth: 0, findings: new Map(), below: 0 }]));
	const roots: TreeNode[] = [];
	for (const n of nodes.values()) {
		const parent = n.c.parent_id !== null ? nodes.get(n.c.parent_id) : undefined;
		if (parent && parent !== n) parent.children.push(n);
		else roots.push(n);
	}
	const key = (n: TreeNode) => {
		const { lead, name } = naming(n.c);
		// Kinds in their declared order (a repository before the dependencies beside it), then by name.
		return `${String(COMPONENT_KINDS.indexOf(n.c.kind)).padStart(2, "0")}\u0000${name.toLowerCase()}\u0000${lead}`;
	};
	const finish = (n: TreeNode, depth: number, seen: Set<number>): void => {
		n.depth = depth;
		for (const f of n.c.findings) n.findings.set(f.id, f.severity);
		// A parent chain that loops (bad data) is cut rather than followed.
		n.children = n.children.filter((c) => !seen.has(c.c.id));
		n.children.sort((x, y) => key(x).localeCompare(key(y)));
		for (const child of n.children) {
			finish(child, depth + 1, new Set([...seen, child.c.id]));
			for (const [id, s] of child.findings) n.findings.set(id, s);
			n.below += 1 + child.below;
		}
	};
	roots.sort((x, y) => key(x).localeCompare(key(y)));
	for (const r of roots) finish(r, 0, new Set([r.c.id]));
	return roots;
}

export interface ComponentsRender {
	/** Lines that stay above the list. */
	head: string[];
	body: string[];
	selectedLine: number;
	selectedEnd: number;
}

export class ComponentsView {
	private selected: number | undefined;
	/** Branches the user folded or unfolded; the others follow the default. */
	private folds = new Map<number, boolean>();
	private details = new Set<number>();
	private query = "";
	private typing = false;
	private order: number[] = [];
	private foldable = new Set<number>();
	private openNow = new Set<number>();

	/** True while keys are being typed into the search: the panel passes every key here first. */
	get capturing(): boolean {
		return this.typing;
	}

	/** True when Esc has something to undo here before it closes the panel. */
	get filtered(): boolean {
		return this.query !== "";
	}

	hint(shortcut: string, tabKeys: string): string {
		if (this.typing) return "type to search · ↑↓ select · Enter keep · Esc clear";
		return `↑↓ select · Space fold · Enter details · / search · ${tabKeys}/Tab tabs · ${this.query ? "Esc clear search" : `Esc/${shortcut} close`}`;
	}

	private move(delta: number): void {
		if (!this.order.length) return;
		const at = this.selected === undefined ? -1 : this.order.indexOf(this.selected);
		this.selected = this.order[Math.min(this.order.length - 1, Math.max(0, (at < 0 ? 0 : at) + (at < 0 ? 0 : delta)))];
	}

	/** Handles a key; false when the key is not this tab's. */
	key(data: string): boolean {
		const up = matchesKey(data, "up");
		const down = matchesKey(data, "down");
		if (this.typing) {
			if (matchesKey(data, "escape")) {
				this.query = "";
				this.typing = false;
			} else if (matchesKey(data, "enter") || data === "\n") this.typing = false;
			else if (matchesKey(data, "backspace" as never) || data === "\x7f" || data === "\b") this.query = [...this.query].slice(0, -1).join("");
			else if (up || down) this.move(up ? -1 : 1);
			else if (!data.startsWith("\x1b") && [...data].every((ch) => ch >= " " && ch !== "\x7f")) this.query += data;
			return true;
		}
		if (matchesKey(data, "escape") && this.query) this.query = "";
		else if (data === "/") this.typing = true;
		else if (up || data === "k") this.move(-1);
		else if (down || data === "j") this.move(1);
		else if (data === " ") {
			if (this.selected === undefined || !this.foldable.has(this.selected)) return true;
			this.folds.set(this.selected, !this.openNow.has(this.selected));
		} else if (matchesKey(data, "enter")) {
			if (this.selected === undefined) return true;
			if (this.details.has(this.selected)) this.details.delete(this.selected);
			else this.details.add(this.selected);
		} else return false;
		return true;
	}

	private rows(roots: TreeNode[]): Shown[] {
		const q = this.query.trim().toLowerCase();
		const out: Shown[] = [];
		if (q) {
			// A match keeps the branch above it on screen, so it is clear where it sits.
			// The locator is also tried without the port the scheme implies, as a URL is usually typed.
			const matches = (n: TreeNode) => {
				const locator = n.c.natural_key.toLowerCase();
				return n.c.name.toLowerCase().includes(q) || locator.includes(q) || locator.replace(/^(\S+ )?(https:\/\/[^/:]+):443|^(\S+ )?(http:\/\/[^/:]+):80/, "$1$2$3$4").includes(q);
			};
			const walk = (n: TreeNode): boolean => {
				const at = out.length;
				const self = matches(n);
				out.push({ node: n, context: !self, open: true });
				const below = n.children.map(walk).some(Boolean);
				if (!self && !below) out.length = at;
				else out[at]!.open = below;
				return self || below;
			};
			roots.forEach(walk);
			return out;
		}
		const walk = (n: TreeNode): void => {
			// Top-level entries start open, and so does every branch that leads to a finding.
			const leads = n.children.some((c) => c.findings.size > 0);
			const open = n.children.length > 0 && (this.folds.get(n.c.id) ?? (n.depth === 0 || leads));
			out.push({ node: n, context: false, open });
			if (open) n.children.forEach(walk);
		};
		roots.forEach(walk);
		return out;
	}

	private line(t: ThemeLike, s: Shown, width: number, isSelected: boolean): string {
		const { node } = s;
		const c = node.c;
		const quiet = s.context || !c.in_run;
		const base = (text: string) => (isSelected ? t.fg("accent", text) : quiet ? t.fg("dim", text) : text);
		const marker = node.children.length ? t.fg(isSelected ? "accent" : "muted", s.open ? "▾" : "▸") : " ";
		const { lead, name } = naming(c);
		// The part of the name the search matched stands out.
		const q = this.query.trim().toLowerCase();
		const at = q ? name.toLowerCase().indexOf(q) : -1;
		const shownName = at >= 0 ? `${base(name.slice(0, at))}${t.bold(t.fg("accent", name.slice(at, at + q.length)))}${base(name.slice(at + q.length))}` : base(name);
		const folded = node.children.length && !s.open ? t.fg("muted", `  (${node.below})`) : "";
		const left = `${"  ".repeat(node.depth)}${marker} ${lead ? `${t.fg(quiet && !isSelected ? "dim" : "muted", lead)} ` : ""}${shownName}${folded}`;

		const top = worst(node.findings.values());
		const own = worst(c.findings.map((f) => f.severity));
		// A tinted label is a finding on this very component; a plain one comes from below it.
		const badge = top ? (own === top ? severityBadge(t, top) : severityText(t, top)) : " ".repeat(BADGE);
		const count = node.findings.size ? (c.findings.length ? String(node.findings.size).padStart(COUNT) : t.fg("muted", String(node.findings.size).padStart(COUNT))) : " ".repeat(COUNT);
		const room = Math.max(8, width - 2 - BADGE - COUNT - 1);
		const clipped = truncateToWidth(left, room);
		return `${isSelected ? t.fg("accent", "› ") : "  "}${clipped}${" ".repeat(Math.max(0, room - visibleWidth(clipped)))} ${badge}${count}`;
	}

	private detail(t: ThemeLike, db: Db, node: TreeNode): DetailLine[] {
		const c = node.c;
		const records = componentRecords(db, c.id);
		const runs = [c.first_run_id ? `first recorded in run #${c.first_run_id}` : "", c.last_run_id && c.last_run_id !== c.first_run_id ? `last in run #${c.last_run_id}` : ""].filter(Boolean);
		const out: DetailLine[] = [meta([c.kind, `c${c.id}`, ...runs].join(" · ")), blank, label("Identity"), row(c.natural_key)];
		for (const [k, v] of Object.entries(c.attrs ?? {})) if (v !== undefined && v !== null && String(v) !== "" && String(v) !== c.natural_key) out.push(pair(t, k, typeof v === "object" ? JSON.stringify(v) : String(v)));
		if (records.findings.length) {
			out.push(blank, label("Findings"));
			for (const f of records.findings) out.push(row(`${severityBadge(t, String(f.severity))} #${f.seq} ${f.title}${t.fg("muted", ` · run #${f.run_id} · ${f.verification_status}`)}`));
		}
		if (records.facts.length) {
			out.push(blank, label("Facts"));
			for (const f of records.facts.slice(0, FACTS_SHOWN)) out.push(row(`${f.confidence === "observed" ? t.fg("success", "●") : t.fg("warning", "◐")} #${f.seq} ${f.title}${t.fg("muted", ` · run #${f.run_id}`)}`));
			if (records.facts.length > FACTS_SHOWN) out.push(row(t.fg("muted", `+${records.facts.length - FACTS_SHOWN} more`)));
		}
		if (!records.findings.length && !records.facts.length) out.push(blank, row(t.fg("muted", "No finding or fact names this component.")));
		if (records.set_aside) out.push(blank, meta(`${records.set_aside} dismissed or duplicate record(s) not shown`));
		return out;
	}

	render(t: ThemeLike, db: Db, runId: number | undefined, width: number): ComponentsRender {
		const all = componentTree(db, runId);
		const roots = buildTree(all);
		// In the order they are drawn: one category after the other.
		const shown = CATEGORIES.flatMap((category) => this.rows(roots.filter((r) => r.c.category === category)));
		this.order = shown.map((s) => s.node.c.id);
		this.foldable = new Set(shown.filter((s) => s.node.children.length && !this.query.trim()).map((s) => s.node.c.id));
		this.openNow = new Set(shown.filter((s) => s.open).map((s) => s.node.c.id));
		// A selection that left the list (folded away, filtered out) moves to the first entry, under a search the first match.
		if (this.selected === undefined || !this.order.includes(this.selected)) this.selected = (shown.find((s) => !s.context) ?? shown[0])?.node.c.id;

		const q = this.query.trim();
		const withFindings = all.filter((c) => c.findings.length).length;
		const dot = t.fg("muted", " · ");
		const head = [
			this.typing || q
				? `${t.fg("accent", "search: ")}${this.query}${this.typing ? t.fg("accent", "▏") : ""}${t.fg("muted", `  ${shown.filter((s) => !s.context).length} of ${all.length}`)}`
				: [`${all.length} ${t.fg("muted", "components")}`, ...(runId ? [`${all.filter((c) => c.in_run).length} ${t.fg("muted", `in run #${runId}`)}`] : []), `${withFindings} ${t.fg("muted", "with findings")}`].join(dot),
			"",
		];
		const body: string[] = [];
		let selectedLine = 0;
		let selectedEnd = 0;
		if (!all.length) body.push(t.fg("muted", "No components recorded yet. Workers register them as they map the target."));
		else if (!shown.length) body.push(t.fg("muted", `No component matches "${q}".`));
		for (const category of CATEGORIES) {
			const rows = shown.filter((s) => s.node.c.category === category);
			if (!rows.length) continue;
			if (body.length) body.push("");
			const title = `${t.bold(t.fg("accent", category))}  ${t.fg("muted", String(all.filter((c) => c.category === category).length))}`;
			const column = t.fg("muted", "findings");
			body.push(`${title}${" ".repeat(Math.max(1, width - visibleWidth(title) - visibleWidth(column)))}${column}`);
			for (const s of rows) {
				const id = s.node.c.id;
				const isSelected = id === this.selected;
				if (isSelected) selectedLine = body.length;
				body.push(this.line(t, s, width, isSelected));
				if (this.details.has(id)) {
					const own = worst(s.node.c.findings.map((f) => f.severity));
					// The opened entry sits under its row, at the row's depth.
					const indent = " ".repeat(Math.min(s.node.depth * 2, Math.floor(width / 4)));
					body.push(...renderDetail(t, this.detail(t, db, s.node), width - indent.length, own ? severityColor(own) : RULE).map((l) => indent + l));
				}
				if (isSelected) selectedEnd = body.length;
			}
		}
		return { head, body, selectedLine, selectedEnd };
	}
}
