// Pure decision rules used by the controller, kept free of pi APIs so they can be unit tested.

/** Minimal shape of pi.getAllTools() entries used here. */
export interface ToolInfoLike {
	name: string;
	exposure?: string;
	sourceInfo?: { path?: string };
}

/**
 * The web extension workers can load (docs/DESIGN.md §28.2): the extension file that registers
 * web_search in this session, and those of its web tools workers get. Built-in and inline tools
 * (no file to load) do not count.
 */
export function detectWebTools(tools: readonly ToolInfoLike[], names: readonly string[]): { extension: string; tools: string[] } | undefined {
	const search = tools.find((t) => t.name === names[0]);
	const path = search?.sourceInfo?.path;
	if (!path || path.startsWith("builtin:") || path.startsWith("<")) return undefined;
	return { extension: path, tools: names.filter((n) => tools.some((t) => t.name === n && t.sourceInfo?.path === path)) };
}

/**
 * True when every planner tool is registered and reachable. pi never unregisters MCP tools: a
 * withdrawn tool stays in getAllTools() with exposure "hidden", so presence alone is not readiness.
 */
export function plannerToolsReady(tools: readonly ToolInfoLike[], names: readonly string[]): boolean {
	const byName = new Map(tools.map((t) => [t.name, t]));
	return names.every((n) => {
		const t = byName.get(n);
		return !!t && t.exposure !== "hidden";
	});
}

export interface ToolSelectionInput {
	selected: readonly string[];
	planner: boolean;
	tools: readonly ToolInfoLike[];
	/** Tool names owned by pi-security in planner mode (MCP planner tools, control tools). */
	ownTools: readonly string[];
	/** The own tools of the current planner phase; the other own tools are left out. Default: all of ownTools. */
	phaseTools?: readonly string[];
	/** Prefix of pi-security MCP tools, removed outside planner mode even if not listed. */
	ownPrefix: string;
	/** Always-available tools the planner needs (ask_user_question). */
	extraPlannerTools: readonly string[];
	/** Tools the planner must not have (edit, write). */
	plannerDenied: readonly string[];
	/** Denied tools removed earlier, to restore outside planner mode. */
	removed: readonly string[];
}

/** Tool selection for one agent run: add pi-security tools in planner mode, remove them otherwise. */
export function selectTools(input: ToolSelectionInput): { selected: string[]; removed: string[] } {
	const reachable = new Set(input.tools.filter((t) => t.exposure !== "hidden").map((t) => t.name));
	const own = new Set(input.ownTools);
	if (input.planner) {
		const removed = [...input.removed];
		const phase = new Set(input.phaseTools ?? input.ownTools);
		const selected = input.selected.filter((n) => {
			if (input.plannerDenied.includes(n)) {
				if (!removed.includes(n)) removed.push(n);
				return false;
			}
			return phase.has(n) || !(own.has(n) || n.startsWith(input.ownPrefix));
		});
		for (const n of [...phase, ...input.extraPlannerTools]) if (reachable.has(n) && !selected.includes(n)) selected.push(n);
		return { selected, removed };
	}
	const selected = input.selected.filter((n) => !own.has(n) && !n.startsWith(input.ownPrefix));
	for (const n of input.removed) if (reachable.has(n) && !selected.includes(n)) selected.push(n);
	return { selected, removed: [] };
}

/**
 * Pending worker changes for the next wake message. The message is rendered only when it is
 * delivered, so it always shows the run state at delivery time; while the planner is busy
 * (thinking, running tools, or waiting for the user) nothing is sent.
 */
export class WakeQueue {
	private ids = new Set<number>();
	private started: number[] = [];

	add(intentId: number | undefined, started: readonly number[] = []): void {
		if (intentId !== undefined) this.ids.add(intentId);
		this.started.push(...started);
	}

	get pending(): boolean {
		return this.ids.size > 0 || this.started.length > 0;
	}

	take(): { ids: number[]; started: number[] } {
		const out = { ids: [...this.ids], started: [...new Set(this.started)] };
		this.ids.clear();
		this.started = [];
		return out;
	}

	clear(): void {
		this.ids.clear();
		this.started = [];
	}
}

const WORKER_CONTROL_ACTIONS = new Set(["steer", "resume", "stop", "interrupt", "cancel", "kill", "revive", "follow_up"]);

/** The control action and run reference of a subagent tool call, if it is a control call. */
export function subagentControlTarget(input: unknown): { action: string; id: string } | undefined {
	const i = (input ?? {}) as Record<string, any>;
	const o = (i.options ?? {}) as Record<string, any>;
	const action = String(i.action ?? o.action ?? "");
	if (!WORKER_CONTROL_ACTIONS.has(action)) return undefined;
	const id = String(i.id ?? i.runId ?? o.id ?? o.runId ?? "").trim();
	return id ? { action, id } : undefined;
}

/** True when ref names one of the given worker runs, by full id or by an unambiguous prefix. */
export function matchesWorkerRun(ref: string, runIds: Iterable<string>): boolean {
	const r = ref.trim();
	if (r.length < 4) return false;
	for (const id of runIds) if (id === r || id.startsWith(r)) return true;
	return false;
}
