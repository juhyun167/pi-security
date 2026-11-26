// Per-request context trimming for the planner while a run is live (docs/DESIGN.md §8.2, device 3).
// Pure functions over the message list; the session history itself is never modified.
//  (a) only the newest pi-security wake keeps its full run state; older wakes keep their change list
//  (b) Norma-style MicroCompact: older results of re-runnable read tools are replaced by a marker
//  (c) pi-subagents completion notices for security workers are dropped (the wake message covers them)
//  (d) a call to an unknown tool whose name differs from a declared one only by the mcp__pi_security__
//      prefix gets the right name in its result (pi answers only "Tool ... not found")
import { staleWakeMessage } from "../prompts.ts";

export const WAKE_TYPE = "pi-security:wake";
export const WORKER_AGENT = "security-worker";
/** Workers whose policy allows the browser (docs/DESIGN.md §26.6). */
export const WORKER_BROWSER_AGENT = "security-worker-browser";
/** Workers whose policy allows IDA (docs/DESIGN.md §34.5), without and with the browser. */
export const WORKER_IDA_AGENT = "security-worker-ida";
export const WORKER_BROWSER_IDA_AGENT = "security-worker-browser-ida";
/** The worker agent for a combination of tools. */
export function workerAgentName(tools: { browser: boolean; ida: boolean }): string {
	return `${WORKER_AGENT}${tools.browser ? "-browser" : ""}${tools.ida ? "-ida" : ""}`;
}
/** Agent names at the start of pi-subagents messages and summaries about pi-security workers. */
export const WORKER_AGENT_PREFIX = /^security-worker(-browser)?(-ida)?(:\s*|\s+)/;
const WORKER_AGENTS = new Set([WORKER_AGENT, WORKER_BROWSER_AGENT, WORKER_IDA_AGENT, WORKER_BROWSER_IDA_AGENT]);
export const KEEP_RECENT_TOOL_RESULTS = 5;
export const COMPACTABLE_TOOLS = new Set([
	"read",
	"bash",
	"grep",
	"find",
	"ls",
	"mcp__pi_security__run_overview",
	"mcp__pi_security__list_facts",
	"mcp__pi_security__list_findings",
	"mcp__pi_security__list_components",
	"mcp__pi_security__get_component",
	"mcp__pi_security__get_node",
	"mcp__pi_security__get_worker_report",
	"mcp__pi_security__list_runs",
	"mcp__pi_security__get_run_overview",
	"mcp__pi_security__search_history",
]);
export const CLEARED_MARKER = "[Older tool result cleared by pi-security to save context; call the tool again if you need it.]";

type Msg = Record<string, any>;

export interface GuardOptions {
	hideWorkerNotifications: boolean;
	/** Planner-mode trimming (stale wakes, old tool results). Notice hiding applies regardless. */
	plannerMode?: boolean;
	/** subagent run ids of this run's workers */
	workerRunIds: ReadonlySet<string>;
	/** Planner mode: tools declared for the current agent run, for correcting misnamed calls (d). */
	declaredTools?: ReadonlySet<string>;
}

export const OWN_TOOL_PREFIX = "mcp__pi_security__";

/**
 * The declared tool a call to an unknown name meant, when the names differ only by pi-security's
 * prefix (docs/DESIGN.md §18.4): control tools have none, record tools need it.
 */
export function intendedTool(name: string, declared: ReadonlySet<string>): string | undefined {
	if (declared.has(name)) return undefined;
	const other = name.startsWith(OWN_TOOL_PREFIX) ? name.slice(OWN_TOOL_PREFIX.length) : `${OWN_TOOL_PREFIX}${name}`;
	return declared.has(other) ? other : undefined;
}

/** Text added to the result of a misnamed call. */
export function misnamedToolNote(called: string, intended: string): string {
	return `pi-security: there is no tool named ${called}. The tool is named ${intended} (${intended.startsWith(OWN_TOOL_PREFIX) ? "record tools have the prefix" : "control tools have no prefix"}); call ${intended}.`;
}

export const NOTIFY_TYPE = "subagent-notify";
export const CONTROL_NOTICE_TYPE = "subagent_control_notice";

/**
 * True for pi-subagents notices that concern only security workers: completion notices
 * (subagent-notify) and attention notices (subagent_control_notice). pi-security turns both into
 * its own wake message, so the planner never sees pi-subagents' generic recovery hints.
 */
export function isWorkerNotice(m: Msg, workerRunIds: ReadonlySet<string> = new Set()): boolean {
	if (m.role !== "custom" && m.role !== undefined) return false;
	const ours = (r: { agent?: string; runId?: string } | undefined) => !!r && ((r.agent !== undefined && WORKER_AGENTS.has(r.agent)) || (r.runId !== undefined && workerRunIds.has(r.runId)));
	if (m.customType === NOTIFY_TYPE) {
		const runs = m.details?.runs as Array<{ agent?: string; runId?: string }> | undefined;
		return Array.isArray(runs) && runs.length > 0 && runs.every(ours);
	}
	if (m.customType === CONTROL_NOTICE_TYPE) return ours(m.details?.event);
	return false;
}

export interface ControlNoticeEvent {
	type?: string;
	runId?: string;
	agent?: string;
	reason?: string;
	message?: string;
	ts?: number;
	currentTool?: string;
	currentToolDurationMs?: number;
	currentPath?: string;
	elapsedMs?: number;
}

/** The attention event carried by a pi-subagents control notice or control event payload. */
export function controlEventOf(payload: unknown): ControlNoticeEvent | undefined {
	const p = payload as { event?: ControlNoticeEvent; details?: { event?: ControlNoticeEvent } } | undefined;
	const e = p?.event ?? p?.details?.event;
	return e && typeof e === "object" && e.type === "needs_attention" && typeof e.runId === "string" ? e : undefined;
}

/** Returns a new list when something changed, otherwise undefined (keeps provider cache intact). */
export function guardContext(messages: Msg[], opts: GuardOptions): Msg[] | undefined {
	let changed = false;
	let out = messages;

	if (opts.hideWorkerNotifications) {
		// A notice stays when dropping it would leave an assistant reply followed by no input at all (the
		// end of the list or another assistant message): the provider rejects a request that ends with an
		// assistant message (docs/DESIGN.md §22). The rule looks only at the messages around the notice, so
		// the same history always gives the same result.
		const conversational = (m: Msg) => m.role !== "system" && !isWorkerNotice(m, opts.workerRunIds);
		const filtered = out.filter((m, i) => {
			if (!isWorkerNotice(m, opts.workerRunIds)) return true;
			const before = out.slice(0, i).findLast(conversational);
			const next = out.slice(i + 1).find((x) => x.role !== "system");
			const last = !next || !isWorkerNotice(next, opts.workerRunIds);
			return last && before?.role === "assistant" && (!next || next.role === "assistant");
		});
		if (filtered.length !== out.length) {
			out = filtered;
			changed = true;
		}
	}

	if (opts.plannerMode === false) return changed ? out : undefined;

	const wakeIdx: number[] = [];
	out.forEach((m, i) => {
		if (m.role === "custom" && m.customType === WAKE_TYPE) wakeIdx.push(i);
	});
	if (wakeIdx.length > 1) {
		out = out.map((m, i) => {
			if (!wakeIdx.includes(i) || i === wakeIdx[wakeIdx.length - 1]) return m;
			const stale = staleWakeMessage(m.details?.runId ?? 0, m.details?.changes ?? "");
			if (m.content === stale) return m;
			changed = true;
			return { ...m, content: stale };
		});
	}

	if (opts.declaredTools?.size) {
		const declared = opts.declaredTools;
		out = out.map((m) => {
			if (m.role !== "toolResult" || !m.isError || typeof m.toolName !== "string") return m;
			const content = m.content as Array<{ type: string; text?: string }> | undefined;
			if (content?.length !== 1 || content[0]?.text !== `Tool ${m.toolName} not found`) return m;
			const intended = intendedTool(m.toolName, declared);
			if (!intended) return m;
			changed = true;
			return { ...m, content: [...content, { type: "text", text: misnamedToolNote(m.toolName, intended) }] };
		});
	}

	const toolIdx: number[] = [];
	out.forEach((m, i) => {
		if (m.role === "toolResult" && COMPACTABLE_TOOLS.has(m.toolName)) toolIdx.push(i);
	});
	if (toolIdx.length > KEEP_RECENT_TOOL_RESULTS) {
		const clear = new Set(toolIdx.slice(0, toolIdx.length - KEEP_RECENT_TOOL_RESULTS));
		out = out.map((m, i) => {
			if (!clear.has(i)) return m;
			const content = m.content as Array<{ type: string; text?: string }> | undefined;
			if (content?.length === 1 && content[0]?.text === CLEARED_MARKER) return m;
			changed = true;
			return { ...m, content: [{ type: "text", text: CLEARED_MARKER }] };
		});
	}

	return changed ? out : undefined;
}
