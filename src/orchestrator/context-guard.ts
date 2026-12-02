// Per-request context adjustments for the front session while a run is live (docs/DESIGN.md §8.2, device 3).
// Pure functions over the message list; the session history itself is never modified.
//
// Rule: a message that was sent to the model once is sent with the same content in every later request.
// The provider caches a request by its prefix, and pi marks only the tools, the system prompt, and the
// last user message; rewriting an earlier message therefore makes the whole history after the system
// prompt be written to the cache again (docs/DESIGN.md §8.4). Whatever must be small is made small
// when it is created, never afterwards.
//
//  (c) pi-subagents completion notices for security workers are dropped (workers report to the planner's
//      rounds, which read the review record)
//  (d) a call to an unknown tool whose name differs from a declared one only by the mcp__pi_security__
//      prefix gets the right name in its result (pi answers only "Tool ... not found")
// Both give a message the same form from the first request that contains it.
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
type Msg = Record<string, any>;

export interface GuardOptions {
	hideWorkerNotifications: boolean;
	/** subagent run ids of this run's workers */
	workerRunIds: ReadonlySet<string>;
	/** Planner mode: tools declared for the current agent run, for correcting misnamed calls (d). */
	declaredTools?: ReadonlySet<string>;
	/**
	 * Notes already added by (d), by tool call id. A result keeps its note when the declared tools change
	 * later (another phase, the end of the run), so its content stays the same in every request.
	 */
	toolNotes?: Map<string, string>;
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
 * (subagent-notify) and attention notices (subagent_control_notice). pi-security tells the planner's
 * rounds about both from the review record, so the front session's model never sees pi-subagents'
 * generic recovery hints.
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

/** Returns a new list when something changed, otherwise undefined. Earlier messages keep their content (see the rule above). */
export function guardContext(messages: Msg[], opts: GuardOptions): Msg[] | undefined {
	let changed = false;
	let out = messages;

	if (opts.hideWorkerNotifications) {
		// A notice stays when dropping it would leave an assistant reply followed by no input at all (the
		// end of the list or another assistant message): the provider rejects a request that ends with an
		// assistant message (docs/DESIGN.md §22). The rule looks only at the messages around the notice, so
		// the same history always gives the same result.
		// A reply that was aborted or failed is not sent to the provider (pi leaves it out), so it counts
		// as absent here too. That is what a notice leaves behind when it started a turn that pi-security
		// stopped at once: the notice and an aborted, empty reply. Both stay out of the model's input.
		const unsent = (m: Msg) => m.role === "assistant" && (m.stopReason === "aborted" || m.stopReason === "error");
		const conversational = (m: Msg) => m.role !== "system" && !unsent(m) && !isWorkerNotice(m, opts.workerRunIds);
		const filtered = out.filter((m, i) => {
			if (!isWorkerNotice(m, opts.workerRunIds)) return true;
			const before = out.slice(0, i).findLast(conversational);
			const next = out.slice(i + 1).find((x) => x.role !== "system" && !unsent(x));
			const last = !next || !isWorkerNotice(next, opts.workerRunIds);
			return last && before?.role === "assistant" && (!next || next.role === "assistant");
		});
		if (filtered.length !== out.length) {
			out = filtered;
			changed = true;
		}
	}

	if (opts.declaredTools?.size || opts.toolNotes?.size) {
		const declared = opts.declaredTools;
		out = out.map((m) => {
			if (m.role !== "toolResult" || !m.isError || typeof m.toolName !== "string") return m;
			const content = m.content as Array<{ type: string; text?: string }> | undefined;
			if (content?.length !== 1 || content[0]?.text !== `Tool ${m.toolName} not found`) return m;
			const key = typeof m.toolCallId === "string" ? m.toolCallId : undefined;
			let note = key ? opts.toolNotes?.get(key) : undefined;
			if (!note) {
				const intended = declared?.size ? intendedTool(m.toolName, declared) : undefined;
				if (!intended) return m;
				note = misnamedToolNote(m.toolName, intended);
				if (key) opts.toolNotes?.set(key, note);
			}
			changed = true;
			return { ...m, content: [...content, { type: "text", text: note }] };
		});
	}

	return changed ? out : undefined;
}
