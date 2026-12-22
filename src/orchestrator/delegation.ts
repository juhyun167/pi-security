// Planner rounds as pi-subagents delegations: one foreground agent run per round, inside this pi
// process, with a fresh context. Its tools reach the review record through the planner bridge
// (src/child/planner-ext.ts), so no completion notice of pi-subagents reaches the front session and no
// second process or MCP server is started for a round.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { randomUUID } from "node:crypto";
import type { Usage } from "../core/runs.ts";
import type { RoundResult, RoundRunner } from "./rounds.ts";
import { registerRuntimeAgent, type RuntimeAgentDefinition } from "./subagents.ts";

export const PLANNER_AGENT = "security-planner";

const REQUEST_EVENT = "prompt-template:subagent:request";
const STARTED_EVENT = "prompt-template:subagent:started";
const RESPONSE_EVENT = "prompt-template:subagent:response";
const CANCEL_EVENT = "prompt-template:subagent:cancel";
/** pi-subagents answers a request at once (started, or a refusal); without it nothing ever would. */
const START_TIMEOUT_MS = 15_000;
/** pi-subagents' own deadline lies after ours, so a round that runs too long is stopped by pi-security, with its reason. */
const DEADLINE_MARGIN_MS = 60_000;

interface DelegationResponse {
	requestId?: string;
	status?: string;
	error?: string;
	runId?: string;
	model?: string;
	usage?: Partial<Usage>;
	providerDiagnostics?: { errorCount?: number; lastError?: { kind?: string; message?: string } };
}

export interface DelegationOptions {
	cwd: () => string;
	/** The planner agent as it is to run now (its instructions name the run's language and the workers' tools). */
	definition: () => RuntimeAgentDefinition;
	/** "provider/model" for the round; undefined: the agent's own (the session's model). */
	model: () => string | undefined;
	thinking: () => string | undefined;
}

function usageOf(u: Partial<Usage> | undefined): Usage | undefined {
	if (!u) return undefined;
	const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
	return { input: n(u.input), output: n(u.output), cacheRead: n(u.cacheRead), cacheWrite: n(u.cacheWrite), cost: n(u.cost), turns: n(u.turns) };
}

/** What a failed delegation says, with what pi-subagents saw of the model API. */
function failureText(r: DelegationResponse): string {
	const provider = r.providerDiagnostics?.lastError;
	const parts = [r.error || r.status || "unknown error", provider ? `model API: ${provider.kind ?? "error"}${provider.message ? ` (${provider.message})` : ""}` : ""];
	return parts.filter(Boolean).join("; ");
}

/** The model API returned an error during the round. */
function sawApiError(r: DelegationResponse): boolean {
	return (r.providerDiagnostics?.errorCount ?? 0) > 0 || !!r.providerDiagnostics?.lastError;
}

/**
 * pi-subagents fails a run whose last reply has no text. A planner round works through its tools and its
 * reply is not read, so such a round has ended normally. The same message with another stop reason
 * ("after terminal assistant stopReason …") is a real failure.
 */
const EMPTY_OUTPUT = /^Subagent produced no output(?: \(possible model cold-start or empty response\))?\.?$/;

function onlyEmptyOutput(r: DelegationResponse): boolean {
	return r.status === "failed" && !sawApiError(r) && EMPTY_OUTPUT.test((r.error ?? "").trim());
}

export class DelegationRunner implements RoundRunner {
	private readonly pi: ExtensionAPI;
	private readonly opts: DelegationOptions;
	private registration: { dispose(): void } | undefined;

	constructor(pi: ExtensionAPI, opts: DelegationOptions) {
		this.pi = pi;
		this.opts = opts;
	}

	dispose(): void {
		this.registration?.dispose();
		this.registration = undefined;
	}

	start(input: { runId: number; round: number; task: string; timeoutMs: number }): { cancel(): void; done: Promise<RoundResult> } {
		// Registered anew for every round: the agent's instructions follow the run (language, policy, tools of the workers).
		this.registration?.dispose();
		this.registration = undefined;
		const reg = registerRuntimeAgent(this.pi, PLANNER_AGENT, this.opts.definition());
		if (!reg.ok) throw new Error(`the planner agent could not be registered with pi-subagents (${reg.error})`);
		this.registration = { dispose: reg.dispose };

		const identity = { requestId: randomUUID(), ownerRunId: `pi-security-run-${input.runId}`, nodeId: `round-${input.round}` };
		const model = this.opts.model();
		const thinking = this.opts.thinking();
		let settle!: (r: RoundResult) => void;
		const done = new Promise<RoundResult>((resolve) => (settle = resolve));
		let finished = false;
		const offs: Array<(() => void) | void> = [];
		const finish = (r: RoundResult) => {
			if (finished) return;
			finished = true;
			clearTimeout(startTimer);
			for (const off of offs) off?.();
			settle(r);
		};
		const startTimer = setTimeout(() => finish({ status: "failed", error: "pi-subagents did not take the planner round (is pi-subagents installed and loaded?)" }), START_TIMEOUT_MS);
		startTimer.unref?.();
		offs.push(
			this.pi.events.on(STARTED_EVENT, (p) => {
				if ((p as DelegationResponse)?.requestId === identity.requestId) clearTimeout(startTimer);
			}),
		);
		offs.push(
			this.pi.events.on(RESPONSE_EVENT, (p) => {
				const r = p as DelegationResponse;
				if (r?.requestId !== identity.requestId) return;
				const usage = usageOf(r.usage);
				const common = { ...(usage ? { usage } : {}), ...(r.model ? { model: r.model } : {}), ...(r.runId ? { id: r.runId } : {}) };
				if (r.status === "completed" || onlyEmptyOutput(r)) finish({ status: "completed", ...common });
				else if (r.status === "cancelled" || r.status === "interrupted") finish({ status: "cancelled", ...common });
				else finish({ status: "failed", error: failureText(r), ...(sawApiError(r) ? { apiError: true } : {}), ...common });
			}),
		);
		this.pi.events.emit(REQUEST_EVENT, {
			...identity,
			agent: PLANNER_AGENT,
			task: input.task,
			context: "fresh",
			cwd: this.opts.cwd(),
			...(model ? { model } : {}),
			...(thinking ? { thinking } : {}),
			timeoutMs: input.timeoutMs + DEADLINE_MARGIN_MS,
			// Nobody answers a planner round: it has no supervisor to contact.
			intercomBridge: { mode: "off" },
			result: { kind: "text" },
		});
		return {
			cancel: () => {
				if (!finished) this.pi.events.emit(CANCEL_EVENT, identity);
			},
			done,
		};
	}
}
