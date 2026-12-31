// Classify why a worker run failed, from its retained session file (docs/DESIGN.md §13.6).
// The planner needs to tell an infrastructure failure (model API stalled or failed, a tool call that
// never returned) from a worker that simply ran out of time while working, because the right reaction
// differs: resume or re-dispatch unchanged versus narrowing the intent. A request the model declined is
// neither: the API works, and the same request would be declined again.
import { existsSync, readFileSync } from "node:fs";

export type FailureCause = "provider_stall" | "provider_error" | "model_error" | "model_refusal" | "tool_hang" | "timeout_working" | "ended_early" | "crash" | "unknown";

export interface WorkerDiagnosis {
	cause: FailureCause;
	/** One sentence for the planner. */
	detail: string;
	tool_calls: number;
	/** pi-security record calls (record_facts, report_finding, upsert_components, complete_intent). */
	record_calls: number;
	last_activity_at?: string;
	silent_seconds?: number;
	last_error?: string;
}

/** No model or tool progress for this long before the run ended counts as a stall. */
export const STALL_SECONDS = 300;

const RECORD_TOOLS = new Set(["record_facts", "report_finding", "upsert_components", "complete_intent"]);
const PROVIDER_ERROR =
	/timed? ?out|timeout|ECONNRESET|ETIMEDOUT|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|socket hang up|fetch failed|network|overloaded|rate.?limit|\b429\b|\b5\d\d\b|terminated|stream (?:ended|closed)|service unavailable/i;

/**
 * The provider's own stop reasons for a request that the model, or a filter in front of it, declined. pi
 * reports each as an error and keeps the reason (rawStopReason): "refusal", "incomplete.content_filter".
 */
const REFUSAL_STOP = /(?:^|\.)(?:refusal|content_filter(?:ed)?|sensitive|safety|prohibited_content|blocklist|spii|guardrail_intervened)$/i;
/** The same where only pi's message says it. */
const REFUSAL_MESSAGE = /\bmodel refused to\b|\bcontent_filter\b|\bprompt blocked\b/i;

interface Entry {
	at: number;
	role?: string;
	stopReason?: string;
	rawStopReason?: string;
	errorMessage?: string;
	toolCalls: string[];
}

function declined(e: Entry): boolean {
	return e.role === "assistant" && e.stopReason === "error" && (REFUSAL_STOP.test(e.rawStopReason ?? "") || REFUSAL_MESSAGE.test(e.errorMessage ?? ""));
}

function parse(sessionFile: string): Entry[] {
	const out: Entry[] = [];
	for (const line of readFileSync(sessionFile, "utf8").split("\n")) {
		if (!line.trim()) continue;
		let r: any;
		try {
			r = JSON.parse(line);
		} catch {
			continue;
		}
		const at = Date.parse(r.timestamp ?? "");
		if (!Number.isFinite(at)) continue;
		const m = r.type === "message" ? r.message ?? {} : {};
		const content = Array.isArray(m.content) ? m.content : [];
		out.push({
			at,
			role: r.type === "message" ? m.role : r.type,
			stopReason: m.stopReason,
			rawStopReason: m.rawStopReason,
			errorMessage: m.errorMessage,
			toolCalls: content.filter((c: any) => c?.type === "toolCall").map((c: any) => String(c.name ?? "")),
		});
	}
	return out;
}

const fmt = (ms: number) => new Date(ms).toISOString();

function callsOf(entries: Entry[]): { tool_calls: number; record_calls: number } {
	const names = entries.flatMap((e) => e.toolCalls);
	return { tool_calls: names.length, record_calls: names.filter((n) => RECORD_TOOLS.has(n)).length };
}

const workOf = (c: { tool_calls: number; record_calls: number }) => `${c.tool_calls} tool call(s), ${c.record_calls} record call(s)`;

/**
 * A worker whose run ended by itself without complete_intent. What it was asked is not settled, whatever
 * its last words are: some models decline a request in plain words and stop.
 */
export function diagnoseEarlyEnd(sessionFile: string | undefined): WorkerDiagnosis {
	const calls = callsOf(sessionFile && existsSync(sessionFile) ? parse(sessionFile) : []);
	return { cause: "ended_early", detail: `The worker ended without complete_intent. Work before that: ${workOf(calls)}.`, ...calls };
}

export function diagnoseWorker(sessionFile: string | undefined, input: { summary?: string; error?: string; endedAt?: number }): WorkerDiagnosis {
	const text = `${input.error ?? ""} ${input.summary ?? ""}`;
	const timedOut = /timed out|timeout/i.test(text);
	if (!sessionFile || !existsSync(sessionFile)) {
		return { cause: "unknown", detail: "The worker session file is not available, so the cause could not be determined.", tool_calls: 0, record_calls: 0 };
	}
	const entries = parse(sessionFile);
	// The runner writes an "aborted" assistant entry when it kills a run; it is not worker activity.
	let end = input.endedAt ?? Date.now();
	let i = entries.length - 1;
	while (i >= 0 && entries[i]!.role === "assistant" && entries[i]!.stopReason === "aborted") {
		end = Math.max(end, entries[i]!.at);
		i--;
	}
	if (input.endedAt === undefined && i < entries.length - 1) end = entries[entries.length - 1]!.at;
	const last = i >= 0 ? entries[i] : undefined;
	const base = callsOf(entries);
	if (!last) return { cause: timedOut ? "provider_stall" : "crash", detail: "The worker produced no activity before it ended.", ...base };
	const silent = Math.max(0, Math.round((end - last.at) / 1000));
	const common = { ...base, last_activity_at: fmt(last.at), silent_seconds: silent };
	const work = workOf(base);

	if (declined(last)) {
		return {
			cause: "model_refusal",
			detail: `The model declined a request of this worker ("${(last.errorMessage ?? last.rawStopReason ?? "").slice(0, 160)}"). Work before that: ${work}.`,
			last_error: last.errorMessage ?? last.rawStopReason,
			...common,
		};
	}
	if (last.role === "assistant" && last.stopReason === "error" && PROVIDER_ERROR.test(last.errorMessage ?? "")) {
		return {
			cause: "provider_error",
			detail: `The model API failed with "${(last.errorMessage ?? "").slice(0, 120)}" and retries did not recover. Work before that: ${work}.`,
			last_error: last.errorMessage,
			...common,
		};
	}
	// The model call failed for another reason (a refused key, no credit, a request the provider rejects):
	// not the work's difficulty either, and nothing a retry of the same request would cure.
	if (last.role === "assistant" && last.stopReason === "error") {
		return {
			cause: "model_error",
			detail: `The model call failed with "${(last.errorMessage ?? "unknown error").slice(0, 120)}". Work before that: ${work}.`,
			last_error: last.errorMessage ?? "unknown error",
			...common,
		};
	}
	if (silent >= STALL_SECONDS && last.role === "assistant" && last.toolCalls.length > 0) {
		return {
			cause: "tool_hang",
			detail: `A ${last.toolCalls.join(", ")} call started at ${fmt(last.at)} did not return for ${silent}s before the run ended. Work before that: ${work}.`,
			...common,
		};
	}
	if (silent >= STALL_SECONDS) {
		return {
			cause: "provider_stall",
			detail: `No model response for ${silent}s after ${fmt(last.at)} (model API stall). Work before that: ${work}.`,
			...common,
		};
	}
	if (timedOut) return { cause: "timeout_working", detail: `The worker was still working when its time limit ended the run. Work done: ${work}.`, ...common };
	return { cause: "crash", detail: `The worker ended without completing: ${text.trim().slice(0, 200) || "no error text"}. Work done: ${work}.`, ...common };
}

/** Causes outside the intent's own difficulty: the planner should resume or re-dispatch unchanged. */
export function isInfrastructureFailure(cause: FailureCause | undefined): boolean {
	return cause === "provider_stall" || cause === "provider_error" || cause === "model_error" || cause === "tool_hang";
}

/**
 * Causes that lie with the model API, not with this worker or its tools: every other worker and the
 * planner would meet the same, so the run pauses instead of going on (docs/DESIGN.md §35). A refusal is
 * not one of them: it is about one request, and the others go on.
 */
export function isModelApiFailure(cause: FailureCause | undefined): boolean {
	return cause === "provider_stall" || cause === "provider_error" || cause === "model_error";
}

/** The failure in a few words, for the pause's reason: the provider's message when there is one. */
export function failureWords(d: Pick<WorkerDiagnosis, "cause" | "last_error" | "silent_seconds">): string {
	const said = (d.last_error ?? "").replace(/\s+/g, " ").trim();
	if (said) return said.length > 140 ? `${said.slice(0, 139)}…` : said;
	return d.cause === "provider_stall" ? `no response${d.silent_seconds ? ` for ${d.silent_seconds}s` : ""}` : "no error text";
}
