// Thin client for pi-subagents' process-local integration points:
// - RPC over pi.events (subagents:rpc:v1:*), used for spawn/stop/status/ping
// - runtime agent registration (pi-subagents:runtime-agent-register:v1)
// Field placement follows spikes/REPORT.md S2: executor fields go top-level in spawn params.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { randomUUID } from "node:crypto";

export const ASYNC_COMPLETE_EVENT = "subagent:async-complete";
export const ASYNC_STARTED_EVENT = "subagent:async-started";
const RPC_REQUEST = "subagents:rpc:v1:request";
const RPC_REPLY = "subagents:rpc:v1:reply:";
const RUNTIME_AGENT_REGISTER = "pi-subagents:runtime-agent-register:v1";

export interface RpcReply<T = any> {
	success: boolean;
	data?: T;
	error?: { code?: string; message?: string };
}

export class SubagentsClient {
	private readonly pi: ExtensionAPI;

	constructor(pi: ExtensionAPI) {
		this.pi = pi;
	}

	request<T = any>(method: string, params: unknown, timeoutMs = 30000): Promise<RpcReply<T>> {
		return new Promise((resolve) => {
			const requestId = randomUUID();
			let done = false;
			const off = this.pi.events.on(`${RPC_REPLY}${requestId}`, (reply) => {
				if (done) return;
				done = true;
				off();
				clearTimeout(timer);
				resolve(reply as RpcReply<T>);
			});
			const timer = setTimeout(() => {
				if (done) return;
				done = true;
				off();
				resolve({ success: false, error: { code: "timeout", message: `pi-subagents did not answer ${method} within ${timeoutMs} ms` } });
			}, timeoutMs);
			this.pi.events.emit(RPC_REQUEST, { version: 1, requestId, method, params });
		});
	}

	async available(): Promise<boolean> {
		const reply = await this.request("ping", {}, 3000);
		return reply.success === true && Array.isArray(reply.data?.methods) && reply.data.methods.includes("spawn");
	}

	async spawn(input: {
		agent: string;
		task: string;
		cwd: string;
		timeoutMs: number;
		model?: string;
		extensionBindings: Record<string, unknown>;
	}): Promise<{ ok: true; runId: string; asyncDir?: string } | { ok: false; error: string }> {
		const reply = await this.request("spawn", {
			agent: input.agent,
			task: input.task,
			cwd: input.cwd,
			timeoutMs: input.timeoutMs,
			...(input.model ? { model: input.model } : {}),
			extensionBindings: input.extensionBindings,
			// No supervisor answers a worker: the session that spawned it does not plan, and the planner's
			// rounds are not sessions a question can reach. Without the bridge the worker has no
			// contact_supervisor; a decision it cannot make ends its intent as blocked, and the planner answers
			// with resume_intent. A revived worker keeps this from its launch.
			intercomBridge: { mode: "off" },
		});
		const runId = reply.data?.details?.runId ?? reply.data?.details?.asyncId;
		if (!reply.success || typeof runId !== "string") {
			return { ok: false, error: reply.error?.message ?? reply.data?.text ?? "spawn failed" };
		}
		return { ok: true, runId, asyncDir: reply.data?.details?.asyncDir };
	}

	async stop(runId: string): Promise<RpcReply> {
		return this.request("stop", { id: runId }, 15000);
	}

	/**
	 * Pause a running worker: pi-subagents ends it gracefully and keeps its session, so resume can revive
	 * it later (docs/DESIGN.md §31). Unlike stop, the run stays resumable.
	 */
	async interrupt(runId: string): Promise<RpcReply> {
		return this.request("interrupt", { id: runId }, 15000);
	}

	async status(runId: string): Promise<RpcReply> {
		return this.request("status", { id: runId }, 15000);
	}

	/** Deliver a message to a running worker. Never pauses and revives the child (nonRecoveringSteer). */
	async steer(runId: string, message: string): Promise<{ ok: true; delivery: string } | { ok: false; error: string }> {
		const reply = await this.request("steer", { id: runId, message, mode: "steer" }, 15000);
		if (!reply.success) return { ok: false, error: reply.error?.message ?? reply.data?.text ?? "steer failed" };
		const d = reply.data?.details ?? reply.data ?? {};
		const delivery = String(d.deliveryStatus ?? d.results?.[0]?.deliveryStatus ?? reply.data?.deliveryStatus ?? "acknowledged");
		return { ok: true, delivery };
	}

	/**
	 * Revive a finished worker session with a follow-up message. The revived run keeps the original
	 * launch (model, tools, extension bindings) and gets a new run id.
	 */
	async resume(runId: string, message: string): Promise<{ ok: true; runId: string; asyncDir?: string } | { ok: false; error: string }> {
		const reply = await this.request("resume", { id: runId, message }, 30000);
		const details = reply.data?.details ?? {};
		const newId = details.runId ?? details.asyncId;
		if (!reply.success || typeof newId !== "string") return { ok: false, error: reply.error?.message ?? reply.data?.text ?? "resume failed" };
		return { ok: true, runId: newId, asyncDir: details.asyncDir };
	}
}

export interface RuntimeAgentDefinition {
	description: string;
	systemPrompt: string;
	tools?: string[];
	extensions?: string[];
	subagentOnlyExtensions?: string[];
	defaultAsync?: boolean;
	defaultContext?: "fresh" | "fork";
	defaultTimeoutMs?: number;
	inheritProjectContext?: boolean;
	inheritGlobalContext?: boolean;
	inheritSkills?: boolean;
	systemPromptMode?: "append" | "replace";
	model?: string;
	thinking?: string;
}

export function registerRuntimeAgent(
	pi: ExtensionAPI,
	name: string,
	definition: RuntimeAgentDefinition,
): { ok: true; dispose: () => void } | { ok: false; error: string } {
	const request: Record<string, any> = { version: 1, name, definition };
	pi.events.emit(RUNTIME_AGENT_REGISTER, request);
	const result = request.result as { ok: boolean; error?: Error; registration?: { dispose(): void } } | undefined;
	if (!result) return { ok: false, error: "pi-subagents is not installed or not ready" };
	if (!result.ok || !result.registration) return { ok: false, error: result.error?.message ?? "runtime agent registration failed" };
	const reg = result.registration;
	return { ok: true, dispose: () => reg.dispose() };
}

export interface AsyncCompletePayload {
	id?: string;
	success?: boolean;
	state?: string;
	stopped?: boolean;
	summary?: string;
	results?: Array<{ sessionFile?: string; output?: string; error?: string }>;
}
