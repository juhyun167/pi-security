// The run engine: the worker pump, worker completion, pause, refusals, and the end of a run. It knows
// neither pi nor how the planner runs: whatever the planner must be told goes through
// EngineHost.changed, which the controller hands to the planner's rounds (src/orchestrator/rounds.ts).
import { mkdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { PiSecurityConfig } from "../config.ts";
import { type Db, nowIso } from "../core/db.ts";
import { listBlocks } from "../core/policy-store.ts";
import { renderReport } from "../core/report.ts";
import { intentDirName, labelOf, nodeLabel } from "../core/refs.ts";
import { sessionModel, sessionUsage, setWorkerUsage } from "../core/runs.ts";
import {
	addEvent,
	claimNextQueued,
	continueHeldIntent,
	countOpenGoals,
	finalizeIntent,
	findIntentBySubagentRun,
	getNodeRow,
	getRun,
	getRunLanguage,
	heldIntents,
	holdIntent,
	intentCounts,
	intentSubagentRunIds,
	type IntentState,
	isLive,
	isPaused,
	listGoals,
	listIntents,
	markIntentResumed,
	MODEL_API_PAUSE,
	type NodeRow,
	queueIntents,
	recordAttention,
	recordSteer,
	requestCancel,
	requireResumable,
	RESUMABLE_STATES,
	ReviewError,
	type RunRow,
	type RunStatus,
	setHoldMode,
	setIntentSubagent,
	targetBlockers,
	targetQueue,
	targetUseOf,
	setReportPath,
	setRunPaused,
	setRunStatus,
	truncate,
} from "../core/store.ts";
import { endIda, ownedIda } from "../ida/processes.ts";
import { SERVER_VERSION } from "../mcp/server.ts";
import { RESTART_NOTE, workerTask } from "../prompts.ts";
import { labelPack } from "../report/label-pack.ts";
import { controlEventOf, WORKER_AGENT_PREFIX } from "./context-guard.ts";
import type { AsyncCompletePayload, SubagentsClient } from "./subagents.ts";
import { diagnoseEarlyEnd, diagnoseWorker, failureWords, isModelApiFailure, type WorkerDiagnosis } from "./worker-diagnosis.ts";

/** Refusals by one worker that make pi-security flag the intent for the planner. */
export const REFUSAL_ATTENTION_THRESHOLD = 5;
/** Intents of a run the model declined before the user is told that another model may be needed. */
export const DECLINED_BEFORE_ADVICE = 3;

export function plural(n: number, one: string, many = `${one}s`): string {
	return `${n} ${n === 1 ? one : many}`;
}

/** How the engine reaches pi and the planner. The controller implements it. */
export interface EngineHost {
	db(): Db | undefined;
	/** The run this session works on. */
	runId(): number | undefined;
	/** This session's pi session id. */
	sessionId(): string;
	/** The planner works on the run: it is live and not paused, and this session drives it. */
	active(): boolean;
	/** A planner round is in progress. */
	plannerBusy(): boolean;
	config(): PiSecurityConfig;
	cwd(): string;
	/** runs/<run> under pi-security's data directory. */
	runDir(runId: number): string;
	/** pi-security's IDA directory of this working directory. */
	idaRoot(): string;
	/** The agent of a new worker for an intent, and its pi-subagents extension bindings. */
	/**
	 * fingerprint: what the worker is launched with (agent, model, thinking, extensions, binding but the
	 * intent's own fields). A paused worker launched otherwise is not revived: a revived session keeps its launch.
	 */
	workerLaunch(run: RunRow, intent: NodeRow, artifactDir: string): { agent: string; extensionBindings: Record<string, unknown>; fingerprint?: string };
	/** Something the planner must be told: an intent ended or needs attention, or workers started. */
	changed(change: { intentId?: number; started?: number[] }): void;
	/** The run pauses: no planner round starts, and the one in progress is stopped. What it was told is told again after resume. */
	pausing(): void;
	/** The run ends. final: its last goal was just resolved by the round in progress, which ends by itself. */
	ending(final: boolean): void;
	/** Stop the front session's turn in progress, if any. */
	abortFront(): void;
	refresh(force: boolean): void;
	notify(text: string, level: "info" | "warning" | "error"): void;
	/** The run was paused because the model API or a planner round failed (auto mode tries to go on by itself). */
	failurePause?(reason: string): void;
	/** The run ended and its report (when not discarded) is written. final: the planner is told. */
	finished(input: { runId: number; status: RunStatus; reportPath: string; final: boolean; discard: boolean }): void;
}

export class Engine {
	private readonly host: EngineHost;
	readonly subagents: SubagentsClient;
	/** Worker run ids of the current run, including runs replaced by resume_intent. */
	readonly runToIntent = new Map<string, number>();
	private pumpChain: Promise<number[]> = Promise.resolve([]);
	/** The run is ending: nothing new starts and nothing more is told to the planner. */
	finishing = false;
	/** pause is stopping the workers (docs/DESIGN.md §31). */
	pausing = false;
	/** resume is sorting out what continues; the queue waits so held intents go first. */
	resuming = false;
	private lastBlockId = 0;
	private refusalFlagged = new Set<number>();
	private idaReapTimer: ReturnType<typeof setTimeout> | undefined;

	constructor(host: EngineHost, subagents: SubagentsClient) {
		this.host = host;
		this.subagents = subagents;
	}

	private get db(): Db | undefined {
		return this.host.db();
	}
	private get config(): PiSecurityConfig {
		return this.host.config();
	}
	private run(): RunRow | undefined {
		const db = this.db;
		const id = this.host.runId();
		return db && id ? getRun(db, id) : undefined;
	}
	private runDir(runId: number): string {
		return this.host.runDir(runId);
	}
	/** runs/<run>/intents/<intent number> (docs/DESIGN.md §33). */
	private artifactDir(intent: NodeRow): string {
		return join(this.runDir(intent.run_id), "intents", intentDirName(this.db!, intent));
	}

	/** Take up a run in this session: its workers' run ids and the refusal cursor. */
	enter(run: RunRow, blockCursor: number): void {
		this.finishing = false;
		this.runToIntent.clear();
		for (const i of listIntents(this.db!, run.id)) for (const rid of intentSubagentRunIds(i)) this.runToIntent.set(rid, i.id);
		this.lastBlockId = blockCursor;
		this.refusalFlagged.clear();
	}

	/** Every worker run id known for the current run. */
	workerRunIds(): Set<string> {
		return new Set(this.runToIntent.keys());
	}

	shutdown(): void {
		if (this.idaReapTimer) clearTimeout(this.idaReapTimer);
		this.idaReapTimer = undefined;
		this.runToIntent.clear();
	}

	// ── dispatch ──────────────────────────────────────────────────

	async dispatchIntents(ids: number[]): Promise<Record<string, unknown>> {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!Array.isArray(ids) || ids.length === 0) throw new ReviewError("intent_ids must list at least one intent");
		let result: ReturnType<typeof queueIntents>;
		try {
			result = queueIntents(this.db, run.id, ids);
		} catch (error) {
			// Usually ids guessed before add_intents returned: name the intents that can be dispatched.
			if (error instanceof ReviewError) throw new ReviewError(`${error.message}. ${this.openIntentsNote(run.id)}`);
			throw error;
		}
		const { queued, skipped } = result;
		const started = await this.pump();
		const counts = intentCounts(this.db, run.id);
		const db = this.db;
		const waiting = targetQueue(db, run.id).waiting.map((w) => `${labelOf(db, w.id)} (${w.use}) waits for ${w.for.map((id) => labelOf(db, id)).join(", ")}`);
		this.host.refresh(true);
		return {
			started,
			queued_waiting: listIntents(this.db, run.id, ["queued"]).map((i) => i.id),
			newly_queued: queued,
			// Held back by target_use, not by worker slots: they start by themselves when the named intents end.
			...(waiting.length ? { waiting_for_target: waiting } : {}),
			skipped,
			running: counts.running,
			capacity: this.config.maxWorkers,
			next: "The workers run in the background. Finish what else this round needs and end it; a later round is told what they recorded.",
		};
	}

	/** Usually numbers guessed before add_intents returned: name the intents that can be dispatched. */
	openIntentsNote(runId: number): string {
		const open = listIntents(this.db!, runId, ["open"]).map((i) => nodeLabel(i));
		return `Open intents: ${open.join(", ") || "none"}. Use the numbers add_intents returned, after it has returned.`;
	}

	pump(): Promise<number[]> {
		const next = this.pumpChain.then(() => this.pumpOnce()).catch(() => [] as number[]);
		this.pumpChain = next;
		return next;
	}

	private async pumpOnce(): Promise<number[]> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || isPaused(run) || this.finishing || this.resuming) return [];
		const started: number[] = [];
		while (intentCounts(db, run.id).running < this.config.maxWorkers) {
			const intent = claimNextQueued(db, run.id);
			if (!intent) break;
			if (await this.spawnWorker(run, intent)) started.push(intent.id);
		}
		return started;
	}

	private async spawnWorker(run: RunRow, intent: NodeRow): Promise<boolean> {
		const db = this.db!;
		const goals = (db.prepare("SELECT n.seq, n.title FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'serves'").all(intent.id) as Array<{
			seq: number;
			title: string;
		}>)
			.map((g) => `goal #${g.seq} ${g.title}`)
			.join("; ");
		const artifactDir = this.artifactDir(intent);
		mkdirSync(artifactDir, { recursive: true });
		const launch = this.host.workerLaunch(run, intent, artifactDir);
		// An intent held by a pause (docs/DESIGN.md §31): its interrupted worker's session is revived when it
		// can be; otherwise a new worker takes it over. A worker launched with other settings (pi-security.json
		// changed while the run was paused) is replaced too, so that the new settings apply to it.
		const hold = intent.body.hold as { mode?: string; run_id?: string | null; failure?: unknown } | undefined;
		const launchedWith = intent.body.subagent?.launch as string | undefined;
		const sameLaunch = !launchedWith || !launch.fingerprint || launchedWith === launch.fingerprint;
		if (hold?.mode === "session" && hold.run_id && sameLaunch) {
			const why = hold.failure ? "The review run was paused because the model API failed, and the user has resumed it" : "The user paused the review run and has resumed it";
			const revived = await this.subagents.resume(
				hold.run_id,
				`[pi-security] ${why}. Continue ${nodeLabel(intent)} where you stopped: finish what you were doing, record what you learn, and end with complete_intent.`,
			);
			if (revived.ok) {
				this.runToIntent.set(revived.runId, intent.id);
				continueHeldIntent(db, intent.id, { runId: revived.runId, asyncDir: revived.asyncDir, ...(launchedWith ? { launch: launchedWith } : {}) }, "session");
				return true;
			}
		}
		const task = workerTask({ runId: run.id, intentId: intent.seq, title: intent.title, objective: intent.body.objective, doneWhen: intent.body.done_when, method: intent.body.method, goals, language: getRunLanguage(db, run.id)?.name });
		const result = await this.subagents.spawn({
			agent: launch.agent,
			task: hold ? `${task}\n\n${RESTART_NOTE}` : task,
			cwd: this.host.cwd(),
			timeoutMs: this.config.workerTimeoutMinutes * 60_000,
			extensionBindings: launch.extensionBindings,
		});
		if (!result.ok) {
			finalizeIntent(db, intent.id, "failed", { completion: { success: false, summary: `worker could not be started: ${result.error}` } }, "system", "spawn failed");
			this.host.changed({ intentId: intent.id });
			return false;
		}
		this.runToIntent.set(result.runId, intent.id);
		const subagent = { runId: result.runId, asyncDir: result.asyncDir, ...(launch.fingerprint ? { launch: launch.fingerprint } : {}) };
		if (hold) continueHeldIntent(db, intent.id, subagent, "restart");
		else setIntentSubagent(db, intent.id, subagent);
		return true;
	}

	async stopIntent(intentId: number, reason: string): Promise<Record<string, unknown>> {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		const node = requestCancel(this.db, run.id, intentId, reason);
		if (node.state === "running") {
			const rid = node.body.subagent?.runId as string | undefined;
			if (rid) {
				const reply = await this.subagents.stop(rid);
				if (!reply.success) return { intent_id: intentId, state: "running", note: `stop request failed: ${reply.error?.message ?? "unknown"}` };
			}
			return { intent_id: intentId, state: "stopping", note: "The worker is being stopped; recorded results are kept." };
		}
		this.host.refresh(true);
		return { intent_id: intentId, state: node.state };
	}

	async steerIntent(intentId: number, message: string, from: "planner" | "user" = "planner"): Promise<Record<string, unknown>> {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		const node = getNodeRow(this.db, intentId);
		if (!node || node.run_id !== run.id || node.kind !== "intent") throw new ReviewError(`the intent does not exist in run #${run.id}`);
		const name = nodeLabel(node);
		if (node.state !== "running") throw new ReviewError(`${name} is ${node.state}; only running intents can be steered${RESUMABLE_STATES.includes(node.state as IntentState) ? " (use resume_intent)" : ""}`);
		const rid = node.body.subagent?.runId as string | undefined;
		if (!rid) throw new ReviewError(`${name} has no worker yet`);
		const reply = await this.subagents.steer(rid, `[pi-security planner, ${name}] ${from === "user" ? "(from the user) " : ""}${message}`);
		if (!reply.ok) throw new ReviewError(`the message could not be delivered: ${reply.error}`);
		recordSteer(this.db, intentId, message, reply.delivery);
		this.host.refresh(true);
		return {
			intent_id: intentId,
			delivery: reply.delivery,
			note: "The worker reads the message after its current tool call finishes; a running command is not interrupted.",
		};
	}

	async resumeIntent(intentId: number, message: string): Promise<Record<string, unknown>> {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		const { node, subagentRunId } = requireResumable(this.db, run.id, intentId);
		const name = nodeLabel(node);
		const running = intentCounts(this.db, run.id).running;
		if (running >= this.config.maxWorkers)
			throw new ReviewError(`all ${this.config.maxWorkers} worker slots are busy; resume it in a later round, or stop an intent first`);
		// A resumed worker does not pass through the queue, so its use of the target is checked here.
		const use = targetUseOf(node.body);
		const blockers = targetBlockers(this.db, run.id, use, intentId);
		if (blockers.length)
			throw new ReviewError(
				`${name} uses the target as ${use} and cannot run beside ${blockers.map((b) => `${nodeLabel(b)} (${targetUseOf(b.body)})`).join(", ")}; resume it in a later round, after ${blockers.length > 1 ? "they have" : "it has"} ended`,
			);
		// A revived session keeps its launch: one launched with settings changed since (pi-security.json was
		// edited while the run was paused, docs/DESIGN.md §31) would go on without them.
		const launchedWith = node.body.subagent?.launch as string | undefined;
		const now = launchedWith ? this.host.workerLaunch(run, node, this.artifactDir(node)).fingerprint : undefined;
		if (launchedWith && now && launchedWith !== now)
			throw new ReviewError(
				`${name}'s worker was launched with settings that have changed since (pi-security.json: model, sandbox, or worker options), and a resumed session keeps them. Create a new intent with parent_ids ["${name}"] instead; it can read this intent's artifact directory.`,
			);
		const text = `[pi-security planner] Continue ${name} in this session. ${message}
First record anything you already learned with record_facts, then continue until done_when, and finish with complete_intent.`;
		const reply = await this.subagents.resume(subagentRunId, text);
		if (!reply.ok)
			throw new ReviewError(
				`the worker session could not be resumed (${reply.error}). Create a new intent with parent_ids ["${name}"] instead; it can read this intent's artifact directory.`,
			);
		markIntentResumed(this.db, intentId, { runId: reply.runId, asyncDir: reply.asyncDir, ...(launchedWith ? { launch: launchedWith } : {}) }, message);
		this.runToIntent.set(reply.runId, intentId);
		this.host.refresh(true);
		return { intent_id: intentId, state: "running", next: "The worker continues in the background; a later round is told what it recorded." };
	}

	// ── worker events ─────────────────────────────────────────────

	/** A worker needs attention (a tool open for long, no activity): record it and tell the planner. */
	onControlEvent(payload: unknown): void {
		const db = this.db;
		const e = controlEventOf(payload);
		if (!db || !e?.runId || !this.host.active()) return;
		const intentId = this.runToIntent.get(e.runId) ?? findIntentBySubagentRun(db, e.runId)?.id;
		if (!intentId) return;
		const node = getNodeRow(db, intentId);
		if (!node || node.state !== "running" || node.body.subagent?.runId !== e.runId) return;
		const at = new Date(Number.isFinite(e.ts) ? Number(e.ts) : Date.now()).toISOString();
		if (node.body.attention?.at === at && node.body.attention?.reason === e.reason) return;
		const recorded = recordAttention(db, intentId, {
			reason: String(e.reason ?? "attention"),
			message: String(e.message ?? "the worker needs attention").replace(WORKER_AGENT_PREFIX, ""),
			at,
			...(e.currentTool ? { tool: e.currentTool } : {}),
			...(e.currentToolDurationMs ? { tool_seconds: Math.round(e.currentToolDurationMs / 1000) } : {}),
			...(e.elapsedMs ? { idle_seconds: Math.round(e.elapsedMs / 1000) } : {}),
			...(e.currentPath ? { path: e.currentPath } : {}),
		});
		if (recorded) {
			this.host.changed({ intentId });
			this.host.refresh(true);
		}
	}

	async onWorkerComplete(payload: AsyncCompletePayload): Promise<void> {
		const db = this.db;
		if (!db || !payload?.id) return;
		let intentId = this.runToIntent.get(payload.id);
		if (!intentId) {
			await new Promise((r) => setTimeout(r, 500));
			intentId = this.runToIntent.get(payload.id) ?? findIntentBySubagentRun(db, payload.id)?.id;
		}
		if (!intentId) return;
		const node = getNodeRow(db, intentId);
		this.recordWorkerUsage(node, payload.results?.[0]?.sessionFile);
		if (!node || node.state !== "running") return;
		// A late event from a worker session that resume_intent already replaced.
		if (node.body.subagent?.runId && node.body.subagent.runId !== payload.id) return;
		// Stopped from outside (pi-subagents' stop or interrupt), or ended while the run pauses: the
		// intent waits for resume instead of failing, and the planner is not woken (docs/DESIGN.md §31).
		const first0 = payload.results?.[0] as { stopped?: boolean; interrupted?: boolean; state?: string } | undefined;
		const interrupted = payload.state === "paused" || first0?.interrupted === true || first0?.state === "paused";
		const stopped = payload.stopped === true || payload.state === "stopped" || first0?.stopped === true || first0?.state === "stopped";
		// The model API failed for this worker (docs/DESIGN.md §35): its intent waits in its session instead
		// of failing, the planner is not woken, and the whole run pauses, as the others would meet the same.
		// A worker that fails the same way while the run pauses, or after, is held the same way.
		if (this.config.pauseOnProviderError && !node.body.cancel && !node.body.outcome?.outcome && !this.finishing && !interrupted && !stopped && payload.success !== true) {
			const first = payload.results?.[0];
			const diagnosis = diagnoseWorker(first?.sessionFile, { summary: String(payload.summary ?? ""), error: first?.error });
			if (isModelApiFailure(diagnosis.cause)) {
				const words = failureWords(diagnosis);
				holdIntent(db, intentId, "session", `${MODEL_API_PAUSE}: ${words}`, diagnosis);
				this.host.refresh(true);
				await this.pauseForFailure(`${MODEL_API_PAUSE} for the worker of ${nodeLabel(node)}: ${words}`);
				return;
			}
		}
		if (!node.body.cancel && !node.body.outcome?.outcome && !this.finishing && (interrupted || stopped || this.pausing || isPaused(this.run()))) {
			holdIntent(db, intentId, interrupted ? "session" : "restart", interrupted ? "its worker was interrupted" : "its worker was stopped");
			// A worker stopped from outside may have been killed in the middle of an IDA call (docs/DESIGN.md §34.6).
			const runId = this.host.runId();
			if (runId && intentCounts(db, runId).running === 0) this.scheduleIdaReap(5000, "after its workers were stopped");
			this.host.refresh(true);
			this.pauseIfStranded();
			return;
		}
		// Only complete_intent settles an intent. A worker that ends without it has failed, however its run
		// ended, so that its question is not taken for answered and the worker can be resumed.
		let state: IntentState;
		if (node.body.cancel) state = "cancelled";
		else if (node.body.outcome?.outcome) state = node.body.outcome.outcome as IntentState;
		else state = "failed";
		const first = payload.results?.[0];
		const diagnosis =
			state !== "failed" ? undefined : payload.success === true ? diagnoseEarlyEnd(first?.sessionFile) : diagnoseWorker(first?.sessionFile, { summary: String(payload.summary ?? ""), error: first?.error });
		const completion = {
			success: payload.success === true,
			state: payload.state,
			summary: truncate(String(payload.summary ?? first?.output ?? "").replace(WORKER_AGENT_PREFIX, ""), 2000),
			...(first?.error ? { error: truncate(first.error, 500) } : {}),
			...(first?.sessionFile ? { session_file: first.sessionFile } : {}),
			...(diagnosis ? { diagnosis } : {}),
		};
		finalizeIntent(db, intentId, state, { completion, attention: null }, "system", completion.summary.slice(0, 120));
		if (diagnosis?.cause === "model_refusal") this.tellDeclined(node, diagnosis);
		this.host.changed({ intentId });
		const started = await this.pump();
		if (started.length) this.host.changed({ started });
		const runId = this.host.runId();
		if (runId && intentCounts(db, runId).running === 0) this.scheduleIdaReap(15_000, "after the last worker ended");
		this.host.refresh(true);
	}

	/** The model declined a request of a worker: its intent alone ends, and the user is told, since nothing else shows it. */
	private tellDeclined(node: NodeRow, diagnosis: WorkerDiagnosis): void {
		const times = (
			this.db!.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'intent' AND json_extract(body, '$.completion.diagnosis.cause') = 'model_refusal'").get(node.run_id) as { c: number }
		).c;
		this.host.notify(
			`pi-security: the model declined a request of the worker of ${nodeLabel(node)}: ${failureWords(diagnosis)}. This intent failed; the other workers go on.${
				times >= DECLINED_BEFORE_ADVICE ? ` ${times} intents of this run ended this way: another model may be needed for them (set workerModel in pi-security.json, then pause and resume the run).` : ""
			}`,
			"warning",
		);
	}

	/** Worker tokens and cost from its session file, replaced in full each time it ends (docs/DESIGN.md §19.2). */
	recordWorkerUsage(node: NodeRow | undefined, sessionFile: string | undefined): void {
		if (!this.db || !node || !sessionFile) return;
		try {
			const usage = sessionUsage(sessionFile);
			if (usage) setWorkerUsage(this.db, node.run_id, node.id, sessionFile, usage, sessionModel(sessionFile));
		} catch {
			// informational only
		}
	}

	/** Running intents whose worker ended while nobody listened (another session, a restart) are settled. */
	async reconcileWorkers(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run) return;
		for (const intent of listIntents(db, run.id, ["running"])) {
			const rid = intent.body.subagent?.runId as string | undefined;
			if (!rid) {
				finalizeIntent(db, intent.id, "failed", { completion: { success: false, summary: "worker was never started (session ended during dispatch)" } }, "system", "lost");
				this.host.changed({ intentId: intent.id });
				continue;
			}
			const reply = await this.subagents.status(rid);
			const snapshot = (reply.data?.asyncSnapshot?.runs as Array<{ id: string; state: string }> | undefined)?.find((r) => r.id === rid);
			const state = snapshot?.state ?? reply.data?.details?.state;
			if (!reply.success && !snapshot) {
				await this.onWorkerComplete({ id: rid, success: false, state: "lost", summary: `worker status unavailable: ${reply.error?.message ?? "unknown"}` });
			} else if (state && !["queued", "running", "paused"].includes(state)) {
				await this.onWorkerComplete({ id: rid, success: state === "complete", state, summary: reply.data?.text ?? "" });
			}
		}
		await this.pump();
	}

	// ── IDA ───────────────────────────────────────────────────────

	/**
	 * IDA processes of this directory that no running worker needs any more (docs/DESIGN.md §34.6). IDA
	 * exits by itself when its last lease goes; one still running `delayMs` later with no worker running
	 * is held by a call that never ended (a worker killed in the middle of it). It is told to save and
	 * exit, and killed if it does not.
	 */
	scheduleIdaReap(delayMs: number, reason: string): void {
		if (this.idaReapTimer) clearTimeout(this.idaReapTimer);
		const runId = this.host.runId();
		this.idaReapTimer = setTimeout(() => {
			this.idaReapTimer = undefined;
			const db = this.db;
			const run = runId && db ? getRun(db, runId) : undefined;
			if (db && run && isLive(run) && intentCounts(db, run.id).running > 0) return;
			void this.reapIda(runId, reason);
		}, delayMs);
		this.idaReapTimer.unref?.();
	}

	async reapIda(runId: number | undefined, reason: string): Promise<void> {
		const root = this.host.idaRoot();
		try {
			const left = ownedIda(root);
			if (!left.length) return;
			const r = await endIda(left, root, 5000);
			if (this.db && runId && (r.terminated.length || r.killed.length))
				addEvent(
					this.db,
					runId,
					"ida_ended",
					"system",
					`IDA left running ${reason}: ${r.terminated.length ? `process ${r.terminated.join(", ")} saved and exited` : ""}${r.terminated.length && r.killed.length ? "; " : ""}${r.killed.length ? `process ${r.killed.join(", ")} was killed (changes since its last save are lost)` : ""}`,
				);
		} catch {
			// best effort: a process left here is found again at the next reap
		}
	}

	// ── pause (docs/DESIGN.md §31) ────────────────────────────────

	/** " 2 workers stopped, their sessions are kept." for a pause's notice; "" when no worker ran. */
	stoppedWords(running: number, kept: number): string {
		if (!running) return "";
		const sessions = kept < running ? ` (${kept} keep${kept === 1 ? "s its" : " their"} session)` : running === 1 ? ", its session is kept" : ", their sessions are kept";
		return ` ${plural(running, "worker")} stopped${sessions}.`;
	}

	/**
	 * Pause the live run of this session: the record first, then the planner's round and every worker.
	 * What the planner had not been told yet is kept for its first round after resume.
	 */
	async pauseLive(runId: number, actor: string, reason: string): Promise<{ running: number; kept: number }> {
		const db = this.db!;
		this.pausing = true;
		try {
			this.host.pausing();
			// The record first: a worker that ends while it is being paused is then read as paused, not failed.
			setRunPaused(db, runId, actor, reason);
			this.host.abortFront();
			// Every worker stops. One that already called complete_intent may still be writing its last
			// reply; it is stopped too, and its intent then ends with the outcome it reported, not held.
			const all = listIntents(db, runId, ["running"]);
			const finished = all.filter((i) => i.body.outcome?.outcome);
			const running = all.filter((i) => !i.body.outcome?.outcome);
			for (const i of running) holdIntent(db, i.id, "session", "with the run");
			await Promise.all(
				finished.map(async (i) => {
					const rid = i.body.subagent?.runId as string | undefined;
					if (rid && !(await this.subagents.interrupt(rid)).success) await this.subagents.stop(rid);
				}),
			);
			const results = await Promise.all(
				running.map(async (i) => {
					const rid = i.body.subagent?.runId as string | undefined;
					if (!rid) {
						setHoldMode(db, i.id, "restart");
						return "restart";
					}
					const reply = await this.subagents.interrupt(rid);
					if (reply.success) return "session";
					// A worker that cannot be interrupted is stopped; a new worker takes its intent over on resume.
					await this.subagents.stop(rid);
					setHoldMode(db, i.id, "restart");
					return "restart";
				}),
			);
			// Paused workers reopen their databases on resume; IDA is not kept running in between.
			this.scheduleIdaReap(5000, `when run #${runId} was paused`);
			this.host.refresh(true);
			return { running: running.length, kept: results.filter((r) => r === "session").length };
		} finally {
			this.pausing = false;
		}
	}

	/**
	 * The model API failed for the planner or a worker after pi's own retries (docs/DESIGN.md §35): the
	 * run pauses as with /security-review pause, so nothing keeps failing or spends tokens on it, and the
	 * user continues with /security-review resume once the cause is gone. Nothing resumes by itself.
	 */
	async pauseForFailure(reason: string): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || isPaused(run) || this.finishing || this.pausing || run.pi_session_id !== this.host.sessionId()) return;
		try {
			const { running, kept } = await this.pauseLive(run.id, "system", reason);
			this.host.notify(`pi-security: run #${run.id} paused: ${reason}.${this.stoppedWords(running, kept)} /security-review resume [message] continues it when the cause is gone.`, "warning");
			this.host.failurePause?.(reason);
		} catch (error) {
			this.host.notify(`pi-security: run #${run.id} could not be paused after a failure: ${error instanceof Error ? error.message : String(error)}`, "error");
		}
	}

	/**
	 * Workers stopped outside pi-security (pi-subagents' stop) leave their intents held; once none runs
	 * and no planner round is in progress, the run is paused like /security-review pause (docs/DESIGN.md §31).
	 */
	pauseIfStranded(): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || isPaused(run) || this.finishing || this.pausing || this.host.plannerBusy()) return;
		if (intentCounts(db, run.id).running > 0) return;
		if (!heldIntents(db, run.id).some((i) => !i.body.hold?.released)) return;
		this.host.pausing();
		setRunPaused(db, run.id, "user", "its workers were stopped");
		this.host.refresh(true);
		this.host.notify(`pi-security: run #${run.id} paused: its workers were stopped. /security-review resume [message] continues it.`, "info");
	}

	// ── refusals ──────────────────────────────────────────────────

	/** Flag sandbox failures and workers that keep hitting the policy, so the planner sees them. */
	checkRefusals(): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.host.active()) return;
		const fresh = listBlocks(db, run.id, { afterId: this.lastBlockId });
		if (fresh.length) this.lastBlockId = fresh[fresh.length - 1]!.id;
		for (const b of fresh) {
			if (b.action !== "sandbox" || !b.intent_id) continue;
			this.host.notify(`pi-security: the sandbox failed in the worker of ${labelOf(db, b.intent_id)}: ${b.reason}. Its commands are refused.`, "warning");
			this.host.changed({ intentId: b.intent_id });
		}
		const heavy = db
			.prepare(
				"SELECT intent_id, SUM(count) c FROM policy_blocks WHERE run_id = ? AND intent_id > 0 AND action <> 'sandbox' GROUP BY intent_id HAVING c >= ?",
			)
			.all(run.id, REFUSAL_ATTENTION_THRESHOLD) as Array<{ intent_id: number; c: number }>;
		for (const h of heavy) {
			if (this.refusalFlagged.has(h.intent_id)) continue;
			this.refusalFlagged.add(h.intent_id);
			const node = getNodeRow(db, h.intent_id);
			if (!node || node.state !== "running") continue;
			const targets = listBlocks(db, run.id, { intentId: h.intent_id })
				.slice(-3)
				.map((b) => `${b.action} ${b.target}`)
				.join(", ");
			if (
				recordAttention(db, h.intent_id, {
					reason: "policy_refusals",
					message: `the policy refused ${h.c} accesses by this worker (${targets}); it may be working outside the approved scope`,
					at: nowIso(),
				})
			)
				this.host.changed({ intentId: h.intent_id });
		}
	}

	// ── completion ────────────────────────────────────────────────

	async checkCompletion(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || this.finishing) return;
		// A run continued with an instruction is scoping with every earlier goal resolved: it ends only after
		// the user confirmed what the instruction adds (docs/DESIGN.md §32).
		if (run.status === "scoping") return this.host.refresh(false);
		if (listGoals(db, run.id).length > 0 && countOpenGoals(db, run.id) === 0) await this.finishRun("completed", "all goals resolved", true);
		else this.host.refresh(false);
	}

	/** End the run: stop workers, cancel pending intents, write the report, leave planner mode. */
	async finishRun(status: RunStatus, reason: string, final: boolean, opts: { discard?: boolean } = {}): Promise<string> {
		const db = this.db!;
		const runId = this.host.runId()!;
		this.finishing = true;
		this.host.ending(final);
		// The record is closed first, then every running worker is told to stop at the same time
		// (pi-subagents signals the worker's process group), so one slow reply does not delay the others.
		const stops: string[] = [];
		for (const intent of listIntents(db, runId, ["running", "queued", "open"])) {
			const rid = intent.body.subagent?.runId as string | undefined;
			if (intent.state === "running" && rid) stops.push(rid);
			finalizeIntent(db, intent.id, "cancelled", { cancel: { reason: `run ${status}: ${reason}` } }, "system", `run ${status}`);
		}
		setRunStatus(db, runId, status, status === "aborted" ? "user" : "system", reason);
		await Promise.allSettled(stops.map((rid) => this.subagents.stop(rid)));
		// Stopped workers close their IDA sessions; what is still running a few seconds later is ended.
		this.scheduleIdaReap(5000, `when run #${runId} ended`);
		if (opts.discard) {
			// The caller deletes the run; no report is written.
			this.host.finished({ runId, status, reportPath: "", final: false, discard: true });
			return "";
		}
		const reportFile = join(this.runDir(runId), "report.md");
		mkdirSync(this.runDir(runId), { recursive: true });
		writeFileSync(reportFile, renderReport(db, runId, { runDir: this.runDir(runId), version: SERVER_VERSION, labels: labelPack(db, getRunLanguage(db, runId)?.name) }));
		const shown = relative(this.host.cwd(), reportFile);
		setReportPath(db, runId, shown);
		this.host.finished({ runId, status, reportPath: shown, final, discard: false });
		return shown;
	}
}
