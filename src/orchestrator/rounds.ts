// Planner rounds: the stateless planner of a run. Whatever the planner must be told is collected as
// triggers; a round is a fresh agent run that gets the changes and the whole run state in one message,
// stores what it decides in the review record, and ends. Nothing of a round's conversation is kept.
//
// The module knows nothing about pi: a round is started through RoundRunner (pi-subagents' delegation
// in src/orchestrator/delegation.ts, a fake in tests).
import type { PiSecurityConfig } from "../config.ts";
import type { Db } from "../core/db.ts";
import { renderOverviewText, renderWakeChanges } from "../core/overview.ts";
import { nodeLabel } from "../core/refs.ts";
import { beginRound, endRound, openLeads, openRound, pendingRequests, renderNotes, setRoundSession } from "../core/rounds.ts";
import { addPlannerUsage, type Usage } from "../core/runs.ts";
import { maintainFolds } from "../core/digest.ts";
import { countOpenGoals, getRun, intentCounts, isLive, isPaused, listContinuations, listGoals, listIntents, MODEL_API_PAUSE, PLANNER_ROUND_FAILED, type RunRow, setRunStatus, truncate } from "../core/store.ts";
import { roundMessage, roundRequest, stallMessage } from "../prompts.ts";
import type { Engine } from "./engine.ts";

/** Rounds that end with goals open and nothing in progress before the user is told. */
export const MAX_STALL_INTERVENTIONS = 2;
/** A round that failed while pausing on model API errors is off is tried again after this long. */
export const FAILED_ROUND_RETRY_MS = 60_000;
/** Failed rounds in a row before the user is told (with pausing on model API errors off). */
export const MAX_FAILED_ROUNDS = 3;
/** Before a round is stopped, its tools' results tell the planner so for this long. */
export const ROUND_ENDING_MS = 60_000;

export interface RoundResult {
	status: "completed" | "failed" | "cancelled";
	error?: string;
	/** The round failed and the model API returned errors during it; other failures leave it out. */
	apiError?: boolean;
	usage?: Usage;
	model?: string;
	/** The runner's id of the agent run, for the record. */
	id?: string;
}

/** Starts one agent run of the planner. */
export interface RoundRunner {
	start(input: { runId: number; round: number; task: string; timeoutMs: number }): { cancel(): void; done: Promise<RoundResult> };
}

export interface RoundsHost {
	db(): Db | undefined;
	runId(): number | undefined;
	config(): PiSecurityConfig;
	engine(): Engine;
	runner(): RoundRunner;
	refresh(force: boolean): void;
	/** The run waits for the user (its status is needs_attention): the user and the front session are told why. */
	attention(runId: number, openGoals: number, reason: "stalled" | "rounds_failed", detail?: string): void;
	notify(text: string, level: "info" | "warning" | "error"): void;
	/** Auto mode is on for the run (docs/DESIGN.md §36): rounds are told that the user may be away. */
	auto?(): boolean;
	/** A round ended: older settled work may be folded into digests, in the background (src/core/digest.ts). */
	fold?(runId: number): void;
}

/** What the next round is told. */
class Triggers {
	ids = new Set<number>();
	started: number[] = [];
	notices: string[] = [];
	force = false;
	get pending(): boolean {
		return this.ids.size > 0 || this.started.length > 0 || this.notices.length > 0 || this.force;
	}
	take(): { ids: number[]; started: number[]; notices: string[] } {
		const out = { ids: [...this.ids], started: [...new Set(this.started)], notices: this.notices };
		this.clear();
		return out;
	}
	/** Put back what a round was told and did not get to act on. */
	restore(taken: { ids: number[]; started: number[]; notices: string[] }): void {
		for (const id of taken.ids) this.ids.add(id);
		this.started.unshift(...taken.started);
		this.notices.unshift(...taken.notices);
		this.force = true;
	}
	clear(): void {
		this.ids = new Set();
		this.started = [];
		this.notices = [];
		this.force = false;
	}
}

interface ActiveRound {
	/** Row id in planner_rounds. */
	id: number;
	n: number;
	runId: number;
	startedAt: number;
	timeoutMs: number;
	taken: { ids: number[]; started: number[]; notices: string[] };
	cancel: () => void;
	timeout?: ReturnType<typeof setTimeout>;
	/** Stopped because it ran too long. */
	cut?: boolean;
	/** Stopped because the run pauses or ends. */
	stopped?: boolean;
}

export class PlannerRounds {
	private readonly host: RoundsHost;
	private triggers = new Triggers();
	private roundTimer: ReturnType<typeof setTimeout> | undefined;
	private heartbeat: ReturnType<typeof setTimeout> | undefined;
	private round: ActiveRound | undefined;
	private starting = false;
	private stallCount = 0;
	private stallNote: string | undefined;
	private failed = 0;
	/** The lead of the next round, when it is the first one after the scope was confirmed. */
	private firstLead: string | undefined;

	constructor(host: RoundsHost) {
		this.host = host;
	}

	private get db(): Db | undefined {
		return this.host.db();
	}
	private get config(): PiSecurityConfig {
		return this.host.config();
	}

	/** The live run rounds work on: active or needing attention, not paused, and not ending. */
	private workingRun(): RunRow | undefined {
		const db = this.db;
		const id = this.host.runId();
		const run = db && id ? getRun(db, id) : undefined;
		const engine = this.host.engine();
		if (!run || !isLive(run) || isPaused(run) || engine.finishing) return undefined;
		return run.status === "active" || run.status === "needs_attention" ? run : undefined;
	}

	/** A round is in progress or about to start. */
	busy(): boolean {
		return !!this.round || this.starting;
	}

	/** The round in progress, for the status line. */
	current(): { round: number; startedAt: number } | undefined {
		return this.round ? { round: this.round.n, startedAt: this.round.startedAt } : undefined;
	}

	/** The round in progress is stopped in under a minute: its tools say so. */
	endingSoon(): boolean {
		const r = this.round;
		return !!r && Date.now() >= r.startedAt + r.timeoutMs - Math.min(ROUND_ENDING_MS, r.timeoutMs / 2);
	}

	pending(): boolean {
		return this.triggers.pending;
	}

	// ── run lifecycle ─────────────────────────────────────────────

	/** Take up a run in this session. A round the record still calls open belonged to a pi that is gone. */
	enter(run: RunRow): void {
		const db = this.db;
		this.stopTimers();
		this.stallCount = 0;
		this.stallNote = undefined;
		this.failed = 0;
		this.firstLead = undefined;
		if (!db) return;
		const open = openRound(db, run.id);
		if (open && open.id !== this.round?.id) {
			endRound(db, open.id, "interrupted");
			if (run.status !== "scoping") this.triggers.force = true;
		}
	}

	/** define_run recorded the confirmed scope: the first round starts. */
	onDefined(): void {
		const db = this.db;
		const run = this.workingRun();
		if (!db || !run) return;
		const continued = listContinuations(db, run.id).length > 0;
		this.firstLead = continued
			? "The run is active again: what the user confirmed is recorded. Create intents for the new goals, dispatch them, and end the round."
			: "The run is active: the confirmed scope, goals, and policy are recorded. Create the first intents, dispatch them, and end the round.";
		this.triggers.force = true;
		this.schedule(0);
	}

	/** Remember a change for the next round, and start one when none runs. */
	trigger(change: { intentId?: number; started?: number[]; notice?: string; force?: boolean } = {}): void {
		if (change.intentId !== undefined) this.triggers.ids.add(change.intentId);
		if (change.started?.length) this.triggers.started.push(...change.started);
		if (change.notice) this.triggers.notices.push(change.notice);
		if (change.force) this.triggers.force = true;
		this.schedule();
	}

	/**
	 * The run pauses or ends: no round starts, and the one in progress is stopped. What a stopped round
	 * was told is kept for the first round after resume; `clear` drops everything (the run ended).
	 */
	stop(clear: boolean): void {
		this.stopTimers();
		const r = this.round;
		if (r) {
			r.stopped = true;
			r.cancel();
		}
		if (clear) {
			this.triggers.clear();
			this.stallNote = undefined;
			this.stallCount = 0;
		}
	}

	/** The run's last goal was resolved by the round in progress: it ends by itself, and nothing follows it. */
	finished(): void {
		this.stopTimers();
		this.triggers.clear();
		this.stallNote = undefined;
		if (this.round) this.round.stopped = true;
	}

	shutdown(): void {
		this.stop(true);
		this.round = undefined;
	}

	private stopTimers(): void {
		if (this.roundTimer) clearTimeout(this.roundTimer);
		if (this.heartbeat) clearTimeout(this.heartbeat);
		this.roundTimer = this.heartbeat = undefined;
	}

	// ── rounds ────────────────────────────────────────────────────

	private schedule(delay = this.config.wakeDebounceMs): void {
		if (this.roundTimer) clearTimeout(this.roundTimer);
		this.roundTimer = setTimeout(() => {
			this.roundTimer = undefined;
			void this.startRound().catch((error) => this.host.notify(`pi-security: a planner round could not start: ${(error as Error).message}`, "error"));
		}, delay);
		this.roundTimer.unref?.();
	}

	/** While workers run and nothing changes, a round looks at them from time to time. */
	private armHeartbeat(): void {
		if (this.heartbeat) clearTimeout(this.heartbeat);
		this.heartbeat = undefined;
		const minutes = this.config.plannerHeartbeatMinutes;
		if (!minutes) return;
		this.heartbeat = setTimeout(() => {
			this.heartbeat = undefined;
			const db = this.db;
			const run = this.workingRun();
			if (!db || !run) return;
			if (!this.busy() && intentCounts(db, run.id).running > 0) {
				this.triggers.force = true;
				this.schedule(0);
			} else this.armHeartbeat();
		}, minutes * 60_000);
		this.heartbeat.unref?.();
	}

	/** Pending requests to the user, so the planner neither repeats nor waits for them. */
	private requestLines(db: Db, runId: number): string {
		return pendingRequests(db, runId)
			.map((r) => `- request #${r.id} (${r.kind}) is waiting for the user: ${truncate(r.title, 160)}`)
			.join("\n");
	}

	private async startRound(): Promise<void> {
		const db = this.db;
		const run = this.workingRun();
		const engine = this.host.engine();
		if (!db || !run) return;
		if (this.round || this.starting || engine.resuming || engine.pausing) return; // the round in progress is followed by another when it ends
		if (!this.triggers.pending && !this.stallNote) return;
		if (countOpenGoals(db, run.id) === 0 && listGoals(db, run.id).length > 0) return void (await engine.checkCompletion());
		this.starting = true;
		try {
			const taken = this.triggers.take();
			const stall = this.stallNote;
			this.stallNote = undefined;
			const lead = this.firstLead ?? "";
			this.firstLead = undefined;
			const row = beginRound(db, run.id, { intents: taken.ids, started: taken.started, notices: taken.notices.length, stall: !!stall });
			// Which settled records went cold, and which folded ones are in use again: before the message is written.
			try {
				maintainFolds(db, run.id, row.round);
			} catch {
				// digests are derived; the round goes on with what is stored
			}
			const timeoutMs = this.config.plannerTimeoutMinutes * 60_000;
			const task = roundMessage({
				runId: run.id,
				round: row.round,
				time: new Date().toLocaleString(),
				minutes: this.config.plannerTimeoutMinutes,
				lead,
				request: roundRequest(run.request),
				changes: [...taken.notices.map((n) => `- ${n}`), renderWakeChanges(db, taken.ids, taken.started)].filter(Boolean).join("\n"),
				notes: renderNotes(db, run.id),
				requests: this.requestLines(db, run.id),
				leads: openLeads(db, run.id)
					.map((l) => `- ${nodeLabel(l.intent)} L${l.index}: ${truncate(l.title, 160)} · evidence: ${truncate(l.evidence.replace(/\s+/g, " "), 200)}`)
					.join("\n"),
				overview: renderOverviewText(db, run.id),
				undispatched: listIntents(db, run.id, ["open"]).map((i) => i.seq),
				...(stall ? { stall } : {}),
				...(this.host.auto?.() ? { autoWaitSeconds: this.config.autoModeWaitSeconds } : {}),
			});
			let handle: ReturnType<RoundRunner["start"]>;
			try {
				handle = this.host.runner().start({ runId: run.id, round: row.round, task, timeoutMs });
			} catch (error) {
				endRound(db, row.id, "failed");
				this.triggers.restore(taken);
				if (stall) this.stallNote = stall;
				await this.roundFailed(run.id, `${PLANNER_ROUND_FAILED}: it could not start: ${(error as Error).message}`);
				return;
			}
			const round: ActiveRound = { id: row.id, n: row.round, runId: run.id, startedAt: Date.now(), timeoutMs, taken, cancel: handle.cancel };
			round.timeout = setTimeout(() => {
				round.cut = true;
				handle.cancel();
			}, timeoutMs);
			round.timeout.unref?.();
			this.round = round;
			this.host.refresh(true);
			void handle.done.then(
				(result) => this.onRoundEnd(round, result),
				(error) => this.onRoundEnd(round, { status: "failed", error: (error as Error).message }),
			);
		} finally {
			this.starting = false;
		}
	}

	private async onRoundEnd(round: ActiveRound, result: RoundResult): Promise<void> {
		const db = this.db;
		if (this.round !== round) return;
		if (round.timeout) clearTimeout(round.timeout);
		this.round = undefined;
		if (!db) return;
		const outcome = result.status === "completed" ? "ended" : result.status === "cancelled" ? "interrupted" : "failed";
		try {
			endRound(db, round.id, outcome);
			if (result.id) setRoundSession(db, round.id, result.id);
			if (result.usage) addPlannerUsage(db, round.runId, result.usage, result.model);
		} catch {
			// the run may have been deleted meanwhile
		}
		this.host.refresh(true);
		const engine = this.host.engine();
		const run = getRun(db, round.runId);
		if (!run || !isLive(run) || engine.finishing) return;
		// The run paused or is pausing: what the round was told is told again after resume.
		if (round.stopped || isPaused(run) || engine.pausing) {
			if (outcome !== "ended") this.triggers.restore(round.taken);
			return;
		}
		if (outcome === "failed") {
			this.triggers.restore(round.taken);
			return void (await this.roundFailed(run.id, `${result.apiError ? `${MODEL_API_PAUSE} for the planner` : PLANNER_ROUND_FAILED}: ${truncate(result.error ?? "unknown error", 300)}`));
		}
		this.failed = 0;
		// Workers stopped from outside while the round ran: the run pauses now that it has ended.
		engine.pauseIfStranded();
		this.host.fold?.(run.id);
		if (outcome === "interrupted")
			this.triggers.notices.push(
				round.cut
					? `The previous round was stopped after ${this.config.plannerTimeoutMinutes} min. What it did not record is lost; read the run state and continue.`
					: "The previous round was stopped before it ended. What it did not record is lost; read the run state and continue.",
			);
		await engine.checkCompletion();
		const after = this.workingRun();
		if (!after) return;
		// Goals open and nothing in progress, asked, or about to be told: the round is run again with the
		// rule spelled out, and after two such rounds the user is told.
		const open = countOpenGoals(db, after.id);
		const counts = intentCounts(db, after.id);
		if (after.status === "active" && open > 0 && counts.running + counts.queued === 0 && !pendingRequests(db, after.id).length && !this.triggers.pending) {
			if (this.stallCount >= MAX_STALL_INTERVENTIONS) {
				this.stallCount = 0;
				setRunStatus(db, after.id, "needs_attention", "system", "no work in progress while goals remain open");
				this.host.attention(after.id, open, "stalled");
				this.host.refresh(true);
				return;
			}
			this.stallCount++;
			this.stallNote = stallMessage(after.id, open);
			return this.schedule(0);
		}
		this.stallCount = 0;
		if (this.triggers.pending) this.schedule(0);
		else this.armHeartbeat();
	}

	/**
	 * A round failed: the run pauses (the workers would meet the same), or, with pausing on model API
	 * errors off, the round is tried again later. After MAX_FAILED_ROUNDS failures in a row nothing is
	 * tried any more: the run waits for the user, as nobody else would notice that it stands still.
	 */
	private async roundFailed(runId: number, reason: string): Promise<void> {
		if (this.config.pauseOnProviderError) return void (await this.host.engine().pauseForFailure(reason));
		this.failed++;
		if (this.failed >= MAX_FAILED_ROUNDS) {
			this.failed = 0;
			const db = this.db;
			const run = db ? getRun(db, runId) : undefined;
			if (db && run && isLive(run) && run.status === "active") setRunStatus(db, runId, "needs_attention", "system", `${MAX_FAILED_ROUNDS} planner rounds failed in a row`);
			this.host.attention(runId, db ? countOpenGoals(db, runId) : 0, "rounds_failed", reason);
			this.host.refresh(true);
			return;
		}
		this.host.notify(`pi-security: a planner round of run #${runId} failed (${reason}); it is tried again in ${FAILED_ROUND_RETRY_MS / 1000} s.`, "warning");
		this.schedule(FAILED_ROUND_RETRY_MS);
	}
}
