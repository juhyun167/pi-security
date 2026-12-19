// Run management: model usage per run and deleting a run with everything it produced
// (docs/DESIGN.md §19).
import { existsSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import { type Db, nowIso, parseJson, transaction } from "./db.ts";
import { getRun, type RunRow, type RunStatus } from "./store.ts";

// ── usage ─────────────────────────────────────────────────────────

export interface Usage {
	input: number;
	output: number;
	cacheRead: number;
	cacheWrite: number;
	cost: number;
	turns: number;
}

export const ZERO_USAGE: Usage = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, cost: 0, turns: 0 };

function sum(a: Usage, b: Usage): Usage {
	return {
		input: a.input + b.input,
		output: a.output + b.output,
		cacheRead: a.cacheRead + b.cacheRead,
		cacheWrite: a.cacheWrite + b.cacheWrite,
		cost: a.cost + b.cost,
		turns: a.turns + b.turns,
	};
}

/** Usage of one assistant message as pi records it (pi-ai Usage); undefined when absent. */
export function messageUsage(message: unknown): Usage | undefined {
	const m = message as { role?: string; usage?: Record<string, any> } | undefined;
	if (m?.role !== "assistant" || !m.usage || typeof m.usage !== "object") return undefined;
	return rawUsage(m.usage, 1);
}

/** A usage object as pi records it (pi-ai Usage), counted as `turns` replies; undefined when it is none. */
export function rawUsage(usage: unknown, turns: number): Usage | undefined {
	if (!usage || typeof usage !== "object") return undefined;
	const u = usage as Record<string, any>;
	const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
	return { input: n(u.input), output: n(u.output), cacheRead: n(u.cacheRead), cacheWrite: n(u.cacheWrite), cost: n(u.cost?.total), turns };
}

/**
 * Usage of one entry of a pi session file. Besides assistant messages, pi counts two kinds of entries in
 * a session's totals: usage entries (model calls that are no reply, such as cache warming) and the
 * summary a compaction wrote. Neither is a reply, so neither counts as a turn.
 */
export function entryUsage(entry: unknown): Usage | undefined {
	const e = entry as { type?: string; message?: unknown; usage?: unknown } | undefined;
	if (e?.type === "message") return messageUsage(e.message);
	if (e?.type === "usage" || e?.type === "compaction") return rawUsage(e.usage, 0);
	return undefined;
}

/** The model that wrote one assistant message, as "provider/model id"; undefined when the message does not say. */
export function messageModel(message: unknown): string | undefined {
	const m = message as { role?: string; provider?: unknown; model?: unknown } | undefined;
	if (m?.role !== "assistant" || typeof m.model !== "string" || !m.model.trim()) return undefined;
	return typeof m.provider === "string" && m.provider.trim() ? `${m.provider.trim()}/${m.model.trim()}` : m.model.trim();
}

/** The model of the last assistant message in a pi session file; undefined when there is none. */
export function sessionModel(file: string): string | undefined {
	let text: string;
	try {
		text = readFileSync(file, "utf8");
	} catch {
		return undefined;
	}
	const lines = text.split("\n");
	for (let i = lines.length - 1; i >= 0; i--) {
		if (!lines[i]!.includes('"assistant"')) continue;
		const entry = parseJson<{ type?: string; message?: unknown }>(lines[i]!, {});
		const model = entry.type === "message" ? messageModel(entry.message) : undefined;
		if (model) return model;
	}
	return undefined;
}

/** Sum of what pi counts in a session file (JSONL, see entryUsage); undefined when the file cannot be read. */
export function sessionUsage(file: string): Usage | undefined {
	let text: string;
	try {
		text = readFileSync(file, "utf8");
	} catch {
		return undefined;
	}
	let total = ZERO_USAGE;
	for (const line of text.split("\n")) {
		if (!line.includes('"usage"')) continue;
		const u = entryUsage(parseJson<unknown>(line, {}));
		if (u) total = sum(total, u);
	}
	return total;
}

function write(db: Db, runId: number, source: string, intentId: number | null, u: Usage, add: boolean, model?: string): void {
	if (!getRun(db, runId)) return; // deleted meanwhile
	// The model is that of the latest reply; a write that does not know it keeps what is recorded.
	db.prepare(
		`INSERT INTO run_usage(run_id, source, intent_id, input, output, cache_read, cache_write, cost, turns, updated_at, model)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(run_id, source) DO UPDATE SET
       input = ${add ? "input + " : ""}excluded.input, output = ${add ? "output + " : ""}excluded.output,
       cache_read = ${add ? "cache_read + " : ""}excluded.cache_read, cache_write = ${add ? "cache_write + " : ""}excluded.cache_write,
       cost = ${add ? "cost + " : ""}excluded.cost, turns = ${add ? "turns + " : ""}excluded.turns, updated_at = excluded.updated_at,
       model = COALESCE(excluded.model, model)`,
	).run(runId, source, intentId, u.input, u.output, u.cacheRead, u.cacheWrite, u.cost, u.turns, nowIso(), model ?? null);
	sampleUsage(db, runId);
}

/** How far apart the samples of a run's totals are kept. */
export const USAGE_SAMPLE_MS = 30_000;

/**
 * Keep the run's totals as they stand now, one row per half minute: a later write in the same half
 * minute replaces the row. Every write of usage ends here, also a worker's own (its process has the
 * same database open), so the samples follow the totals whoever counted.
 */
function sampleUsage(db: Db, runId: number, now = Date.now()): void {
	const t = runUsage(db, runId).total;
	db.prepare(
		`INSERT INTO run_usage_samples(run_id, bucket, at, cost, input, output, cache_read, cache_write) VALUES (?,?,?,?,?,?,?,?)
     ON CONFLICT(run_id, bucket) DO UPDATE SET at = excluded.at, cost = excluded.cost, input = excluded.input, output = excluded.output,
       cache_read = excluded.cache_read, cache_write = excluded.cache_write`,
	).run(runId, Math.floor(now / USAGE_SAMPLE_MS), new Date(now).toISOString(), t.cost, t.input, t.output, t.cacheRead, t.cacheWrite);
}

export interface UsageSample {
	at: string;
	/** Totals of the run at that time. */
	cost: number;
	/** Tokens the models wrote. */
	written: number;
	/** Tokens read that did not come from the cache (input and cache writes). */
	read: number;
}

/** The run's totals over time, oldest first, thinned evenly to at most `max` (the first and the last are kept). */
export function usageSamples(db: Db, runId: number, max = 240): UsageSample[] {
	let rows: Array<Record<string, any>>;
	try {
		rows = db.prepare("SELECT at, cost, input, output, cache_write FROM run_usage_samples WHERE run_id = ? ORDER BY bucket").all(runId) as Array<Record<string, any>>;
	} catch {
		// A database opened read-only before this version migrated it has no such table yet.
		return [];
	}
	// A long run is thinned to every k-th row, k a power of two, and its last row: the rows kept stay
	// the same as new ones are written (k changes only when the run doubles), so a live curve drawn
	// from them does not change shape at every new row.
	let k = 1;
	while (Math.ceil(rows.length / k) + 1 > max) k *= 2;
	const picked = k === 1 ? rows : rows.filter((_r, i) => i % k === 0 || i === rows.length - 1);
	return picked.map((r) => ({ at: r.at, cost: r.cost, written: r.output, read: r.input + r.cache_write }));
}

/** Add the usage of a planner round to the run's planner usage. */
export function addPlannerUsage(db: Db, runId: number, u: Usage, model?: string): void {
	write(db, runId, "planner", null, u, true, model);
}

/**
 * Add one reply of the front session (the user's pi session, which scopes the run and answers the
 * user while the planner's rounds run) to the run's usage. Runs from before planner rounds have no
 * such record: their one session was the planner. Model calls made in that session's place are added
 * here too, without a model so that the session's own stays the one shown: the summary of its
 * compaction, and auto mode's reviewer, which answers for the user.
 */
export function addFrontUsage(db: Db, runId: number, u: Usage, model?: string): void {
	write(db, runId, "front", null, u, true, model);
}

/**
 * Set a worker session's usage to its current total (a resumed session is read again in full). This is
 * the final record, read from the session file when the worker ends; it replaces the live count the
 * worker kept while it ran.
 */
export function setWorkerUsage(db: Db, runId: number, intentId: number, sessionFile: string, u: Usage, model?: string): void {
	transaction(db, () => {
		// Without a model from the session file, the one the worker reported while it ran is kept.
		const live = db.prepare("SELECT model FROM run_usage WHERE run_id = ? AND intent_id = ? AND source LIKE 'live:%' AND model IS NOT NULL ORDER BY updated_at DESC LIMIT 1").get(runId, intentId) as
			| { model: string }
			| undefined;
		db.prepare("DELETE FROM run_usage WHERE run_id = ? AND intent_id = ? AND source LIKE 'live:%'").run(runId, intentId);
		write(db, runId, `worker:${sessionFile}`, intentId, u, false, model ?? live?.model);
	});
}

/**
 * A running worker's usage so far, written by the worker itself after each reply (docs/DESIGN.md §19.2).
 * Kept apart from the final record (source live:<session file>) so a different spelling of the same
 * path can never count one session twice; the final record removes it.
 */
export function setLiveWorkerUsage(db: Db, runId: number, intentId: number, sessionFile: string, u: Usage, model?: string): void {
	write(db, runId, `live:${sessionFile}`, intentId, u, false, model);
}

/**
 * A running worker's count, kept by the worker itself (docs/DESIGN.md §19.2): the session file's earlier
 * replies (a resumed session) are the starting point, and each reply adds to it and is written at once.
 */
export class LiveWorkerUsage {
	private file: string | undefined;
	private total: Usage = ZERO_USAGE;
	private readonly db: () => Db | undefined;
	private readonly runId: number;
	private readonly intentId: number;

	constructor(db: () => Db | undefined, runId: number, intentId: number) {
		this.db = db;
		this.runId = runId;
		this.intentId = intentId;
	}

	/** The session starts (or is reloaded): count from what its file already holds. */
	start(sessionFile: string | undefined): void {
		this.file = sessionFile;
		this.total = (sessionFile && sessionUsage(sessionFile)) || ZERO_USAGE;
	}

	/** One message ended; an assistant reply adds its usage and the total is written. */
	reply(message: unknown, sessionFile: string | undefined): void {
		this.add(messageUsage(message), sessionFile, messageModel(message));
	}

	/** The session was compacted: the summary's model call is counted too (pi keeps it in the compaction entry). */
	compacted(compactionEntry: unknown, sessionFile: string | undefined): void {
		this.add(rawUsage((compactionEntry as { usage?: unknown } | undefined)?.usage, 0), sessionFile);
	}

	private add(u: Usage | undefined, sessionFile: string | undefined, model?: string): void {
		const db = this.db();
		this.file ??= sessionFile;
		if (!u || !db || !this.file) return;
		this.total = sum(this.total, u);
		setLiveWorkerUsage(db, this.runId, this.intentId, this.file, this.total, model);
	}
}

/** Usage per actor: the front session, the planner, and each worker (intent) with all its sessions. */
export interface UsageShare {
	actor: "front" | "planner" | "worker";
	intent_id: number | null;
	usage: Usage;
	/** Counted from the worker's live record: the worker has not ended yet. */
	live: boolean;
	updated_at: string;
}

export function usageShares(db: Db, runId: number): UsageShare[] {
	const rows = db.prepare("SELECT * FROM run_usage WHERE run_id = ?").all(runId) as Array<Record<string, any>>;
	const by = new Map<string, UsageShare>();
	for (const r of rows) {
		const planner = r.source === "planner" || r.source === "front";
		const key = planner ? r.source : `intent:${r.intent_id ?? r.source}`;
		const u: Usage = { input: r.input, output: r.output, cacheRead: r.cache_read, cacheWrite: r.cache_write, cost: r.cost, turns: r.turns };
		const was = by.get(key);
		const live = String(r.source).startsWith("live:");
		by.set(key, {
			actor: planner ? (r.source as "planner" | "front") : "worker",
			intent_id: planner ? null : (r.intent_id ?? null),
			usage: was ? sum(was.usage, u) : u,
			live: (was?.live ?? false) || live,
			updated_at: was && was.updated_at > r.updated_at ? was.updated_at : r.updated_at,
		});
	}
	return [...by.values()].sort((a, b) => b.usage.cost - a.usage.cost || b.usage.input + b.usage.output - (a.usage.input + a.usage.output));
}

/** The models a run's replies came from (schema v9); empty for runs recorded before that. */
export interface RunModels {
	/** The model of the planner's latest round (of the planner's latest reply in runs from before planner rounds). */
	planner: string | null;
	/** The model of the front session's latest reply; null in runs from before planner rounds. */
	front: string | null;
	/** The models of the workers running now, or of the workers that ran last when none does; latest reply first. */
	workers: string[];
	/**
	 * The thinking level the replies are made with: the planner's, and one for each of `workers` in its
	 * order. It is the level in a model's ":<level>" suffix when the model carries one, else the level
	 * the driving session last chose for the role; null when neither is known.
	 */
	thinking: { planner: string | null; workers: Array<string | null> };
}

/** The thinking levels a model's ":<level>" suffix can name. */
const THINKING_SUFFIX = /:(off|minimal|low|medium|high|xhigh|max)$/i;

/** The thinking level in a model's ":<level>" suffix, or undefined when it has none. */
export function modelThinking(model: string | null | undefined): string | undefined {
	return THINKING_SUFFIX.exec(model ?? "")?.[1]?.toLowerCase();
}

/**
 * The models the session that drives a run will use for the next planner round and the next worker,
 * with the time each was chosen. Recorded when the session takes the run up and whenever the choice
 * changes (the user selects another model, or the configuration is read again), so a reader sees the
 * change before the first reply of the new model.
 */
export interface SelectedModels {
	planner?: string;
	planner_at?: string;
	worker?: string;
	worker_at?: string;
	/** The thinking level of planner rounds and of workers, when the session knows it; kept whether or not the role's model is chosen. */
	planner_thinking?: string;
	worker_thinking?: string;
}

const selectedKey = (runId: number) => `run_models:${runId}`;

export function selectedModels(db: Db, runId: number): SelectedModels {
	const row = db.prepare("SELECT value FROM meta WHERE key = ?").get(selectedKey(runId)) as { value: string } | undefined;
	return row ? parseJson<SelectedModels>(row.value, {}) : {};
}

/** Record the models chosen for the run's next replies. A role keeps its time while its model stays the same. Returns whether anything changed. */
export function setSelectedModels(
	db: Db,
	runId: number,
	chosen: { planner?: string | undefined; worker?: string | undefined; plannerThinking?: string | undefined; workerThinking?: string | undefined },
): boolean {
	if (!getRun(db, runId)) return false;
	const before = selectedModels(db, runId);
	const now = nowIso();
	const after: SelectedModels = {};
	for (const role of ["planner", "worker"] as const) {
		const model = chosen[role];
		if (!model) continue;
		after[role] = model;
		after[`${role}_at`] = before[role] === model && before[`${role}_at`] ? before[`${role}_at`] : now;
	}
	if (chosen.plannerThinking) after.planner_thinking = chosen.plannerThinking;
	if (chosen.workerThinking) after.worker_thinking = chosen.workerThinking;
	if (JSON.stringify(after) === JSON.stringify(before)) return false;
	db.prepare("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(selectedKey(runId), JSON.stringify(after));
	return true;
}

export function runModels(db: Db, runId: number): RunModels {
	const rows = (db.prepare("SELECT * FROM run_usage WHERE run_id = ? ORDER BY updated_at DESC").all(runId) as Array<Record<string, any>>).filter((r) => typeof r.model === "string" && r.model);
	const workers = rows.filter((r) => r.source !== "planner" && r.source !== "front");
	const live = workers.filter((r) => String(r.source).startsWith("live:"));
	const planner = rows.find((r) => r.source === "planner");
	// A model chosen after the latest reply is the one the next reply comes from; shown while the run can still go on.
	const run = getRun(db, runId);
	const selected = selectedModels(db, runId);
	const chosen: SelectedModels = run && !run.ended_at ? selected : {};
	const newer = (at: string | undefined, reply: Record<string, any> | undefined) => !!at && (!reply || at > String(reply.updated_at));
	// Without a running worker, the model chosen since, or else the latest worker's, is the one a new worker would most likely use.
	const shown = live.length ? live.map((r) => r.model as string) : chosen.worker && newer(chosen.worker_at, workers[0]) ? [chosen.worker] : workers.slice(0, 1).map((r) => r.model as string);
	const plannerModel = chosen.planner && newer(chosen.planner_at, planner) ? chosen.planner : ((planner?.model as string | undefined) ?? null);
	const workerModels = [...new Set(shown)];
	return {
		planner: plannerModel,
		front: (rows.find((r) => r.source === "front")?.model as string | undefined) ?? null,
		workers: workerModels,
		// The level chosen last is kept after the run ended: it is what the latest replies were made with.
		thinking: {
			planner: plannerModel ? (modelThinking(plannerModel) ?? selected.planner_thinking ?? null) : null,
			workers: workerModels.map((m) => modelThinking(m) ?? selected.worker_thinking ?? null),
		},
	};
}

export interface RunUsage {
	/** False for runs from before usage was recorded (schema v3). */
	recorded: boolean;
	total: Usage;
	/** The planner's rounds. */
	planner: Usage;
	/** The front session's replies; zero in runs from before planner rounds. */
	front: Usage;
	workers: Usage;
	workerSessions: number;
	/** Worker sessions still running whose count so far is included. */
	liveSessions: number;
}

export function runUsage(db: Db, runId: number): RunUsage {
	const rows = db.prepare("SELECT * FROM run_usage WHERE run_id = ?").all(runId) as Array<Record<string, any>>;
	let planner = ZERO_USAGE;
	let front = ZERO_USAGE;
	let workers = ZERO_USAGE;
	for (const r of rows) {
		const u: Usage = { input: r.input, output: r.output, cacheRead: r.cache_read, cacheWrite: r.cache_write, cost: r.cost, turns: r.turns };
		if (r.source === "planner") planner = sum(planner, u);
		else if (r.source === "front") front = sum(front, u);
		else workers = sum(workers, u);
	}
	const live = rows.filter((r) => String(r.source).startsWith("live:")).length;
	return {
		recorded: rows.length > 0,
		total: sum(sum(planner, front), workers),
		planner,
		front,
		workers,
		workerSessions: rows.filter((r) => r.source !== "planner" && r.source !== "front").length,
		liveSessions: live,
	};
}

// ── listing ───────────────────────────────────────────────────────

export function allRuns(db: Db): RunRow[] {
	return db.prepare("SELECT * FROM runs ORDER BY id DESC").all() as unknown as RunRow[];
}

// ── deletion ──────────────────────────────────────────────────────

/** Where pi-subagents kept one worker run: ids and the paths recorded for it. */
export interface WorkerTrace {
	runIds: string[];
	sessionFiles: string[];
	asyncDirs: string[];
}

export interface DeletedRun {
	id: number;
	status: RunStatus;
	findings: number;
	facts: number;
	intents: number;
	components: number;
	/** Intents of other runs that started from this run's records (their link to it goes away). */
	laterIntents: number;
	workers: WorkerTrace;
}

/** What deleting a run would remove from the DB (for the confirmation prompt). */
export function deletionPreview(db: Db, runId: number): Omit<DeletedRun, "workers"> | undefined {
	const run = getRun(db, runId);
	if (!run) return undefined;
	const count = (kind: string) => (db.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = ?").get(runId, kind) as { c: number }).c;
	const laterIntents = (
		db
			.prepare(
				`SELECT COUNT(DISTINCT e.src) c FROM edges e JOIN nodes d ON d.id = e.dst JOIN nodes s ON s.id = e.src
         WHERE e.rel = 'derived_from' AND d.run_id = ? AND s.run_id <> ?`,
			)
			.get(runId, runId) as { c: number }
	).c;
	return {
		id: run.id,
		status: run.status,
		findings: count("finding"),
		facts: count("fact"),
		intents: count("intent"),
		components: removableComponents(db, runId).length,
		laterIntents,
	};
}

/** Components only this run recorded or referred to. Others keep the components they use and their parents. */
function removableComponents(db: Db, runId: number): number[] {
	const used = (
		db
			.prepare(
				`SELECT component_id id FROM run_components WHERE run_id = ?
         UNION SELECT nc.component_id FROM node_components nc JOIN nodes n ON n.id = nc.node_id WHERE n.run_id = ?
         UNION SELECT id FROM components WHERE first_run_id = ?`,
			)
			.all(runId, runId, runId) as Array<{ id: number }>
	).map((r) => r.id);
	if (!used.length) return [];
	const kept = new Set(
		(
			db
				.prepare(
					`SELECT component_id id FROM run_components WHERE run_id <> ?
           UNION SELECT nc.component_id FROM node_components nc JOIN nodes n ON n.id = nc.node_id WHERE n.run_id <> ?`,
				)
				.all(runId, runId) as Array<{ id: number }>
		).map((r) => r.id),
	);
	const parent = db.prepare("SELECT parent_id p FROM components WHERE id = ?");
	for (const id of [...kept]) {
		let p = (parent.get(id) as { p: number | null } | undefined)?.p;
		for (let guard = 0; p && !kept.has(p) && guard < 16; guard++) {
			kept.add(p);
			p = (parent.get(p) as { p: number | null } | undefined)?.p;
		}
	}
	return used.filter((id) => !kept.has(id));
}

function workerTrace(db: Db, runId: number): WorkerTrace {
	const trace: WorkerTrace = { runIds: [], sessionFiles: [], asyncDirs: [] };
	const rows = db.prepare("SELECT body FROM nodes WHERE run_id = ? AND kind = 'intent'").all(runId) as Array<{ body: string }>;
	const add = (list: string[], v: unknown) => {
		if (typeof v === "string" && v && !list.includes(v)) list.push(v);
	};
	for (const { body } of rows) {
		const b = parseJson<Record<string, any>>(body, {});
		add(trace.runIds, b.subagent?.runId);
		add(trace.asyncDirs, b.subagent?.asyncDir);
		add(trace.sessionFiles, b.completion?.session_file);
		for (const r of (Array.isArray(b.resumes) ? b.resumes : []) as Array<Record<string, any>>) {
			add(trace.runIds, r.previous_run_id);
			add(trace.sessionFiles, r.previous_completion?.session_file);
		}
	}
	for (const r of db.prepare("SELECT source FROM run_usage WHERE run_id = ? AND (source LIKE 'worker:%' OR source LIKE 'live:%')").all(runId) as Array<{ source: string }>)
		add(trace.sessionFiles, r.source.slice(r.source.indexOf(":") + 1));
	return trace;
}

/**
 * Delete a run and everything recorded for it: nodes (and their search index entries), events, policies,
 * usage, components no other run uses, and component relations it introduced. Returns what was removed
 * and where its worker sessions are, so the caller can remove the files. The caller decides whether a
 * live run may be deleted.
 */
export function deleteRun(db: Db, runId: number): DeletedRun {
	return transaction(db, () => {
		const preview = deletionPreview(db, runId);
		if (!preview) throw new Error(`run #${runId} does not exist`);
		const workers = workerTrace(db, runId);
		// Keep the highest ids in use so they are not given out again (store.ts nextId).
		for (const table of ["runs", "nodes"] as const) {
			const max = (db.prepare(`SELECT COALESCE(MAX(id), 0) m FROM ${table}`).get() as { m: number }).m;
			db.prepare(
				"INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER))",
			).run(`id_floor_${table}`, String(max));
		}
		const removable = removableComponents(db, runId);
		db.prepare("DELETE FROM component_edges WHERE first_run_id = ?").run(runId);
		db.prepare("DELETE FROM meta WHERE key = ?").run(selectedKey(runId));
		// Deleting nodes directly fires the trigger that removes them from the search index.
		db.prepare("DELETE FROM nodes WHERE run_id = ?").run(runId);
		if (removable.length) {
			db.prepare(`UPDATE components SET parent_id = NULL WHERE parent_id IN (${removable.map(() => "?").join(",")})`).run(...removable);
			db.prepare(`DELETE FROM components WHERE id IN (${removable.map(() => "?").join(",")})`).run(...removable);
		}
		db.prepare(
			"UPDATE components SET first_run_id = (SELECT MIN(run_id) FROM run_components rc WHERE rc.component_id = components.id AND rc.run_id <> ?) WHERE first_run_id = ?",
		).run(runId, runId);
		db.prepare(
			"UPDATE components SET last_run_id = (SELECT MAX(run_id) FROM run_components rc WHERE rc.component_id = components.id AND rc.run_id <> ?) WHERE last_run_id = ?",
		).run(runId, runId);
		db.prepare("DELETE FROM runs WHERE id = ?").run(runId);
		db.prepare("DELETE FROM meta WHERE key IN (?, ?)").run(`run_language:${runId}`, `run_settings:${runId}`);
		return { ...preview, components: removable.length, workers };
	});
}

const RUN_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{7,}$/;

/**
 * Files and directories pi-subagents kept for the given worker runs. Only paths that follow its layout
 * are returned: <sessions>/<planner session>/<worker run id>/run-N/session.jsonl, the matching
 * subagent-artifacts/<worker run id>_* files, and <async root>/<worker run id>.
 */
export function workerPaths(trace: WorkerTrace): string[] {
	const ids = new Set(trace.runIds.filter((id) => RUN_ID.test(id)));
	const out = new Set<string>();
	const plannerDirs = new Set<string>();
	const asyncRoots = new Set<string>();
	for (const file of trace.sessionFiles) {
		if (!isAbsolute(file)) continue;
		const runDir = dirname(dirname(file));
		if (basename(file) === "session.jsonl" && /^run-\d+$/.test(basename(dirname(file))) && ids.has(basename(runDir))) {
			out.add(runDir);
			plannerDirs.add(dirname(runDir));
		} else if (file.endsWith(".jsonl")) out.add(file);
	}
	for (const dir of trace.asyncDirs) if (isAbsolute(dir) && ids.has(basename(dir))) asyncRoots.add(dirname(dir));
	for (const id of ids) {
		for (const d of plannerDirs) if (existsSync(join(d, id))) out.add(join(d, id));
		for (const root of asyncRoots) if (existsSync(join(root, id))) out.add(join(root, id));
	}
	for (const d of plannerDirs) {
		const artifacts = join(dirname(d), "subagent-artifacts");
		let names: string[] = [];
		try {
			names = readdirSync(artifacts);
		} catch {
			continue;
		}
		for (const name of names) if ([...ids].some((id) => name.startsWith(`${id}_`))) out.add(join(artifacts, name));
	}
	return [...out];
}

/** Remove files and directories; missing ones count as removed. */
export function removePaths(paths: string[]): { removed: number; failed: string[] } {
	let removed = 0;
	const failed: string[] = [];
	for (const p of paths) {
		try {
			rmSync(p, { recursive: true, force: true });
			removed++;
		} catch (error) {
			failed.push(`${p}: ${(error as Error).message}`);
		}
	}
	return { removed, failed };
}
