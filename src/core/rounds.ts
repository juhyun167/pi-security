// Records of the stateless planner (schema v11): planner rounds, the notes that outlive a round (the
// user's hints and the planner's own notes), how leads of finished intents were handled, and requests
// only the user can answer.
//
// Ported from opencode-security's src/core/ext.ts. Its session bindings and terminal-wrapper tables
// have no counterpart here: pi-subagents binds workers, and pi shows dialogs itself.
import { createHash } from "node:crypto";
import { type Db, nowIso, parseJson, transaction } from "./db.ts";
import { nodeLabel } from "./refs.ts";
import { addEvent, getNodeRow, leadsOf, type NodeRow, openLeadsOf, ReviewError, setLeads, truncate } from "./store.ts";

type Row = Record<string, any>;

// ── planner rounds ──────────────────────────────────────────────

export interface Round {
	id: number;
	run_id: number;
	round: number;
	session_id: string | null;
	triggers: Row;
	outcome: string | null;
	started_at: string;
	ended_at: string | null;
}

export function beginRound(db: Db, runId: number, triggers: unknown): Round {
	return transaction(db, () => {
		const n = (db.prepare("SELECT COALESCE(MAX(round), 0) + 1 n FROM planner_rounds WHERE run_id = ?").get(runId) as { n: number }).n;
		const r = db.prepare("INSERT INTO planner_rounds(run_id, round, triggers, started_at) VALUES (?,?,?,?)").run(runId, n, JSON.stringify(triggers ?? {}), nowIso());
		addEvent(db, runId, "planner_round", "system", `planner round ${n} started`);
		return getRound(db, Number(r.lastInsertRowid))!;
	});
}

export function getRound(db: Db, id: number): Round | undefined {
	const r = db.prepare("SELECT * FROM planner_rounds WHERE id = ?").get(id) as Row | undefined;
	return r ? ({ ...r, triggers: parseJson(r.triggers, {}) } as Round) : undefined;
}

export function setRoundSession(db: Db, id: number, sessionId: string): void {
	db.prepare("UPDATE planner_rounds SET session_id = ? WHERE id = ?").run(sessionId, id);
}

export function endRound(db: Db, id: number, outcome: string): void {
	db.prepare("UPDATE planner_rounds SET outcome = ?, ended_at = ? WHERE id = ? AND ended_at IS NULL").run(outcome, nowIso(), id);
}

export function openRound(db: Db, runId: number): Round | undefined {
	const r = db.prepare("SELECT id FROM planner_rounds WHERE run_id = ? AND ended_at IS NULL ORDER BY id DESC LIMIT 1").get(runId) as { id: number } | undefined;
	return r ? getRound(db, r.id) : undefined;
}

function latestRound(db: Db, runId: number): number | null {
	return (db.prepare("SELECT MAX(round) n FROM planner_rounds WHERE run_id = ?").get(runId) as { n: number | null }).n;
}

// ── notes ───────────────────────────────────────────────────────

/** A planner note is one or two sentences; a hint carries the user's words. Longer text is refused, not cut. */
export const NOTE_MAX_CHARS = 500;
export const HINT_MAX_CHARS = 2000;
/** Every active note is read again in every round, so their number is limited: the planner merges or retires. */
export const MAX_ACTIVE_NOTES = 12;

/**
 * What must outlive a planner round. A hint is a direction of the user: only the user gives and
 * withdraws it. A note is a planning judgment of the planner: it is not evidence, and only the
 * planner retires it.
 */
export interface Note {
	id: number;
	run_id: number;
	kind: "hint" | "note";
	author: string;
	text: string;
	state: "active" | "retired";
	created_at: string;
	/** The planner round it was made in (for a hint: the latest round when it was given). */
	round: number | null;
}

export function addNote(db: Db, runId: number, kind: Note["kind"], author: string, text: string): number {
	const t = String(text ?? "").trim();
	if (!t) throw new ReviewError("text is required");
	const max = kind === "note" ? NOTE_MAX_CHARS : HINT_MAX_CHARS;
	if (t.length > max)
		throw new ReviewError(
			`the ${kind} has ${t.length} characters; at most ${max} are stored. ${kind === "note" ? "A note is one or two sentences: shorten it." : "Shorten it, or record it as several hints."}`,
		);
	return transaction(db, () => {
		if (kind === "note") {
			const active = (db.prepare("SELECT COUNT(*) c FROM run_notes WHERE run_id = ? AND kind = 'note' AND state = 'active'").get(runId) as { c: number }).c;
			if (active >= MAX_ACTIVE_NOTES)
				throw new ReviewError(
					`${active} notes are active, which is the limit. In the same call, retire notes that no longer apply or that this note replaces (retire_note_ids): merge related notes into one.`,
				);
		}
		const r = db.prepare("INSERT INTO run_notes(run_id, kind, author, text, created_at, round) VALUES (?,?,?,?,?,?)").run(runId, kind, author, t, nowIso(), latestRound(db, runId));
		addEvent(db, runId, kind === "hint" ? "hint_added" : "note_added", author, `${kind} #${r.lastInsertRowid}: ${t}`);
		return Number(r.lastInsertRowid);
	});
}

/** Retire an active entry of the given kind. The kind is checked: the planner cannot retire the user's hints, nor the user the planner's notes. */
export function retireNote(db: Db, runId: number, id: number, kind: Note["kind"], author: string, reason?: string): Note {
	return transaction(db, () => {
		const n = db.prepare("SELECT * FROM run_notes WHERE id = ? AND run_id = ?").get(id, runId) as unknown as Note | undefined;
		if (n && n.kind !== kind)
			throw new ReviewError(
				kind === "note"
					? `#${id} is a hint, a direction of the user: only the user withdraws it. If it is done or does not apply, say so in a note; it stays in force until the user withdraws it.`
					: `#${id} is a note of the planner, not a direction of the user.`,
			);
		if (!n || n.state !== "active") throw new ReviewError(`${kind} #${id} is not an active ${kind} of run #${runId}`);
		db.prepare("UPDATE run_notes SET state = 'retired' WHERE id = ?").run(id);
		addEvent(db, runId, kind === "hint" ? "hint_retired" : "note_retired", author, `${kind} #${id} retired${reason ? `: ${reason}` : ""}`);
		return n;
	});
}

export function listNotes(db: Db, runId: number, opts: { all?: boolean } = {}): Note[] {
	return db.prepare(`SELECT * FROM run_notes WHERE run_id = ? ${opts.all ? "" : "AND state = 'active'"} ORDER BY id`).all(runId) as unknown as Note[];
}

/** Lines for the planner's round input: what the user directed and what earlier rounds noted. */
export function renderNotes(db: Db, runId: number): string {
	const notes = listNotes(db, runId);
	if (!notes.length) return "";
	const hints = notes.filter((n) => n.kind === "hint");
	const own = notes.filter((n) => n.kind === "note");
	const now = latestRound(db, runId);
	return [
		...(hints.length
			? [
					"User directions (follow them; they outrank your own plan; only the user withdraws them):",
					...hints.map((n) => `- hint #${n.id} (${n.created_at.slice(0, 16).replace("T", " ")}): ${n.text}`),
				]
			: []),
		...(own.length
			? [
					`Notes of earlier rounds${now ? ` (this is round ${now})` : ""}, ${own.length} of ${MAX_ACTIVE_NOTES} in use. They are planning judgments, not evidence: where the records (facts, findings) disagree with a note, follow the records and retire the note.`,
					...own.map((n) => `- note #${n.id} (${n.round ? `round ${n.round}` : "an earlier round"}): ${n.text}`),
				]
			: []),
	].join("\n");
}

// ── leads ───────────────────────────────────────────────────────

/** Mark a lead of a finished intent as handled, so later rounds do not consider it again. */
export function dismissLead(db: Db, runId: number, intentId: number, lead: number, reason: string): void {
	transaction(db, () => {
		const node = getNodeRow(db, intentId);
		if (!node || node.run_id !== runId || node.kind !== "intent") throw new ReviewError("the intent does not exist in this run");
		const leads = leadsOf(node);
		const l = leads[lead - 1];
		if (!l) throw new ReviewError(`${nodeLabel(node)} has no lead L${lead} (it has ${leads.length})`);
		l.disposition = { state: "dismissed", reason: truncate(String(reason ?? "").trim(), 500), at: nowIso() };
		setLeads(db, node, leads);
		addEvent(db, runId, "lead_dismissed", "planner", `${nodeLabel(node)} lead L${lead} dismissed: ${reason}`, intentId);
	});
}

/** Leads of the run that no intent follows up and no round dismissed, oldest first. */
export function openLeads(db: Db, runId: number): Array<{ intent: NodeRow; index: number; title: string; evidence: string }> {
	const out: Array<{ intent: NodeRow; index: number; title: string; evidence: string }> = [];
	const rows = db
		.prepare("SELECT id FROM nodes WHERE run_id = ? AND kind = 'intent' AND COALESCE(json_extract(body, '$.outcome.leads'), json_extract(body, '$.kept_leads')) IS NOT NULL ORDER BY id")
		.all(runId) as Array<{ id: number }>;
	for (const r of rows) {
		const intent = getNodeRow(db, r.id)!;
		const leads = leadsOf(intent);
		for (const index of openLeadsOf(db, intent)) out.push({ intent, index, title: String(leads[index - 1]!.title), evidence: String(leads[index - 1]!.evidence ?? "") });
	}
	return out;
}

/** Open leads a round message shows with their text. The others are named only, so the message stays short however many wait. */
export const MAX_LEAD_LINES = 30;

/** The open leads as a round message lists them. */
export function renderOpenLeads(db: Db, runId: number): string {
	const open = openLeads(db, runId);
	const lines = open.slice(0, MAX_LEAD_LINES).map((l) => `- ${nodeLabel(l.intent)} L${l.index}: ${truncate(l.title, 160)} · evidence: ${truncate(l.evidence.replace(/\s+/g, " "), 200)}`);
	const rest = open.slice(MAX_LEAD_LINES);
	if (rest.length) {
		const byIntent = new Map<string, string[]>();
		for (const l of rest) {
			const name = nodeLabel(l.intent);
			byIntent.set(name, [...(byIntent.get(name) ?? []), `L${l.index}`]);
		}
		lines.push(`- ${rest.length} more: ${[...byIntent].map(([name, numbers]) => `${name} ${numbers.join(", ")}`).join("; ")} (get_worker_report shows the leads of an intent)`);
	}
	return lines.join("\n");
}

// ── user requests ───────────────────────────────────────────────

export type RequestKind = "questions" | "policy" | "decision" | "login";

export interface UserRequest {
	id: number;
	run_id: number;
	kind: RequestKind;
	asked_by: string;
	title: string;
	body: string;
	payload: Row;
	digest: string;
	state: "pending" | "answered" | "cancelled";
	answer: Row | null;
	via: string | null;
	created_at: string;
	answered_at: string | null;
}

function toRequest(r: Row | undefined): UserRequest | undefined {
	return r ? ({ ...r, payload: parseJson(r.payload, {}), answer: r.answer ? parseJson(r.answer, {}) : null } as UserRequest) : undefined;
}

export function createRequest(db: Db, input: { runId: number; kind: RequestKind; askedBy: string; title: string; body: string; payload?: unknown }): UserRequest {
	return transaction(db, () => {
		const digest = createHash("sha256").update(`${input.title}\n\n${input.body}`).digest("hex");
		const r = db
			.prepare("INSERT INTO user_requests(run_id, kind, asked_by, title, body, payload, digest, created_at) VALUES (?,?,?,?,?,?,?,?)")
			.run(input.runId, input.kind, input.askedBy, input.title, input.body, JSON.stringify(input.payload ?? {}), digest, nowIso());
		addEvent(db, input.runId, "user_request", input.askedBy, `request #${r.lastInsertRowid} (${input.kind}): ${input.title}`);
		return getRequest(db, Number(r.lastInsertRowid))!;
	});
}

export function getRequest(db: Db, id: number): UserRequest | undefined {
	return toRequest(db.prepare("SELECT * FROM user_requests WHERE id = ?").get(id) as Row | undefined);
}

export function pendingRequests(db: Db, runId?: number): UserRequest[] {
	const rows = runId
		? db.prepare("SELECT * FROM user_requests WHERE run_id = ? AND state = 'pending' ORDER BY id").all(runId)
		: db.prepare("SELECT * FROM user_requests WHERE state = 'pending' ORDER BY id").all();
	return (rows as Row[]).map((r) => toRequest(r)!);
}

/** Record the user's answer once. Returns false when the request was already settled. */
export function answerRequest(db: Db, id: number, answer: unknown, via: string): boolean {
	return transaction(db, () => {
		const r = db
			.prepare("UPDATE user_requests SET state = 'answered', answer = ?, via = ?, answered_at = ? WHERE id = ? AND state = 'pending'")
			.run(JSON.stringify(answer ?? {}), via, nowIso(), id);
		if (!Number(r.changes)) return false;
		const req = getRequest(db, id)!;
		addEvent(db, req.run_id, "user_answer", "user", `request #${id} answered (${via})`);
		return true;
	});
}

export function cancelRequest(db: Db, id: number, reason: string): boolean {
	const r = db.prepare("UPDATE user_requests SET state = 'cancelled', answer = ?, answered_at = ? WHERE id = ? AND state = 'pending'").run(JSON.stringify({ reason }), nowIso(), id);
	return Number(r.changes) > 0;
}

/** Answered requests of the planner whose answer has not been acted on yet (policy saved, planner told). */
export function unappliedRequests(db: Db, runId: number): UserRequest[] {
	return (db.prepare("SELECT * FROM user_requests WHERE run_id = ? AND state <> 'pending' AND json_extract(payload, '$.applied') IS NULL ORDER BY id").all(runId) as Row[]).map(
		(r) => toRequest(r)!,
	);
}

export function markApplied(db: Db, id: number): void {
	db.prepare("UPDATE user_requests SET payload = json_set(payload, '$.applied', 1) WHERE id = ?").run(id);
}

/**
 * Auto mode (docs/DESIGN.md §36): how often its reviewer answered a question about these goals without
 * abandoning them, and whether a fact was recorded in the run since the last such answer.
 */
export function autoKeptGoals(db: Db, runId: number, goalIds: number[]): { times: number; newFacts: boolean } | undefined {
	if (!goalIds.length) return undefined;
	const kept = (db.prepare("SELECT * FROM user_requests WHERE run_id = ? AND kind = 'decision' AND state = 'answered' AND via = 'auto' ORDER BY id").all(runId) as Row[])
		.map((r) => toRequest(r)!)
		.filter((r) => ((r.payload.goal_ids ?? []) as number[]).some((g) => goalIds.includes(g)) && !/^abandon/i.test(String(r.answer?.choice ?? "")));
	const last = kept.at(-1)?.answered_at;
	if (!last) return { times: 0, newFacts: true };
	const facts = (db.prepare("SELECT COUNT(*) c FROM nodes WHERE run_id = ? AND kind = 'fact' AND created_at > ?").get(runId, last) as { c: number }).c;
	return { times: kept.length, newFacts: facts > 0 };
}
