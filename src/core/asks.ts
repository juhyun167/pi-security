// Questions open for the user right now (schema v13). Every dialog pi-security shows in pi is also
// written here, so the web UI can show the same question in its own window and answer it: the answer
// that comes first, from pi or from the page, is the answer. Rows are short-lived; what was decided is
// recorded where it always was (policies, user_requests, run events).
import type { Db } from "./db.ts";
import { nowIso, parseJson, transaction } from "./db.ts";

type Row = Record<string, any>;

export interface AskChoice {
	label: string;
	description?: string;
	/** danger: cannot be undone or lowers protection. quiet: the way out ("Something else…", "Do not open"). */
	tone?: "danger" | "quiet";
}

/** A policy rule as the page draws it (the parts of the Constraints view's rows). */
export interface AskRule {
	effect: "allow" | "deny";
	action: string;
	host: string | null;
	cidr: string | null;
	ports: string | null;
	methods: string[] | null;
	paths: string[] | null;
	note: string | null;
	/** Switched off by the user in the control panel. */
	off?: boolean;
	change?: "added" | "removed";
}

/** A goal of a scope draft, with what it takes to prove it (any: evidence for its criteria; exhaustive: every instance). */
export interface AskGoal {
	text: string;
	criteria: string;
	completion: "any" | "exhaustive";
}

/** What the page shows for a question: built once by the asking session, so any web server can serve it. */
export interface AskView {
	who: string;
	run_id: number | null;
	title: string;
	lead?: string;
	/** Plain text, shown as written. */
	text?: string;
	facts?: Array<[string, string]>;
	goals?: AskGoal[];
	rules?: AskRule[];
	/** The whole policy, one click away, when rules holds only what changes. */
	all_rules?: AskRule[];
	advisories?: string[];
	warnings?: string[];
	note?: string;
	choices: AskChoice[];
	/** The choice drawn as the affirmative button. */
	primary: number;
	/** One button per line (choices that need a sentence each). */
	stack: boolean;
	feedback?: { choice: number; prompt: string; required: boolean };
	step?: [number, number];
	/** Auto mode: when the question is answered automatically unless the user answers first. */
	auto_at?: string;
}

/** How a dialog of pi looks on the page, where it differs from the terminal (src/ui/dialog.ts DialogSpec.web). */
export interface AskWeb {
	who?: string;
	title?: string;
	lead?: string;
	/** Replaces the dialog's body; "" when the other fields say it all. */
	text?: string;
	facts?: Array<[string, string]>;
	goals?: AskGoal[];
	rules?: AskRule[];
	allRules?: AskRule[];
	advisories?: string[];
	warnings?: string[];
	note?: string;
	/** Button labels, in the order of the dialog's choices ("Approve" for "Yes"). */
	labels?: string[];
	descriptions?: string[];
	danger?: number[];
	quiet?: number[];
	primary?: number;
	stack?: boolean;
	step?: [number, number];
}

export interface AskSpecLike {
	title: string;
	body: string;
	question?: string;
	choices: string[];
	vertical?: boolean;
	initial?: number;
	feedback?: { choice: number; prompt: string; required?: boolean };
	web?: AskWeb;
}

const LONG_LABEL = 26;
const TITLE_MAX = 110;

/**
 * A question written by a model, as the window's title: itself when short, else its first sentence
 * with the rest as the paragraph under it, else a plain title with the question as the text.
 */
export function askTitle(question: string, fallback: string): Pick<AskWeb, "title" | "lead" | "text"> {
	const q = question.trim();
	if (q.length <= TITLE_MAX && !q.includes("\n")) return { title: q, text: "" };
	const end = /[.?!](?=\s)/.exec(q);
	if (end && end.index < TITLE_MAX && !q.slice(0, end.index).includes("\n") && !q.slice(end.index + 1).includes("\n")) return { title: q.slice(0, end.index + 1), lead: q.slice(end.index + 1).trim(), text: "" };
	return { title: fallback, text: q };
}

export function askView(spec: AskSpecLike, runId: number | undefined): AskView {
	const w = spec.web ?? {};
	const choices: AskChoice[] = spec.choices.map((c, i) => {
		const description = w.descriptions?.[i];
		const tone = w.danger?.includes(i) ? "danger" : w.quiet?.includes(i) ? "quiet" : undefined;
		return { label: w.labels?.[i] ?? c, ...(description ? { description } : {}), ...(tone ? { tone } : {}) };
	});
	const stack = w.stack ?? ((spec.web ? false : !!spec.vertical) || choices.length > 3 || choices.some((c) => !!c.description || c.label.length > LONG_LABEL));
	const text = w.text ?? spec.body;
	const pick = <T>(v: T[] | undefined) => (v?.length ? v : undefined);
	return {
		who: w.who ?? "pi-security",
		run_id: runId ?? null,
		title: w.title ?? spec.question ?? spec.title,
		...(w.lead ? { lead: w.lead } : spec.web || !spec.question ? {} : { lead: spec.title }),
		...(text ? { text } : {}),
		...(pick(w.facts) ? { facts: w.facts } : {}),
		...(pick(w.goals) ? { goals: w.goals } : {}),
		...(pick(w.rules) ? { rules: w.rules } : {}),
		...(pick(w.allRules) ? { all_rules: w.allRules } : {}),
		...(pick(w.advisories) ? { advisories: w.advisories } : {}),
		...(pick(w.warnings) ? { warnings: w.warnings } : {}),
		...(w.note ? { note: w.note } : {}),
		choices,
		primary: Math.min(Math.max(0, w.primary ?? spec.initial ?? 0), choices.length - 1),
		stack,
		...(spec.feedback ? { feedback: { choice: spec.feedback.choice, prompt: spec.feedback.prompt, required: !!spec.feedback.required } } : {}),
		...(w.step ? { step: w.step } : {}),
	};
}

export interface AskAnswer {
	/** Index into the choices; null when the dialog was closed without one. */
	choice: number | null;
	feedback?: string;
	label?: string;
	/** Auto mode: why the reviewer chose this. */
	reason?: string;
}

export interface Ask {
	id: number;
	view: AskView;
	state: "pending" | "answered" | "closed";
	answer: AskAnswer | null;
	/** Where the answer came from: pi | web | auto. */
	via: string | null;
	created_at: string;
	answered_at: string | null;
	pid: number;
}

export const FEEDBACK_MAX_CHARS = 2000;
/** How long an answered question stays readable, so a page that had it open can say who answered. */
const ANSWERED_SHOWN_MS = 20_000;
const KEPT_MS = 5 * 60_000;

function toAsk(r: Row | undefined): Ask | undefined {
	return r ? ({ ...r, view: parseJson(r.view as string, {} as AskView), answer: r.answer ? parseJson(r.answer as string, null) : null } as unknown as Ask) : undefined;
}

export function pidAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		return (error as NodeJS.ErrnoException).code === "EPERM";
	}
}

/** Open a question. Questions settled a while ago, and those of sessions that are gone, are removed. */
export function createAsk(db: Db, view: AskView, pid = process.pid): number {
	return transaction(db, () => {
		const cutoff = new Date(Date.now() - KEPT_MS).toISOString();
		db.prepare("DELETE FROM open_asks WHERE state <> 'pending' AND answered_at < ?").run(cutoff);
		for (const r of db.prepare("SELECT DISTINCT pid FROM open_asks WHERE state = 'pending'").all() as Array<{ pid: number }>)
			if (r.pid !== pid && !pidAlive(r.pid)) db.prepare("DELETE FROM open_asks WHERE pid = ? AND state = 'pending'").run(r.pid);
		const r = db.prepare("INSERT INTO open_asks(run_id, view, pid, created_at) VALUES (?,?,?,?)").run(view.run_id, JSON.stringify(view), pid, nowIso());
		return Number(r.lastInsertRowid);
	});
}

export function getAsk(db: Db, id: number): Ask | undefined {
	return toAsk(db.prepare("SELECT * FROM open_asks WHERE id = ?").get(id) as Row | undefined);
}

/** What a page shows: questions waiting in a session that still runs, and those answered a moment ago. */
export function shownAsks(db: Db, alive: (pid: number) => boolean = pidAlive): Ask[] {
	const since = new Date(Date.now() - ANSWERED_SHOWN_MS).toISOString();
	const rows = db.prepare("SELECT * FROM open_asks WHERE state = 'pending' OR (state = 'answered' AND answered_at >= ?) ORDER BY id").all(since) as Row[];
	return rows.map((r) => toAsk(r)!).filter((a) => a.state !== "pending" || alive(a.pid));
}

export class AskError extends Error {}

/**
 * Record the answer once. Returns false when the question was already settled (answered in the other
 * place, or closed). Throws AskError for an answer the question does not offer.
 */
export function answerAsk(db: Db, id: number, input: { choice: number | null; feedback?: string; reason?: string }, via: "pi" | "web" | "auto"): boolean {
	const ask = getAsk(db, id);
	if (!ask) throw new AskError(`question #${id} does not exist`);
	const { choices, feedback: fb } = ask.view;
	let answer: AskAnswer;
	if (input.choice === null) answer = { choice: null };
	else {
		if (!Number.isInteger(input.choice) || input.choice < 0 || input.choice >= choices.length) throw new AskError("choice is not one of the question's choices");
		const text = (input.feedback ?? "").trim();
		if (text.length > FEEDBACK_MAX_CHARS) throw new AskError(`the text is ${text.length} characters; at most ${FEEDBACK_MAX_CHARS} are taken`);
		const typed = fb?.choice === input.choice;
		if (typed && fb!.required && !text && via === "web") throw new AskError("this answer needs its text");
		answer = { choice: input.choice, label: choices[input.choice]!.label, ...(typed ? { feedback: text } : {}), ...(input.reason ? { reason: input.reason } : {}) };
	}
	const r = db
		.prepare("UPDATE open_asks SET state = ?, answer = ?, via = ?, answered_at = ? WHERE id = ? AND state = 'pending'")
		.run(input.choice === null ? "closed" : "answered", JSON.stringify(answer), via, nowIso(), id);
	return Number(r.changes) > 0;
}

/** The asking session gave up on the question (an error, the session ending) without an answer. */
export function closeAsk(db: Db, id: number): void {
	db.prepare("UPDATE open_asks SET state = 'closed', answered_at = ? WHERE id = ? AND state = 'pending'").run(nowIso(), id);
}

/** Auto mode: say on the question when it will be answered automatically (undefined: it will not be). */
export function setAskAutoAt(db: Db, id: number, at: string | undefined): void {
	if (at) db.prepare("UPDATE open_asks SET view = json_set(view, '$.auto_at', ?) WHERE id = ? AND state = 'pending'").run(at, id);
	else db.prepare("UPDATE open_asks SET view = json_remove(view, '$.auto_at') WHERE id = ? AND state = 'pending'").run(id);
}
