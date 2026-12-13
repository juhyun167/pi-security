// Settled work, folded: a planner round reads the run's whole history in its round message, and a
// long run would push it past any size. Intents that ended and the facts they recorded are shown one
// line each until they have been out of use for a few rounds; then connected ones are folded into a
// digest, a summary the planner reads instead, with its records one tool call away (expand_digest).
//
// The invariant: every intent that ended appears in the round message, on a line of its own or in a
// digest that covers it, and the size stays bounded however long the run.
//
// - Hot: what work in progress still builds on, and what still waits for a decision. Live intents
//   (open, queued, running), their ancestors, what they recorded so far; intents with open leads;
//   records with open disputes or proposed changes, and the facts that raised them. Hot records are
//   never folded, and a folded record that turns hot leaves its digest.
// - Cold: an ended intent or a fact that is not hot. It is folded after delayRounds rounds of being
//   cold, together with the cold records it is connected to (an intent and what it recorded, an
//   intent and the one it was derived from), or with its cold siblings under one parent.
// - Goals and findings are never folded; a digest names the findings its intents recorded.
//
// Digests are derived data: dropping the three tables gives back the unfolded round message.
import { createHash } from "node:crypto";
import type { Db } from "./db.ts";
import { nowIso, parseJson, transaction } from "./db.ts";
import { languageIssues } from "./language.ts";
import { labelOf, nodeLabel } from "./refs.ts";
import { addEvent, openLeadsOf, ReviewError, truncate } from "./store.ts";

type Row = Record<string, any>;

export const FOLD = {
	/** Rounds a record stays cold before it is folded. */
	delayRounds: 4,
	/** Cold records not yet folded before a pass runs. */
	minUnfolded: 16,
	minBlock: 2,
	maxBlock: 30,
	/** Characters of a digest's body. */
	bodyChars: 900,
	/** Characters of all digests in a round message; older ones are named only. */
	budgetChars: 6000,
	/** Settled intents shown one line each before the oldest are named only. */
	settledLines: 80,
	/** Blocks folded in one pass. */
	blocksPerPass: 8,
	cooldownMs: 60_000,
} as const;

export type FoldParams = { -readonly [K in keyof typeof FOLD]: number };

const LIVE_INTENT = new Set(["open", "queued", "running"]);
const ENDED_INTENT = new Set(["done", "blocked", "exhausted", "failed", "cancelled"]);

// ── the graph ───────────────────────────────────────────────────

export interface GNode {
	id: number;
	kind: string;
	state: string;
	seq: number;
	run_id: number;
	title: string;
	updated_at: string;
	body: Row;
}

/** The run's records and how they descend: parents[x] are the records x builds on or came from. */
export interface Graph {
	nodes: Map<number, GNode>;
	parents: Map<number, number[]>;
	children: Map<number, number[]>;
	/** fact → the records it contradicts or confirms. */
	about: Map<number, number[]>;
}

export function loadGraph(db: Db, runId: number): Graph {
	const nodes = new Map<number, GNode>();
	for (const r of db.prepare("SELECT id, kind, state, seq, run_id, title, updated_at, body FROM nodes WHERE run_id = ?").all(runId) as Row[])
		nodes.set(r.id, { ...(r as GNode), body: parseJson(r.body, {}) });
	const parents = new Map<number, number[]>();
	const children = new Map<number, number[]>();
	const about = new Map<number, number[]>();
	const link = (parent: number, child: number) => {
		if (!nodes.has(parent) || !nodes.has(child)) return;
		(parents.get(child) ?? parents.set(child, []).get(child)!).push(parent);
		(children.get(parent) ?? children.set(parent, []).get(parent)!).push(child);
	};
	for (const e of db.prepare("SELECT src, dst, rel FROM edges WHERE run_id = ?").all(runId) as Array<{ src: number; dst: number; rel: string }>) {
		if (e.rel === "yields") link(e.src, e.dst);
		else if (e.rel === "derived_from") link(e.dst, e.src);
		else if ((e.rel === "contradicts" || e.rel === "confirms") && nodes.has(e.src)) (about.get(e.src) ?? about.set(e.src, []).get(e.src)!).push(e.dst);
	}
	return { nodes, parents, children, about };
}

const isLive = (n: GNode) => n.kind === "intent" && LIVE_INTENT.has(n.state);
const foldable = (n: GNode) => (n.kind === "intent" && ENDED_INTENT.has(n.state)) || n.kind === "fact";
const pending = (list: unknown) => Array.isArray(list) && list.some((x) => (x as Row)?.status === "open");

/** Records that work in progress builds on, or that wait for a decision. */
export function hotSet(db: Db, g: Graph): Set<number> {
	const hot = new Set<number>();
	const stack: number[] = [];
	for (const n of g.nodes.values()) if (isLive(n)) stack.push(n.id);
	// Ancestors of live intents.
	while (stack.length) {
		const id = stack.pop()!;
		if (hot.has(id)) continue;
		hot.add(id);
		stack.push(...(g.parents.get(id) ?? []));
	}
	for (const n of g.nodes.values()) {
		// What a live intent recorded so far.
		if (isLive(n)) for (const c of g.children.get(n.id) ?? []) hot.add(c);
		// Leads not answered yet.
		if (n.kind === "intent" && ENDED_INTENT.has(n.state) && openLeadsOf(db, n as never).length) hot.add(n.id);
		// Disputed records and findings with proposed changes, and the facts that raised them.
		if (pending(n.body.disputes) || pending(n.body.revisions)) {
			hot.add(n.id);
			for (const d of [...((n.body.disputes ?? []) as Row[]), ...((n.body.revisions ?? []) as Row[])]) if (d?.status === "open" && typeof d.fact_id === "number") hot.add(d.fact_id);
		}
	}
	return hot;
}

// ── cold stamps ─────────────────────────────────────────────────

/** The run's latest planner round, or 0 before the first. */
export function currentRound(db: Db, runId: number): number {
	return (db.prepare("SELECT COALESCE(MAX(round), 0) r FROM planner_rounds WHERE run_id = ?").get(runId) as { r: number }).r;
}

/** Folded records still in their digest, with the version they were folded at. */
function activeMembers(db: Db, runId: number): Map<number, { digest: number; version: string }> {
	const rows = db
		.prepare("SELECT m.node_id, m.digest_id, m.version FROM digest_members m JOIN run_digests d ON d.id = m.digest_id WHERE d.run_id = ? AND d.state = 'active' AND m.active = 1")
		.all(runId) as Array<{ node_id: number; digest_id: number; version: string }>;
	return new Map(rows.map((r) => [r.node_id, { digest: r.digest_id, version: r.version }]));
}

export interface ColdState {
	graph: Graph;
	hot: Set<number>;
	/** Cold records that are old enough to fold and are in no digest. */
	unfolded: number[];
}

/**
 * Once per planner round, before its message is written: records that went cold are stamped with the
 * round, records that are hot again or changed lose their stamp, and folded records that changed or
 * are in use again leave their digest (a digest left with fewer than two records is dropped, and its
 * records are shown one line each until they are folded again). No model is called.
 */
export function maintainFolds(db: Db, runId: number, round: number, p: Pick<FoldParams, "delayRounds" | "minBlock"> = FOLD): ColdState {
	return transaction(db, () => {
		const graph = loadGraph(db, runId);
		const hot = hotSet(db, graph);
		const stamps = new Map(
			(db.prepare("SELECT node_id, since, version FROM node_cold WHERE run_id = ?").all(runId) as Array<{ node_id: number; since: number; version: string }>).map((r) => [r.node_id, r]),
		);
		const cold = new Set<number>();
		for (const n of graph.nodes.values()) if (foldable(n) && !hot.has(n.id)) cold.add(n.id);
		const stamp = db.prepare("INSERT INTO node_cold(node_id, run_id, since, version) VALUES (?,?,?,?) ON CONFLICT(node_id) DO UPDATE SET since = excluded.since, version = excluded.version");
		const unstamp = db.prepare("DELETE FROM node_cold WHERE node_id = ?");
		for (const id of cold) {
			const s = stamps.get(id);
			const version = graph.nodes.get(id)!.updated_at;
			if (!s || s.version !== version) {
				stamp.run(id, runId, round, version);
				stamps.set(id, { node_id: id, since: round, version });
			}
		}
		for (const id of stamps.keys())
			if (!cold.has(id)) {
				unstamp.run(id);
				stamps.delete(id);
			}
		// Folded records that changed or are in use again leave their digest.
		const members = activeMembers(db, runId);
		const leave = db.prepare("UPDATE digest_members SET active = 0 WHERE node_id = ? AND digest_id = ?");
		const touched = new Set<number>();
		for (const [id, m] of members) {
			const n = graph.nodes.get(id);
			if (n && !hot.has(id) && n.updated_at === m.version) continue;
			leave.run(id, m.digest);
			members.delete(id);
			touched.add(m.digest);
		}
		for (const digest of touched) {
			const left = (db.prepare("SELECT COUNT(*) c FROM digest_members WHERE digest_id = ? AND active = 1").get(digest) as { c: number }).c;
			if (left >= p.minBlock) continue;
			db.prepare("UPDATE digest_members SET active = 0 WHERE digest_id = ?").run(digest);
			db.prepare("UPDATE run_digests SET state = 'superseded', superseded_at = ? WHERE id = ?").run(nowIso(), digest);
			for (const [id, m] of members) if (m.digest === digest) members.delete(id);
		}
		const unfolded = [...cold].filter((id) => !members.has(id) && round - stamps.get(id)!.since >= p.delayRounds).sort((a, b) => a - b);
		return { graph, hot, unfolded };
	});
}

// ── grouping ────────────────────────────────────────────────────

export interface Block {
	/** Records the digest covers, in order. */
	members: number[];
	/** Parents outside the block, given to the summary as context; never members. */
	anchors: number[];
}

/**
 * Connected cold records form a block; cold records left alone are grouped with their cold siblings
 * under one parent. A block larger than maxBlock is cut between its intents, each intent kept with
 * what it recorded. Blocks smaller than minBlock are not folded.
 */
export function groupBlocks(g: Graph, set: readonly number[], p: Pick<FoldParams, "minBlock" | "maxBlock"> = FOLD): Block[] {
	const inSet = new Set(set);
	const root = new Map<number, number>(set.map((id) => [id, id]));
	const find = (x: number): number => {
		while (root.get(x) !== x) {
			root.set(x, root.get(root.get(x)!)!);
			x = root.get(x)!;
		}
		return x;
	};
	const union = (a: number, b: number) => {
		const ra = find(a);
		const rb = find(b);
		if (ra !== rb) root.set(Math.max(ra, rb), Math.min(ra, rb));
	};
	for (const id of set) for (const c of g.children.get(id) ?? []) if (inSet.has(c)) union(id, c);
	const components = () => {
		const out = new Map<number, number[]>();
		for (const id of set) {
			const r = find(id);
			(out.get(r) ?? out.set(r, []).get(r)!).push(id);
		}
		return out;
	};
	// Records left alone, grouped with their siblings under one parent.
	const byParent = new Map<number, number[]>();
	for (const ids of components().values()) {
		if (ids.length !== 1) continue;
		for (const parent of g.parents.get(ids[0]!) ?? []) (byParent.get(parent) ?? byParent.set(parent, []).get(parent)!).push(ids[0]!);
	}
	for (const siblings of byParent.values()) for (const s of siblings.slice(1)) if (find(s) !== find(siblings[0]!)) union(siblings[0]!, s);

	const blocks: Block[] = [];
	for (const ids of components().values()) {
		ids.sort((a, b) => a - b);
		for (const members of cut(g, ids, inSet, p.maxBlock)) {
			if (members.length < p.minBlock) continue;
			const mine = new Set(members);
			const anchors = new Set<number>();
			for (const m of members) for (const parent of g.parents.get(m) ?? []) if (!mine.has(parent)) anchors.add(parent);
			blocks.push({ members, anchors: [...anchors].sort((a, b) => a - b) });
		}
	}
	return blocks.sort((a, b) => a.members[0]! - b.members[0]!);
}

/** A block in pieces of at most max records: an intent stays with what it recorded, pieces follow the record order. */
function cut(g: Graph, ids: number[], inSet: Set<number>, max: number): number[][] {
	if (ids.length <= max) return [ids];
	const placed = new Set<number>();
	const units: number[][] = [];
	for (const id of ids) {
		if (placed.has(id)) continue;
		const n = g.nodes.get(id)!;
		const unit = [id];
		placed.add(id);
		if (n.kind === "intent")
			for (const c of g.children.get(id) ?? [])
				if (inSet.has(c) && !placed.has(c) && g.nodes.get(c)?.kind === "fact") {
					unit.push(c);
					placed.add(c);
				}
		units.push(unit);
	}
	const pieces: number[][] = [];
	let piece: number[] = [];
	for (const unit of units) {
		if (piece.length && piece.length + unit.length > max) {
			pieces.push(piece);
			piece = [];
		}
		piece.push(...unit);
	}
	if (piece.length) pieces.push(piece);
	return pieces.map((x) => x.sort((a, b) => a - b));
}

export function blockSignature(g: Graph, b: Block): string {
	const h = createHash("sha256");
	for (const m of b.members) h.update(`m${m}:${g.nodes.get(m)?.updated_at};`);
	for (const a of b.anchors) h.update(`a${a}:${g.nodes.get(a)?.updated_at};`);
	return h.digest("hex").slice(0, 32);
}

// ── what a digest says ──────────────────────────────────────────

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];

/** Findings the block's intents recorded, most severe first. */
function blockFindings(db: Db, g: Graph, b: Block): Array<{ id: number; severity: string }> {
	const ids = new Set<number>();
	for (const m of b.members) if (g.nodes.get(m)?.kind === "intent") for (const c of g.children.get(m) ?? []) if (g.nodes.get(c)?.kind === "finding") ids.add(c);
	if (!ids.size) return [];
	const rows = db.prepare(`SELECT node_id id, severity FROM finding_attrs WHERE node_id IN (${[...ids].map(() => "?").join(",")})`).all(...ids) as Array<{ id: number; severity: string }>;
	return rows.sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity) || x.id - y.id);
}

const label = (g: Graph, id: number) => {
	const n = g.nodes.get(id);
	return n ? nodeLabel(n) : `record ${id}`;
};

/** What a record shows of what it found: an intent's outcome and summary, a fact's confidence. */
function recordLine(g: Graph, id: number, chars: number): string {
	const n = g.nodes.get(id)!;
	if (n.kind === "intent") {
		const recorded = (g.children.get(id) ?? []).map((c) => label(g, c));
		return `${label(g, id)} [${n.state}] ${truncate(n.title, chars)}${recorded.length ? ` -> ${recorded.join(", ")}` : " -> nothing recorded"}`;
	}
	const confidence = n.body.confidence ? ` (${n.body.confidence}${n.state === "dismissed" ? ", dismissed" : ""})` : n.state === "dismissed" ? " (dismissed)" : "";
	return `${label(g, id)}${confidence} ${truncate(n.title, chars)}`;
}

/** Written by pi-security, never by a model: what the digest covers, by number. */
export function digestHead(db: Db, g: Graph, b: Block): string {
	const intents = b.members.filter((m) => g.nodes.get(m)?.kind === "intent");
	const facts = b.members.filter((m) => g.nodes.get(m)?.kind === "fact");
	const byState = new Map<string, number>();
	for (const i of intents) {
		const s = g.nodes.get(i)!.state;
		byState.set(s, (byState.get(s) ?? 0) + 1);
	}
	const inferred = facts.filter((f) => g.nodes.get(f)!.body.confidence === "inferred").length;
	const findings = blockFindings(db, g, b);
	const parts = [
		`${b.members.length} records`,
		intents.length ? `intents ${intents.map((i) => `#${g.nodes.get(i)!.seq}`).join(", ")} (${[...byState].map(([s, c]) => `${c} ${s}`).join(", ")})` : "",
		facts.length ? `facts ${facts.length}${inferred ? ` (${inferred} inferred)` : ""}` : "",
		findings.length ? `findings recorded: ${findings.map((f) => `${label(g, f.id)} ${f.severity}`).join(", ")}` : "",
	];
	return parts.filter(Boolean).join(" · ");
}

/** The body when no model writes one: the records, one line each, as long as the body may be. */
export function fallbackBody(g: Graph, b: Block, chars: number = FOLD.bodyChars): string {
	const mine = new Set(b.members);
	const lines: string[] = [];
	const shown = new Set<number>();
	for (const m of b.members) {
		const n = g.nodes.get(m)!;
		if (n.kind === "intent") {
			lines.push(recordLine(g, m, 90));
			for (const c of g.children.get(m) ?? []) if (mine.has(c)) shown.add(c);
		}
	}
	for (const m of b.members) if (!shown.has(m) && g.nodes.get(m)!.kind === "fact") lines.push(recordLine(g, m, 90));
	const out: string[] = [];
	let used = 0;
	for (const [i, line] of lines.entries()) {
		const more = `... ${lines.length - i} more (expand_digest)`;
		if (used + line.length + 1 > chars - (i < lines.length - 1 ? more.length + 1 : 0)) {
			out.push(more);
			break;
		}
		out.push(line);
		used += line.length + 1;
	}
	return out.join("\n");
}

/** What the model is given: the records with what they found, how they connect, and their context. */
export function digestInput(db: Db, g: Graph, b: Block): string {
	const mine = new Set(b.members);
	const lines = ["Records to summarize:"];
	for (const m of b.members) {
		const n = g.nodes.get(m)!;
		const what =
			n.kind === "intent"
				? `${n.body.objective ? ` | objective: ${truncate(String(n.body.objective), 300)}` : ""}${n.body.outcome?.summary ? ` | worker summary: ${truncate(String(n.body.outcome.summary), 400)}` : ""}`
				: `${n.body.detail ? ` | detail: ${truncate(String(n.body.detail), 300)}` : ""}${n.body.evidence ? ` | evidence: ${truncate(String(n.body.evidence), 200)}` : ""}`;
		lines.push(`- ${recordLine(g, m, 200)}${what}`.replace(/\s+/g, " "));
	}
	const edges: string[] = [];
	for (const m of b.members) for (const c of g.children.get(m) ?? []) if (mine.has(c)) edges.push(`- ${label(g, c)} came from ${label(g, m)}`);
	if (edges.length) lines.push("", "How they connect:", ...edges);
	const findings = blockFindings(db, g, b);
	if (findings.length) lines.push("", "Findings these intents reported (not part of the summary; name them by number only):", ...findings.map((f) => `- ${label(g, f.id)} ${f.severity}: ${truncate(g.nodes.get(f.id)?.title ?? "", 160)}`));
	if (b.anchors.length)
		lines.push("", "Context, not to be summarized (the records these came from):", ...b.anchors.slice(0, 6).map((a) => `- ${recordLine(g, a, 160)}`));
	return lines.join("\n");
}

const CITATION = /\b(intent|fact|finding) #(\d+)\b/g;

/** Why a model's body cannot be used, or [] when it can. */
export function checkBody(g: Graph, b: Block, body: string, opts: { chars?: number; language?: string } = {}): string[] {
	const problems: string[] = [];
	const chars = opts.chars ?? FOLD.bodyChars;
	if (!body.trim()) return ["the body is empty"];
	if (body.length > chars) problems.push(`the body has ${body.length} characters; keep it under ${chars}`);
	const allowed = new Set<string>([...b.members, ...b.anchors].map((id) => label(g, id)));
	for (const f of b.members.flatMap((m) => g.children.get(m) ?? [])) if (g.nodes.get(f)?.kind === "finding") allowed.add(label(g, f));
	const cited = [...body.matchAll(CITATION)].map((m) => `${m[1]} #${m[2]}`);
	if (!cited.length) problems.push("no conclusion names its records; cite them as in (fact #7, intent #3)");
	const unknown = [...new Set(cited.filter((c) => !allowed.has(c)))];
	if (unknown.length) problems.push(`it names records that are not among those given: ${unknown.join(", ")}`);
	if (opts.language) problems.push(...languageIssues(body, opts.language, "the body"));
	return problems;
}

// ── writing digests ─────────────────────────────────────────────

/** A model call for a digest's body: its text, and what it cost when known. */
export type DigestComplete = (system: string, user: string) => Promise<{ text: string; usage?: unknown; model?: string }>;

export interface FoldOptions {
	/** The model that writes bodies; without one the bodies list the records. */
	complete?: DigestComplete;
	/** The system prompt for complete. */
	system?: string;
	/** The run's language, checked in the model's body. */
	language?: string;
	/** Called with what a model call cost. */
	usage?: (usage: unknown, model?: string) => void;
	params?: Partial<FoldParams>;
}

export interface FoldResult {
	digests: number[];
	fallback: number;
	skipped: number;
}

/**
 * Fold the cold records that are old enough into digests, when there are at least minUnfolded of
 * them. Bodies are written by the model when there is one, and checked: a body that names records it
 * was not given, has no citations, or is too long is asked for once more, then replaced by the list
 * of records. Before a digest is stored, records that turned hot or changed meanwhile are left out.
 */
export async function foldSettledWork(db: Db, runId: number, opts: FoldOptions = {}): Promise<FoldResult> {
	const p: FoldParams = { ...FOLD, ...opts.params };
	const result: FoldResult = { digests: [], fallback: 0, skipped: 0 };
	const round = currentRound(db, runId);
	const state = maintainFolds(db, runId, round, p);
	if (state.unfolded.length < p.minUnfolded) return result;
	const blocks = groupBlocks(state.graph, state.unfolded, p).slice(0, p.blocksPerPass);
	for (const block of blocks) {
		let body: string | undefined;
		let source: "model" | "fallback" = "fallback";
		if (opts.complete && opts.system) {
			const input = digestInput(db, state.graph, block);
			let ask = input;
			for (let attempt = 0; attempt < 2 && !body; attempt++) {
				try {
					const reply = await opts.complete(opts.system, ask);
					if (reply.usage) opts.usage?.(reply.usage, reply.model);
					const text = reply.text.trim();
					const problems = checkBody(state.graph, block, text, { chars: p.bodyChars, language: opts.language });
					if (!problems.length) {
						body = text;
						source = "model";
					} else ask = `${input}\n\nYour previous summary could not be used: ${problems.join("; ")}. Write it again.`;
				} catch {
					break;
				}
			}
		}
		if (!body) result.fallback++;
		const id = storeDigest(db, runId, block, body ?? fallbackBody(state.graph, block, p.bodyChars), source, round, p);
		if (id) result.digests.push(id);
		else result.skipped++;
	}
	return result;
}

/** Store a digest of the block's records that are still cold, unchanged, and in no digest. Returns its id, or undefined when fewer than minBlock remain. */
export function storeDigest(db: Db, runId: number, block: Block, body: string, source: "model" | "fallback", round: number, p: Pick<FoldParams, "minBlock"> = FOLD): number | undefined {
	return transaction(db, () => {
		const g = loadGraph(db, runId);
		const hot = hotSet(db, g);
		const folded = activeMembers(db, runId);
		const versions = new Map(
			(db.prepare(`SELECT node_id, version FROM node_cold WHERE run_id = ?`).all(runId) as Array<{ node_id: number; version: string }>).map((r) => [r.node_id, r.version]),
		);
		const members = block.members.filter((m) => {
			const n = g.nodes.get(m);
			return n && foldable(n) && !hot.has(m) && !folded.has(m) && versions.get(m) === n.updated_at;
		});
		if (members.length < p.minBlock) return undefined;
		const final: Block = { members, anchors: block.anchors };
		const seq = (db.prepare("SELECT COALESCE(MAX(seq), 0) + 1 n FROM run_digests WHERE run_id = ?").get(runId) as { n: number }).n;
		const r = db
			.prepare("INSERT INTO run_digests(run_id, seq, state, signature, body, source, anchors, round, created_at) VALUES (?,?,?,?,?,?,?,?,?)")
			.run(runId, seq, "active", blockSignature(g, final), body, source, JSON.stringify(final.anchors), round, nowIso());
		const id = Number(r.lastInsertRowid);
		const add = db.prepare("INSERT INTO digest_members(digest_id, node_id, version) VALUES (?,?,?)");
		for (const m of members) add.run(id, m, g.nodes.get(m)!.updated_at);
		addEvent(db, runId, "digest_made", "system", `digest #${seq}: ${members.length} settled records folded (${source === "model" ? "summarized" : "listed"})`);
		return id;
	});
}

// ── reading digests ─────────────────────────────────────────────

export interface DigestView {
	id: number;
	seq: number;
	head: string;
	body: string;
	source: "model" | "fallback";
	/** Records still in it. */
	members: number[];
	/** Records that left it since it was written (changed, or in use again). */
	left: number[];
	anchors: number[];
	round: number | null;
	created_at: string;
}

export function hasDigestTables(db: Db): boolean {
	return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'run_digests'").get();
}

/** The run's active digests, the one with the newest records first. */
export function activeDigests(db: Db, runId: number): DigestView[] {
	if (!hasDigestTables(db)) return [];
	const rows = db.prepare("SELECT * FROM run_digests WHERE run_id = ? AND state = 'active'").all(runId) as Row[];
	if (!rows.length) return [];
	const g = loadGraph(db, runId);
	return rows
		.map((r) => digestView(db, g, r))
		.sort((a, b) => Math.max(...b.members, ...b.left) - Math.max(...a.members, ...a.left));
}

function digestView(db: Db, g: Graph, r: Row): DigestView {
	const rows = db.prepare("SELECT node_id, active FROM digest_members WHERE digest_id = ? ORDER BY node_id").all(r.id) as Array<{ node_id: number; active: number }>;
	const members = rows.filter((m) => m.active).map((m) => m.node_id);
	const left = rows.filter((m) => !m.active).map((m) => m.node_id);
	const anchors = parseJson<number[]>(r.anchors, []);
	return { id: r.id, seq: r.seq, head: digestHead(db, g, { members: [...members, ...left].sort((a, b) => a - b), anchors }), body: r.body, source: r.source, members, left, anchors, round: r.round, created_at: r.created_at };
}

/** One digest of the run by its number, in whatever state. */
export function getDigest(db: Db, runId: number, seq: number): (DigestView & { state: string }) | undefined {
	if (!hasDigestTables(db)) return undefined;
	const r = db.prepare("SELECT * FROM run_digests WHERE run_id = ? AND seq = ?").get(runId, seq) as Row | undefined;
	return r ? { ...digestView(db, loadGraph(db, runId), r), state: r.state } : undefined;
}

/** "digest #3", "3", or 3 as a digest's number. */
export function parseDigestRef(value: unknown): number {
	const m = typeof value === "number" ? [String(value), String(value)] : /^\s*(?:digest\s*)?#?\s*(\d+)\s*$/i.exec(String(value ?? ""));
	const n = m ? Number(m[1]) : NaN;
	if (!Number.isInteger(n) || n < 1) throw new ReviewError(`digest must be a digest's number, such as "digest #3" (got ${JSON.stringify(value)})`);
	return n;
}

/** The records a digest covers, for expand_digest. */
export function expandDigest(db: Db, runId: number, seq: number): Row {
	const d = getDigest(db, runId, seq);
	if (!d) throw new ReviewError(`digest #${seq} does not exist in run #${runId}`);
	const g = loadGraph(db, runId);
	const record = (id: number, left: boolean) => {
		const n = g.nodes.get(id);
		if (!n) return { record: labelOf(db, id), deleted: true };
		return {
			record: nodeLabel(n),
			state: n.state,
			title: n.title,
			...(n.kind === "fact" && n.body.confidence ? { confidence: n.body.confidence } : {}),
			...(n.kind === "intent" ? { recorded: (g.children.get(id) ?? []).map((c) => label(g, c)) } : {}),
			...(n.kind === "intent" && n.body.outcome?.summary ? { worker_summary: truncate(String(n.body.outcome.summary), 600) } : {}),
			...(left ? { left_the_digest: true } : {}),
		};
	};
	return {
		digest: `digest #${d.seq}`,
		state: d.state,
		head: d.head,
		body: d.body,
		written_by: d.source === "model" ? "the planner's model, checked against the records it names" : "pi-security (a list of the records)",
		records: [...d.members.map((id) => record(id, false)), ...d.left.map((id) => record(id, true))],
		context: d.anchors.map((a) => label(g, a)),
		note: "A digest is a summary, not evidence. Before you rely on a conclusion, read its records with get_node; prove goals with facts and findings.",
	};
}

/** Ended intents in no digest, the newest first: what the round message shows one line each. */
export function settledLines(db: Db, runId: number, limit: number = FOLD.settledLines): string[] {
	const g = loadGraph(db, runId);
	const folded = hasDigestTables(db) ? activeMembers(db, runId) : new Map();
	const hot = folded.size ? hotSet(db, g) : new Set<number>();
	const ended = [...g.nodes.values()]
		.filter((n) => n.kind === "intent" && ENDED_INTENT.has(n.state))
		.filter((n) => {
			const m = folded.get(n.id);
			return !m || hot.has(n.id) || m.version !== n.updated_at;
		})
		.sort((a, b) => b.seq - a.seq);
	const lines = ended.slice(0, limit).map((n) => `  ${recordLine(g, n.id, 100)}`);
	if (ended.length > limit) {
		const rest = ended.slice(limit);
		lines.push(`  (+${rest.length} older: ${rest.map((n) => `#${n.seq}`).join(", ")}; read them with get_node)`);
	}
	return lines;
}

/** The digests as the round message shows them: the newest within the budget, the others named. */
export function digestLines(db: Db, runId: number, budget: number = FOLD.budgetChars): string[] {
	const digests = activeDigests(db, runId);
	if (!digests.length) return [];
	const lines: string[] = [];
	let used = 0;
	const named: string[] = [];
	for (const d of digests) {
		const left = d.left.length ? ` · ${d.left.length} of its records left it since and are shown with the work they belong to` : "";
		const text = [`  digest #${d.seq} · ${d.head}${left}`, ...d.body.split("\n").map((l) => `    ${l}`)];
		const size = text.reduce((n, l) => n + l.length + 1, 0);
		if (used + size > budget && lines.length) {
			named.push(`digest #${d.seq}`);
			continue;
		}
		lines.push(...text);
		used += size;
	}
	if (named.length) lines.push(`  (+${named.length} older digests: ${named.join(", ")}; read them with expand_digest)`);
	return lines;
}

/**
 * Runs one fold pass at a time per run, never holding up the caller. A pass that folded something
 * (fold resolves true) is not followed by another within the cooldown; one that found too little is.
 */
export class FoldScheduler {
	private readonly running = new Set<number>();
	private readonly last = new Map<number, number>();
	private readonly fold: (runId: number) => Promise<boolean>;
	private readonly cooldownMs: number;
	private readonly onError: (runId: number, error: unknown) => void;
	private readonly now: () => number;

	constructor(fold: (runId: number) => Promise<boolean>, opts: { cooldownMs?: number; onError?: (runId: number, error: unknown) => void; now?: () => number } = {}) {
		this.fold = fold;
		this.cooldownMs = opts.cooldownMs ?? FOLD.cooldownMs;
		this.onError = opts.onError ?? (() => {});
		this.now = opts.now ?? Date.now;
	}

	/** Start a pass unless one runs, or one that folded something ended within the cooldown. Returns the pass, or undefined. */
	kick(runId: number): Promise<void> | undefined {
		if (this.running.has(runId)) return undefined;
		const last = this.last.get(runId);
		if (last !== undefined && this.now() - last < this.cooldownMs) return undefined;
		this.running.add(runId);
		return this.fold(runId)
			.then(
				(folded) => {
					if (folded) this.last.set(runId, this.now());
				},
				(error) => {
					this.last.set(runId, this.now());
					this.onError(runId, error);
				},
			)
			.finally(() => this.running.delete(runId));
	}

	busy(runId: number): boolean {
		return this.running.has(runId);
	}
}
