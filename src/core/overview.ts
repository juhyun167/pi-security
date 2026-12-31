// Situation views rendered from the DB: run_overview, get_assignment (worker), the run state and the
// changes of a planner round's message, and the compaction checkpoint. All are deterministic.
import { listNotes } from "./rounds.ts";
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { activeAdvisories, browserAllowed, idaAllowed, needsInspection, ruleLine } from "../policy/policy.ts";
import type { Db } from "./db.ts";
import { parseJson } from "./db.ts";
import { digestLines, settledLines } from "./digest.ts";
import { getEnforcement, getPolicy, listBlocks, type PolicyBlock } from "./policy-store.ts";
import { planOf, presentBody, presentFact, yieldedLabels } from "./present.ts";
import { intentDirName, labelOf, labelsOf, leadLabel, type LeadRef, nodeLabel, seqOf, seqsOf } from "./refs.ts";
import {
	componentCounts,
	componentCoverage,
	getNodeRow,
	getRun,
	getScope,
	goalCompletion,
	goalProgress,
	goalsProvedBy,
	intentCounts,
	leadsOf,
	listOpenDisputes,
	listOpenRevisions,
	type FindingChanges,
	listFacts,
	listGoals,
	listIntents,
	listRuns,
	maxEventId,
	type NodeRow,
	openLeadsOf,
	type RunRow,
	upstreamIntents,
	severityCounts,
	similarFindings,
	type TargetUse,
	targetQueue,
	targetUseOf,
	truncate,
	yieldedBy,
	listContinuations,
} from "./store.ts";

type Row = Record<string, any>;

function blockLine(db: Db, b: PolicyBlock): string {
	const who = b.actor === "planner" ? "planner" : labelOf(db, b.intent_id);
	return `${who}: ${b.action} ${b.target} (${b.rule_id ?? "default deny"})${b.count > 1 ? ` x${b.count}` : ""}`;
}

/** One attempt of the user to log in through request_user_login, read from the run's events. */
export interface LoginAttempt {
	name: string;
	at: string;
	saved: boolean;
	/** Whether the page only a logged-in user can open was shown; null when no check was made. */
	logged_in: boolean | null;
	/** Why nothing was saved. */
	note?: string;
}

/** Every login attempt of the run, oldest first. */
export function loginAttempts(db: Db, runId: number): LoginAttempt[] {
	const rows = db.prepare("SELECT kind, summary, at FROM run_events WHERE run_id = ? AND kind IN ('user_login','user_login_failed','user_login_declined') ORDER BY id").all(runId) as Row[];
	const out: LoginAttempt[] = [];
	for (const r of rows) {
		const summary = String(r.summary);
		const name = /^login "([^"]+)"/.exec(summary)?.[1];
		if (!name) continue;
		const saved = r.kind === "user_login";
		const logged_in = /logged-in check passed/.test(summary) ? true : /logged-in check FAILED/.test(summary) ? false : null;
		const note = saved ? undefined : r.kind === "user_login_declined" ? "the user declined to open the window" : (/ not saved: ([^;]*)/.exec(summary)?.[1] ?? "").trim();
		out.push({ name, at: String(r.at), saved, logged_in, ...(note ? { note } : {}) });
	}
	return out;
}

/**
 * The logins the user saved in this run through request_user_login: a name counts when its latest
 * attempt that reached the save succeeded (a failed save removes the earlier file; declining and cancelling keep it).
 */
export function savedLogins(db: Db, runId: number): LoginAttempt[] {
	const latest = new Map<string, LoginAttempt>();
	// Declining and cancelling leave the saved file as it was.
	for (const a of loginAttempts(db, runId)) if (a.saved || !/^the user (declined|cancelled)/.test(a.note ?? "")) latest.set(a.name, a);
	return [...latest.values()].filter((a) => a.saved);
}

/** Names of the saved logins. */
export function savedUserLogins(db: Db, runId: number): string[] {
	return savedLogins(db, runId).map((a) => a.name);
}

const loginState = (a: LoginAttempt) => (a.logged_in === true ? "logged-in check passed" : a.logged_in === false ? "logged-in check FAILED: most likely not a logged-in session" : "not checked");

/** Policy in force, sandbox state, and refused accesses of a run, for the planner and workers. */
export function rulesOfEngagement(db: Db, runId: number, opts: { intentId?: number; recent?: number } = {}): Row {
	const pv = getPolicy(db, runId);
	const enforcement = getEnforcement(db, runId);
	const blocks = listBlocks(db, runId, opts.intentId !== undefined ? { intentId: opts.intentId } : {});
	const recent = [...blocks].sort((a, b) => (b.last_at > a.last_at ? 1 : -1)).slice(0, opts.recent ?? 8);
	return {
		policy_version: pv?.version ?? null,
		rules: pv ? pv.policy.rules.filter((r) => !r.disabled).map(ruleLine) : [],
		advisories: activeAdvisories(pv?.policy),
		...(pv && (pv.policy.rules.some((r) => r.disabled) || pv.policy.advisories_off.length)
			? { switched_off_by_user: [...pv.policy.rules.filter((r) => r.disabled).map(ruleLine), ...pv.policy.advisories_off.map((a) => `advisory: ${a}`)] }
			: {}),
		defaults: "deny every connection and request no rule allows; local file access is not restricted",
		...(needsInspection(pv?.policy)
			? {
					http_inspection:
						"on: every HTTP(S) request is checked against the http.request rules; a response whose body starts with [pi-security policy] is pi-security's refusal, not the target's answer. Non-HTTP protocols, WebSocket, gRPC, Java clients and TRACE do not work in this run.",
				}
			: {}),
		...(browserAllowed(pv?.policy) ? { browser: "allowed: workers have the browser tool (headless Chromium); its traffic follows these rules" } : {}),
		...(idaAllowed(pv?.policy) ? { ida: "allowed: workers have the ida_* tools (IDA Pro); their Python runs outside the sandbox and these rules do not reach it, so it is for analysis only" } : {}),
		// The planner decides from the record whether a login exists, not from what the chat says.
		...(browserAllowed(pv?.policy) && opts.intentId === undefined
			? {
					user_logins: savedLogins(db, runId).map((a) => ({ name: a.name, saved_at: a.at, logged_in: a.logged_in === null ? "not checked" : a.logged_in })),
					// The saved logins change only through an attempt listed here.
					login_attempts: loginAttempts(db, runId)
						.slice(-6)
						.map((a) => `${a.at} "${a.name}": ${a.saved ? `saved, ${loginState(a)}` : `not saved (${a.note ?? "no reason recorded"})`}`),
				}
			: {}),
		sandbox: enforcement?.sandbox ?? "enforced",
		...(enforcement?.sandbox === "disabled" ? { sandbox_disabled_reason: enforcement.reason ?? "" } : {}),
		...(enforcement?.upstream ? { upstream_proxy: enforcement.upstream } : {}),
		refused: { total: blocks.reduce((n, b) => n + b.count, 0), recent: recent.map((b) => blockLine(db, b)) },
		...(!pv ? { note: "No approved policy yet: every network connection from bash is refused until the user approves one through request_policy_approval." } : {}),
	};
}

/** Text form used by the planner overview and the compaction checkpoint. */
export function renderRoeLines(db: Db, runId: number): string[] {
	const r = rulesOfEngagement(db, runId, { recent: 5 });
	const lines: string[] = [];
	const sandbox = r.sandbox === "disabled" ? `sandbox NOT enforced (the user chose to run without it: ${r.sandbox_disabled_reason})` : "sandbox enforced";
	if (r.policy_version === null) lines.push(`Rules of engagement: no approved policy yet (all connections refused) · ${sandbox}`);
	else {
		lines.push(`Rules of engagement: policy v${r.policy_version} · ${sandbox}${r.upstream_proxy ? ` · upstream proxy ${r.upstream_proxy}` : ""}`);
		for (const rule of r.rules) lines.push(`  ${rule}`);
		for (const a of r.advisories) lines.push(`  advisory (not enforced): ${a}`);
		for (const off of r.switched_off_by_user ?? []) lines.push(`  switched off by the user, not applied: ${off}`);
		if (r.http_inspection) lines.push(`  HTTP inspection ${r.http_inspection}`);
		if (r.browser) lines.push(`  browser ${r.browser}`);
		if (r.ida) lines.push(`  IDA ${r.ida}`);
		if (r.user_logins)
			lines.push(
				r.user_logins.length
					? `  user logins saved: ${r.user_logins
							.map((l: { name: string; saved_at: string; logged_in: boolean | string }) => `${l.name} (saved ${l.saved_at}, ${l.logged_in === true ? "logged-in check passed" : l.logged_in === false ? "logged-in check FAILED: most likely not a logged-in session" : "not checked"})`)
							.join(", ")} (workers find them in get_assignment)`
					: "  user logins saved: none (request_user_login saves one; workers cannot log in where only the user can)",
			);
		if (r.login_attempts?.length) lines.push(`  login attempts, latest last (a saved login changes only through a new one): ${r.login_attempts.join("; ")}`);
	}
	if (r.refused.total) lines.push(`Refused accesses: ${r.refused.total} · recent: ${r.refused.recent.join("; ")}`);
	return lines;
}

/**
 * Records with a contradiction the planner has not judged, with what to weigh (docs/DESIGN.md §27).
 * Shown in every planner round until each is settled.
 */
export function disputeLines(db: Db, runId: number): string[] {
	const lines: string[] = [];
	for (const { target, disputes } of listOpenDisputes(db, runId)) {
		const attrs = target.kind === "finding" ? (db.prepare("SELECT severity, verification_status FROM finding_attrs WHERE node_id = ?").get(target.id) as Row) : undefined;
		const facts = disputes.map((d) => getNodeRow(db, d.fact_id)).filter((f): f is NodeRow => !!f);
		const firm = target.kind === "finding" ? attrs?.verification_status === "confirmed" : target.body.confidence === "observed";
		const weak = facts.length > 0 && facts.every((f) => f.body.confidence === "inferred");
		lines.push(
			`  ${nodeLabel(target)}${attrs ? ` [${attrs.severity}, ${attrs.verification_status}]` : ` (${target.body.confidence})`} "${truncate(target.title, 100)}" is contradicted by ${facts
				.map((f) => `${nodeLabel(f, runId)} (${f.body.confidence}) "${truncate(f.title, 100)}"`)
				.join(", ")}.`,
		);
		lines.push(
			weak && firm
				? `    The contradiction is inferred and the record was ${target.kind === "finding" ? "confirmed" : "observed"}: dispatch one re-check intent with both in parent_ids before deciding.`
				: "    Compare both with get_node, then judge_record: refuted, upheld (a failed reproduction is not a disproof: a policy refusal, a missing login, or another environment may explain it), or amended when the weakness is real but smaller.",
		);
		for (const { goal, remaining } of goalsProvedBy(db, target.id))
			lines.push(
				remaining.length
					? `    It is evidence for met ${nodeLabel(goal)} (other evidence: ${labelsOf(db, remaining).join(", ")}): when refuting, put the goal in keep_goals or reopen_goals.`
					: `    It is the only evidence for met ${nodeLabel(goal)}: refuting it reopens the goal.`,
			);
	}
	return lines.length ? ["Disputed records (settle each):", ...lines] : [];
}

/** What a proposal changes, in one line. */
function changeText(c: FindingChanges): string {
	const parts: string[] = [];
	if (c.severity) parts.push(`severity ${c.severity}`);
	if (c.category) parts.push(`category ${c.category}`);
	if (c.cwe !== undefined) parts.push(`cwe ${c.cwe ?? "none"}`);
	if (c.affected_component_ids) parts.push(`affected components ${c.affected_component_ids.map((id) => `#${id}`).join(", ")}`);
	for (const k of ["title", "description", "impact", "evidence", "verification_summary", "remediation"] as const) if (c[k]) parts.push(`${k} "${truncate(c[k]!, 80)}"`);
	return parts.join("; ");
}

/**
 * Findings with changes a later fact proposed and the planner has not decided on (docs/DESIGN.md §27).
 * Shown in every planner round until each is decided.
 */
export function revisionLines(db: Db, runId: number): string[] {
	const lines: string[] = [];
	for (const { target, revisions } of listOpenRevisions(db, runId)) {
		const attrs = db.prepare("SELECT severity, verification_status FROM finding_attrs WHERE node_id = ?").get(target.id) as Row;
		lines.push(`  ${nodeLabel(target)} [${attrs.severity}, ${attrs.verification_status}] "${truncate(target.title, 100)}":`);
		for (const r of revisions) {
			const fact = getNodeRow(db, r.fact_id);
			lines.push(`    ${labelOf(db, r.fact_id, runId)}${fact ? ` (${fact.body.confidence}) "${truncate(fact.title, 100)}"` : ""} proposes ${changeText(r.changes)}.`);
		}
	}
	return lines.length
		? [
				"Proposed changes of findings (decide each):",
				...lines,
				"  Read the finding and the fact with get_node, then judge_record: amended with accept naming the facts whose changes apply (changes overrides single fields; proposals not accepted are rejected), or upheld to keep the finding as it is.",
			]
		: [];
}

/** What the facts an intent recorded did to other records: confirmations, withdrawals, links to prior runs. */
function linkLines(db: Db, intentId: number): string[] {
	const rows = db
		.prepare(
			`SELECT e.src, e.rel, e.dst FROM edges e WHERE e.rel IN ('confirms','contradicts')
       AND e.src IN (SELECT dst FROM edges WHERE src = ? AND rel = 'yields') ORDER BY e.src, e.dst`,
		)
		.all(intentId) as Row[];
	const intent = getNodeRow(db, intentId);
	const lines: string[] = [];
	for (const r of rows) {
		const target = getNodeRow(db, r.dst);
		const fact = getNodeRow(db, r.src);
		if (!target || !fact || !intent) continue;
		const name = nodeLabel(target);
		const by = nodeLabel(fact);
		if (target.run_id !== intent.run_id) lines.push(`  ${by} ${r.rel} ${name} of run #${target.run_id} (that run's record is unchanged).`);
		else if (r.rel === "confirms") {
			const promoted = ((target.body.amendments ?? []) as Row[]).some((a) => a.field === "verification" && a.to === "confirmed" && (a.evidence_ids ?? []).includes(r.src));
			if (target.state === "dismissed") lines.push(`  ${by} confirms ${name}, which is dismissed: read both with get_node; if the fact holds, restore the finding (judge_record upheld, or set_finding_state reported).`);
			else if (promoted) lines.push(`  ${by} confirmed ${name}: it is now confirmed (judge_record amended reverts it if the evidence is thin).`);
			else if (fact.body.confidence !== "observed") lines.push(`  ${by} supports ${name} but is inferred, so the finding stays likely.`);
			else if ((db.prepare("SELECT verification_status s FROM finding_attrs WHERE node_id = ?").get(target.id) as Row | undefined)?.s === "likely")
				lines.push(`  ${by} supports ${name} but lists no saved proof of concept, so the finding stays likely.`);
		} else if (target.state === "dismissed" && target.body.triage?.cause === "retracted" && (target.body.triage.refuted_by ?? []).includes(r.src))
			lines.push(`  The worker withdrew its own ${name} (${by}).`);
	}
	return lines;
}

function goalView(db: Db, g: NodeRow): Row {
	return {
		id: g.seq,
		text: g.title,
		success_criteria: g.body.success_criteria,
		completion: goalCompletion(g),
		state: g.state,
		...(g.state === "open" ? { progress: goalProgressView(db, g) } : {}),
		...(g.body.resolution ? { resolution: presentBody(db, g).resolution } : {}),
	};
}

/** What prove_goal checks for an open goal, so that a round judges it against the same record (see checkGoalProvable). */
function goalProgressView(db: Db, g: NodeRow): Row {
	const p = goalProgress(db, g.run_id, g.id);
	return {
		intents_in_progress: p.pending.length,
		open_leads: p.leads.length,
		findings: p.findings.length,
		...(p.completion === "exhaustive" && p.findings.length ? { closing_sweeps: p.sweeps.length } : {}),
	};
}

function goalLine(g: Row): string {
	const p = g.progress as Row | undefined;
	const progress = p
		? ` | intents in progress ${p.intents_in_progress} · open leads ${p.open_leads} · findings ${p.findings}${p.closing_sweeps === undefined ? "" : ` · closing sweeps since the latest finding ${p.closing_sweeps}`}`
		: "";
	return `  goal #${g.id} [${g.state}${g.completion === "exhaustive" ? ", exhaustive" : ""}] ${g.text} | success criteria: ${g.success_criteria}${progress}`;
}

/** What an intent's worker is told about its use of the live target; said only when the planner set target_use. */
const TARGET_USE_NOTE: Record<TargetUse, string> = {
	none: "This intent does not use the live target: send it no input and attach nothing to it. Copying files from it is fine. A step that needs the live target is returned as a lead.",
	shared:
		"Other workers use the live target at the same time. Do nothing that can change its state or interrupt it (stopping or restarting it, crashing or blocking it, attaching a debugger, heavy load). Return such a step as a lead: the planner gives it an intent that has the target to itself.",
	exclusive:
		"No other worker tests the live target while this intent runs, so its state is yours to change within the rules of engagement. Finish promptly, leave the target working, and record what you changed and how you restored it.",
};

function intentBrief(db: Db, i: NodeRow, waits?: Map<number, number[]>): Row {
	const goals = seqsOf(db, (db.prepare("SELECT dst FROM edges WHERE src = ? AND rel = 'serves'").all(i.id) as Row[]).map((r) => r.dst));
	const waitsFor = waits?.get(i.id);
	return {
		id: i.seq,
		title: i.title,
		state: i.state,
		method: i.body.method,
		...(i.body.target_use ? { target_use: targetUseOf(i.body) } : {}),
		...(waitsFor ? { waits_for_target: waitsFor.map((id) => labelOf(db, id)) } : {}),
		priority: i.body.priority,
		goal_ids: goals,
		...(i.body.outcome ? { outcome: i.body.outcome.outcome, summary: truncate(i.body.outcome.summary, 400) } : {}),
		...(!i.body.outcome && i.body.completion?.summary ? { summary: truncate(i.body.completion.summary, 300) } : {}),
		...(i.body.completion?.diagnosis ? { failure_cause: i.body.completion.diagnosis.cause } : {}),
		...(i.state === "running" && i.body.attention ? { attention: i.body.attention.message } : {}),
		...(Array.isArray(i.body.resumes) && i.body.resumes.length ? { resumed: i.body.resumes.length } : {}),
	};
}

/** One line describing why a running worker needs attention, or "" when it does not. */
export function attentionLine(i: NodeRow): string {
	const a = i.body.attention;
	if (i.state !== "running" || !a) return "";
	return `needs attention since ${a.at}: ${a.message}${a.path ? ` (${a.path})` : ""}. Wait if the worker is plausibly still making progress; otherwise steer_intent with a concrete instruction (for example: stop waiting, record what you observed, and complete), or stop_intent if the direction is no longer useful.`;
}

export function runOverview(db: Db, runId: number, runDir?: string): Row {
	const run = getRun(db, runId);
	if (!run) throw new Error(`run #${runId} not found`);
	const intents = listIntents(db, runId);
	const by = (states: string[]) => intents.filter((i) => states.includes(i.state));
	const finished = by(["done", "blocked", "exhausted", "failed", "cancelled"])
		.sort((a, b) => (b.updated_at > a.updated_at ? 1 : -1))
		.slice(0, 10);
	const scope = getScope(db, runId);
	const prior = listRuns(db, { limit: 5 }).filter((r) => r.id !== runId);
	const hints = listNotes(db, runId).filter((n) => n.kind === "hint");
	const waits = new Map(targetQueue(db, runId).waiting.map((w) => [w.id, w.for]));
	return {
		run: { id: run.id, status: run.status, ...requestView(run.request, runDir), created_at: run.created_at, scope_confirmed_at: run.scope_confirmed_at },
		scope: scope ? { targets: scope.targets, modes: scope.modes, in_scope: scope.in_scope, out_of_scope: scope.out_of_scope, assumptions: scope.assumptions } : null,
		awaiting_confirmation: run.status === "scoping" && !run.pending_confirmation,
		...continuationView(db, runId),
		goals: listGoals(db, runId).map((g) => goalView(db, g)),
		plan: planOf(db, runId),
		// The user's directions in force (add_hint); retire_hint takes their numbers.
		...(hints.length ? { user_hints: hints.map((h) => ({ id: h.id, text: h.text })) } : {}),
		intents: {
			counts: intentCounts(db, runId),
			running: by(["running"]).map((i) => intentBrief(db, i)),
			queued: by(["queued"]).map((i) => intentBrief(db, i, waits)),
			open: by(["open"]).map((i) => intentBrief(db, i)),
			recently_finished: finished.map((i) => intentBrief(db, i)),
		},
		recent_facts: listFacts(db, { runId, limit: 20 }).facts.map((f) => presentFact(db, f)),
		findings: { by_severity: severityCounts(db, runId) },
		components: componentCounts(db, runId),
		// How far the run got with them (list_components coverage).
		component_coverage: componentCoverage(db, runId),
		prior_runs: prior.map((r) => ({ id: r.id, request: truncate(r.request, 120), status: r.status, targets: r.targets, findings: r.findings })),
		rules_of_engagement: rulesOfEngagement(db, runId),
		event_cursor: maxEventId(db, runId),
	};
}

/**
 * The times the user reopened this ended run (docs/DESIGN.md §32): the latest one with its instruction,
 * and whether it still waits for define_run.
 */
function continuationView(db: Db, runId: number): Row {
	const all = listContinuations(db, runId);
	const last = all.at(-1);
	if (!last) return {};
	return {
		continuation: {
			times: all.length,
			at: last.at,
			message: last.message,
			previous_status: last.previous_status,
			awaiting_define_run: !last.confirmed_at,
			added_goal_ids: seqsOf(db, last.goal_ids),
		},
	};
}

/** One part of the run state as the planner reads it. `lines` is empty when the part has nothing to show. */
export interface OverviewSection {
	key: string;
	/** Name used when the section is listed as unchanged. */
	title: string;
	lines: string[];
}

const factLine = (f: Row) => `  fact #${f.id} (${f.confidence}, intent #${f.from_intent}) ${f.title}`;

/** The run state in sections, in the order the planner reads them (docs/DESIGN.md §8.4). */
export function overviewSections(db: Db, runId: number): OverviewSection[] {
	const o = runOverview(db, runId);
	const roe = renderRoeLines(db, runId);
	const intents: string[] = [];
	const c = o.intents.counts;
	intents.push(`Intents: running ${c.running} · queued ${c.queued} · open ${c.open} · done ${c.done} · blocked ${c.blocked} · exhausted ${c.exhausted} · failed ${c.failed} · cancelled ${c.cancelled}`);
	const use = (i: Row) => (i.target_use ? ` [${i.target_use}]` : "");
	for (const i of o.intents.running) intents.push(`  running intent #${i.id}${use(i)} ${i.title}${i.attention ? ` · NEEDS ATTENTION: ${truncate(i.attention, 160)}` : ""}`);
	for (const i of o.intents.queued)
		intents.push(`  queued  intent #${i.id}${use(i)} ${i.title}${i.waits_for_target ? ` · waits for the target: ${i.waits_for_target.join(", ")}` : ""}`);
	for (const i of o.intents.open) intents.push(`  open    intent #${i.id}${use(i)} ${i.title}`);
	const s = o.findings.by_severity;
	return [
		{ key: "status", title: "Status", lines: [`Status: ${o.run.status}`] },
		{
			key: "continuation",
			title: "Continuation",
			lines: o.continuation
				? [`Continued by the user (${o.continuation.times}x; last from ${o.continuation.previous_status})${o.continuation.message ? `: ${truncate(o.continuation.message, 300)}` : ""}`]
				: [],
		},
		{ key: "scope", title: "Scope", lines: scopeLines(o.scope) },
		{ key: "roe", title: "Rules of engagement", lines: roe.filter((l) => !l.startsWith("Refused accesses:")) },
		{ key: "refused", title: "Refused accesses", lines: roe.filter((l) => l.startsWith("Refused accesses:")) },
		{ key: "goals", title: "Goals", lines: ["Goals:", ...o.goals.map(goalLine)] },
		{
			key: "plan",
			title: "Plan",
			lines: o.plan.length
				? ["Plan:", ...o.plan.map((p: Row) => `  ${p.ord}. [${p.status}] ${p.text}${p.intent_ids.length ? ` (${p.intent_ids.map((i: number) => `intent #${i}`).join(", ")})` : ""}`)]
				: [],
		},
		{ key: "intents", title: "Intents", lines: intents },
		{ key: FACTS_KEY, title: "Recent facts", lines: o.recent_facts.length ? ["Recent facts:", ...o.recent_facts.slice(0, MAX_WAKE_FACTS).map(factLine)] : [] },
		{ key: "settled", title: "Settled work", lines: settledSection(db, runId) },
		{ key: "digests", title: "Folded settled work", lines: digestSection(db, runId) },
		{ key: "findings", title: "Findings", lines: findingLines(db, runId, s) },
		{
			key: "components",
			title: "Components",
			lines: o.component_coverage.total
				? [
						`Components: ${o.component_coverage.total} in this run · examined ${o.component_coverage.examined} · in progress ${o.component_coverage.in_progress} · untested ${o.component_coverage.untested}${o.component_coverage.untested ? ' (list_components with coverage "untested" lists them)' : ""}`,
					]
				: [],
		},
		{ key: "disputes", title: "Disputed records", lines: disputeLines(db, runId) },
		{ key: "revisions", title: "Proposed changes of findings", lines: revisionLines(db, runId) },
	];
}

/**
 * The confirmed scope as the planner reads it. In scope, out of scope, and the assumptions carry the
 * limits the user set at scoping (FRONT_SCOPING puts them there), so they are given whole.
 */
function scopeLines(scope: Row | null): string[] {
	if (!scope) return [];
	const list = (label: string, items: unknown) => (Array.isArray(items) && items.length ? [`  ${label}: ${items.join("; ")}`] : []);
	return [
		`Scope: ${scope.targets.map((t: Row) => `${t.kind} ${t.locator}`).join("; ")} · modes: ${scope.modes.join(", ")}`,
		...list("in scope", scope.in_scope),
		...list("out of scope", scope.out_of_scope),
		...list("assumptions and limits", scope.assumptions),
	];
}

const FACTS_KEY = "facts";
const MAX_WAKE_FACTS = 10;
/** Findings listed one line each in the run state; the others are counted. */
export const MAX_FINDING_LINES = 30;

/** Intents that ended and are in no digest, the newest first (src/core/digest.ts). */
function settledSection(db: Db, runId: number): string[] {
	const lines = settledLines(db, runId);
	return lines.length ? ["Settled work (intents that ended, newest first; -> what each recorded):", ...lines] : [];
}

/** Older settled work, folded into digests (src/core/digest.ts). */
function digestSection(db: Db, runId: number): string[] {
	const lines = digestLines(db, runId);
	return lines.length
		? ["Folded settled work (digests summarize older ended intents and their facts; a digest is not evidence: expand_digest lists its records, get_node reads one):", ...lines]
		: [];
}

/**
 * The reported findings, most severe first, one line each up to MAX_FINDING_LINES: severity, how far
 * established, and for a likely finding whether an intent checks it.
 */
function findingLines(db: Db, runId: number, s: Record<string, number>): string[] {
	const counts = `critical ${s.critical} · high ${s.high} · medium ${s.medium} · low ${s.low} · info ${s.info}`;
	const rows = db
		.prepare(
			`SELECT n.id, n.seq, n.title, fa.severity, fa.verification_status status FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id
       WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported'
       ORDER BY CASE fa.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, n.id`,
		)
		.all(runId) as Array<{ id: number; seq: number; title: string; severity: string; status: string }>;
	if (!rows.length) return ["Findings: none reported"];
	const checks = db.prepare(
		"SELECT n.seq, n.state FROM edges e JOIN nodes n ON n.id = e.src WHERE e.dst = ? AND e.rel = 'derived_from' AND n.kind = 'intent' ORDER BY n.id DESC",
	);
	const lines = [`Findings (${rows.length} reported: ${counts}; most severe first):`];
	for (const f of rows.slice(0, MAX_FINDING_LINES)) {
		let check = "";
		if (f.status === "likely") {
			const intents = checks.all(f.id) as Array<{ seq: number; state: string }>;
			const live = intents.find((i) => ["open", "queued", "running"].includes(i.state));
			check = live ? ` · intent #${live.seq} ${live.state}` : intents.length ? ` · intent #${intents[0]!.seq} ${intents[0]!.state}, still likely` : " · no intent checks it yet";
		}
		lines.push(`  finding #${f.seq} ${f.severity} ${f.status}${check} · ${truncate(f.title, 100)}`);
	}
	if (rows.length > MAX_FINDING_LINES) {
		const rest = rows.slice(MAX_FINDING_LINES);
		const by = ["critical", "high", "medium", "low", "info"].map((sev) => [sev, rest.filter((r) => r.severity === sev).length] as const).filter(([, n]) => n);
		lines.push(`  (+${rest.length} more: ${by.map(([sev, n]) => `${n} ${sev}`).join(", ")}; list_findings)`);
	}
	return lines;
}

/** Compact line-oriented rendering of the whole run state (keeps tokens low). */
export function renderOverviewText(db: Db, runId: number): string {
	return overviewSections(db, runId)
		.flatMap((s) => s.lines)
		.join("\n");
}

/** Characters of a run's request given to the model inline; a longer one is cut and its file named. */
export const REQUEST_INLINE_MAX = 1500;
/** Characters of a request in a list of runs, where it only identifies the run. */
export const REQUEST_LIST_MAX = 300;
export const REQUEST_FILE_NAME = "request.md";

/** File that holds a run's request verbatim (written by the controller). */
export function requestFile(runDir: string): string {
	return join(runDir, REQUEST_FILE_NAME);
}

/**
 * A run's request as tools give it to the model. Short requests stay verbatim. A long one is cut only
 * when the file with the whole text exists, so the model can always reach the rest.
 */
export function requestView(request: string, runDir: string | undefined): Row {
	const text = String(request ?? "");
	if (text.length <= REQUEST_INLINE_MAX) return { request: text };
	const file = runDir ? requestFile(runDir) : "";
	if (!file || !existsSync(file)) return { request: text };
	return {
		request: truncate(text, REQUEST_INLINE_MAX),
		request_truncated: {
			total_chars: text.length,
			file,
			note: "Only the beginning of the user's request is shown. The whole text is in this file: read it when your work depends on details the scope, the goals, and the rules of engagement do not carry.",
		},
	};
}

const MAX_LISTED_ENTRIES = 30;

/** Top-level entries of a directory ("name/" for directories), or [] when it is missing or empty. */
function listEntries(dir: string): string[] {
	if (!existsSync(dir)) return [];
	try {
		return readdirSync(dir)
			.filter((n) => !n.startsWith("."))
			.sort()
			.map((n) => (statSync(join(dir, n)).isDirectory() ? `${n}/` : n));
	} catch {
		return [];
	}
}

/**
 * Artifact directories of the intents this intent builds on. Sibling intent directories share the
 * parent of artifactDir (runs/<id>/intents/<intent id>). Directories without files are omitted.
 */
export function upstreamArtifacts(db: Db, intentId: number, artifactDir: string): Row[] {
	if (!artifactDir) return [];
	const root = dirname(artifactDir);
	const out: Row[] = [];
	const self = getNodeRow(db, intentId);
	for (const id of upstreamIntents(db, intentId)) {
		const node = getNodeRow(db, id);
		// <runs>/<run>/intents/<intent>: an intent of a prior run keeps its artifacts under that run.
		if (!node) continue;
		const dir = self && node.run_id !== self.run_id ? join(dirname(dirname(root)), String(node.run_id), "intents", intentDirName(db, node)) : join(root, intentDirName(db, node));
		const entries = listEntries(dir);
		if (!entries.length) continue;
		out.push({
			intent: nodeLabel(node, self?.run_id),
			...(node && self && node.run_id !== self.run_id ? { from_run: node.run_id } : {}),
			title: node?.title ?? "",
			summary: truncate(String(node?.body.outcome?.summary ?? ""), 400),
			dir,
			entries: entries.slice(0, MAX_LISTED_ENTRIES),
			...(entries.length > MAX_LISTED_ENTRIES ? { more_entries: entries.length - MAX_LISTED_ENTRIES } : {}),
		});
	}
	return out;
}

/** Directory of the login states the user saved through request_user_login (docs/DESIGN.md §26.7). */
export function loginsDir(runDir: string): string {
	return join(runDir, "logins");
}

/** Saved user logins of the run, for workers that have the browser. */
function userLoginsField(db: Db, runId: number, artifactDir: string): Row {
	if (!artifactDir || !browserAllowed(getPolicy(db, runId)?.policy)) return {};
	const dir = loginsDir(dirname(dirname(artifactDir)));
	const files = listEntries(dir).filter((f) => f.endsWith(".json"));
	if (!files.length) return {};
	const saved = new Map(savedLogins(db, runId).map((a) => [a.name, a]));
	return {
		user_logins: files.map((f) => {
			const name = f.replace(/\.json$/, "");
			const a = saved.get(name);
			return {
				name,
				state_file: join(dir, f),
				load: `browser(["state-load", "${join(dir, f)}"])`,
				// What the window showed when the user saved it; a failed check means the state is most likely not a logged-in session.
				...(a ? { saved_at: a.at, logged_in: a.logged_in === null ? "not checked" : a.logged_in } : {}),
			};
		}),
	};
}

/** Shown with a parent from a prior run: it is a lead, not evidence for this run (docs/DESIGN.md §20). */
export const PRIOR_PARENT_NOTE =
	"Recorded by a prior run. The target may have changed since: check it again before relying on it, and record what you observe now, not this record.";

/** Whether an earlier record still stands: dismissed, disputed, or contradicted by a later fact. */
function standing(db: Db, id: number, state: string, body: Row, viewRunId: number): Row {
	const by = (db.prepare("SELECT src FROM edges WHERE dst = ? AND rel = 'contradicts' ORDER BY src").all(id) as Row[]).map((r) => r.src as number);
	const triage = body.triage ?? getNodeRow(db, id)?.body.triage;
	if (state === "dismissed")
		return {
			state: "dismissed",
			warning: `This record was dismissed${triage?.refuted_by?.length ? ` (refuted by ${labelsOf(db, triage.refuted_by, viewRunId).join(", ")})` : ""}: ${truncate(String(triage?.reason ?? ""), 200)}. Do not rely on it.`,
		};
	if (by.length) {
		const facts = labelsOf(db, by, viewRunId);
		return { contradicted_by: facts, warning: `${facts.join(", ")} contradict${facts.length === 1 ? "s" : ""} this record; read it with get_node before relying on this.` };
	}
	return {};
}

/** Characters of upstream records an assignment carries in full; beyond that the long ones are cut. */
export const UPSTREAM_CHARS = 12_000;
/** What each record is worth at least when there are many, and the most they take together: a tool result is cut at its end whatever stands there. */
const UPSTREAM_CHARS_EACH = 1_900;
const UPSTREAM_CHARS_MAX = 24_000;

/** What a record says, for the worker that builds on it: its text, and the evidence it rests on. */
function recordText(kind: string, body: Row): { detail: string; evidence: string } {
	const text = (v: unknown) => (typeof v === "string" ? v : "");
	if (kind === "intent") return { detail: text(body.outcome?.summary ?? body.completion?.summary), evidence: "" };
	if (kind !== "finding") return { detail: text(body.detail), evidence: text(body.evidence) };
	const v = body.verification as Row | undefined;
	return {
		detail: [text(body.description), body.impact ? `Impact: ${body.impact}` : "", v?.summary ? `Verification (${v.status}, ${String(v.method).replace(/_/g, " ")}): ${v.summary}` : ""].filter(Boolean).join("\n\n"),
		evidence: text(body.evidence),
	};
}

/**
 * The texts of upstream records as an assignment shows them. All are whole while they fit in the budget;
 * else the short ones stay whole, and the long ones are cut to what is left and say so.
 */
function shareUpstream(records: Array<{ label: string; detail: string; evidence: string }>): Array<{ detail: string; evidence: string; cut?: string }> {
	const sizes = records.map((r) => r.detail.length + r.evidence.length);
	let left = Math.min(UPSTREAM_CHARS_MAX, Math.max(UPSTREAM_CHARS, records.length * UPSTREAM_CHARS_EACH));
	const room = sizes.map(() => 0);
	const shortestFirst = sizes.map((_, i) => i).sort((a, b) => sizes[a]! - sizes[b]!);
	shortestFirst.forEach((i, done) => {
		room[i] = Math.min(sizes[i]!, Math.floor(left / (records.length - done)));
		left -= room[i]!;
	});
	return records.map((r, i) => {
		if (room[i] === sizes[i]) return { detail: r.detail, evidence: r.evidence };
		const evidence = truncate(r.evidence, Math.max(room[i]! - r.detail.length, Math.floor(room[i]! * 0.3)));
		const detail = truncate(r.detail, room[i]! - evidence.length);
		const parts = [
			...(detail.length < r.detail.length ? [`${detail.length} of ${r.detail.length} characters of detail`] : []),
			...(evidence.length < r.evidence.length ? [`${evidence.length} of ${r.evidence.length} characters of evidence`] : []),
		];
		return { detail, evidence, cut: `Cut: ${parts.join(" and ")} are shown. get_node("${r.label}") reads the whole record.` };
	});
}

/** The leads an intent follows up, as the workers that returned them wrote them. */
function followedLeadTexts(db: Db, intent: NodeRow): Row[] {
	return ((intent.body.follows ?? []) as LeadRef[]).flatMap((f) => {
		const source = getNodeRow(db, f.intent);
		const l = source ? leadsOf(source)[f.lead - 1] : undefined;
		if (!l) return [];
		return [{ lead: leadLabel(db, f, intent.run_id), title: l.title, evidence: l.evidence, ...(l.rationale ? { rationale: l.rationale } : {}), ...(l.component_ids?.length ? { component_ids: l.component_ids } : {}) }];
	});
}

export function getAssignment(db: Db, intentId: number, artifactDir: string): Row {
	const intent = getNodeRow(db, intentId);
	if (!intent) throw new Error(`intent #${intentId} not found`);
	const run = getRun(db, intent.run_id) as RunRow;
	const goals = (db
		.prepare("SELECT n.seq id, n.title, json_extract(n.body, '$.success_criteria') success_criteria FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'serves'")
		.all(intentId) as Row[]);
	const parentRows = (db
		.prepare("SELECT n.id, n.seq, n.run_id, n.kind, n.state, n.title, n.body, n.created_at FROM edges e JOIN nodes n ON n.id = e.dst WHERE e.src = ? AND e.rel = 'derived_from'")
		.all(intentId) as Row[]).map((p) => ({ ...p, body: parseJson<Row>(p.body, {}), label: nodeLabel({ kind: p.kind, seq: p.seq, run_id: p.run_id }, intent.run_id) }) as Row);
	const texts = shareUpstream(parentRows.map((p) => ({ label: p.label, ...recordText(p.kind, p.body) })));
	const parents = parentRows.map((p, i) => ({
		record: p.label,
		title: p.title,
		...standing(db, p.id, p.state, p.body, intent.run_id),
		...texts[i]!,
		...(p.run_id !== intent.run_id ? { from_run: p.run_id, recorded_at: p.created_at, note: PRIOR_PARENT_NOTE } : {}),
	}));
	const followUpOn = followedLeadTexts(db, intent);
	const components = db
		.prepare("SELECT c.id, c.kind, c.name, c.natural_key FROM node_components nc JOIN components c ON c.id = nc.component_id WHERE nc.node_id = ? AND nc.role = 'target'")
		.all(intentId) as Row[];
	const prior = components.length
		? (db
				.prepare(
					`SELECT DISTINCT n.id, n.seq, n.run_id, n.kind, n.state, n.title FROM node_components nc JOIN nodes n ON n.id = nc.node_id
           WHERE nc.component_id IN (${components.map(() => "?").join(",")}) AND n.run_id <> ? AND n.kind IN ('fact','finding') AND n.state <> 'duplicate'
           ORDER BY n.id DESC LIMIT 20`,
				)
				.all(...components.map((c) => c.id), intent.run_id) as Row[]).map((p) => ({
				record: nodeLabel({ kind: p.kind, seq: p.seq, run_id: p.run_id }, intent.run_id),
				title: p.title,
				...standing(db, p.id, p.state, {}, intent.run_id),
			}))
		: [];
	const scope = getScope(db, intent.run_id);
	return {
		intent: {
			id: intent.seq,
			title: intent.title,
			objective: intent.body.objective,
			done_when: intent.body.done_when ?? "",
			rationale: intent.body.rationale,
			method: intent.body.method,
			...(intent.body.target_use ? { target_use: targetUseOf(intent.body), target_use_means: TARGET_USE_NOTE[targetUseOf(intent.body)] } : {}),
		},
		// runs/<run>/intents/<intent>: the request file lies two levels up.
		run: { id: run.id, ...requestView(run.request, artifactDir ? dirname(dirname(artifactDir)) : undefined) },
		scope: scope ? { targets: scope.targets, modes: scope.modes, in_scope: scope.in_scope, out_of_scope: scope.out_of_scope, assumptions: scope.assumptions } : null,
		rules_of_engagement: rulesOfEngagement(db, intent.run_id, { intentId }),
		goals,
		...(followUpOn.length ? { follow_up_on: followUpOn } : {}),
		upstream: parents,
		target_components: components,
		artifact_dir: artifactDir,
		upstream_artifacts: upstreamArtifacts(db, intentId, artifactDir),
		...userLoginsField(db, intent.run_id, artifactDir),
		already_recorded: yieldedLabels(db, intentId),
		prior_runs_on_same_components: prior,
	};
}

export interface WakeChange {
	intentId: number;
}

/** What the planner does about a worker that failed, by the cause (src/orchestrator/worker-diagnosis.ts). */
function afterFailure(cause: string, name: string): string {
	if (["provider_stall", "provider_error", "model_error", "tool_hang"].includes(cause))
		return `This is an infrastructure failure, not a property of the intent: resume_intent ${name} to continue the same worker session; if resuming fails, dispatch the same direction again unchanged. Do not narrow or split the intent because of it.`;
	if (cause === "model_refusal")
		return "This says nothing about the target: the intent's question is still open, and what the worker recorded stands. Do not send the same request again, reworded or not. Build on the records in a new intent where another method can settle the question (for example reading the code instead of writing an exploit), leave a finding likely, or tell the user with request_user_decision.";
	if (cause === "ended_early")
		return `The intent is not settled. resume_intent ${name} so that the same worker goes on and ends with complete_intent. If its last words decline the work, do not ask for the same again: settle the question with another method in a new intent, or tell the user.`;
	return `Read get_worker_report for ${name} and decide: continue from where the worker stopped, change the approach, or drop the direction.`;
}

export function renderWakeChanges(db: Db, intentIds: number[], autoStarted: number[]): string {
	const lines: string[] = [];
	for (const id of intentIds) {
		const i = getNodeRow(db, id);
		if (!i) continue;
		const name = nodeLabel(i);
		const yielded = yieldedLabels(db, id)
			.map((y) => `${y.record}${y.severity ? ` (${y.severity})` : ""}`)
			.join(", ");
		if (i.state === "running") {
			const attention = attentionLine(i);
			if (!attention) continue;
			lines.push(`- ${name} "${i.title}" is running and ${attention}`);
			lines.push(`  Recorded so far: ${yielded || "nothing"}`);
			continue;
		}
		const summary = i.body.outcome?.summary ?? i.body.completion?.summary ?? i.body.cancel?.reason ?? "(no summary)";
		lines.push(`- ${name} "${i.title}" -> ${i.state}. Worker summary: ${truncate(String(summary).replace(/\s+/g, " "), 500)}`);
		const diagnosis = i.body.completion?.diagnosis;
		if (i.state === "blocked" && !diagnosis)
			lines.push(`  The worker stopped because it needs an answer or access; its summary says which. Answer it with resume_intent ${name}, after request_user_decision when only the user can decide, or change the approach.`);
		else if (["exhausted", "failed"].includes(i.state) && !diagnosis)
			lines.push(`  Read get_worker_report for ${name} and decide: continue from where the worker stopped (resume_intent), change the approach, or drop the direction.`);
		if (diagnosis) lines.push(`  Failure cause: ${diagnosis.cause}. ${diagnosis.detail} ${afterFailure(diagnosis.cause, name)}`);
		lines.push(`  Recorded: ${yielded || "nothing"}`);
		lines.push(...linkLines(db, id));
		const refused = listBlocks(db, i.run_id, { intentId: id });
		if (refused.length)
			lines.push(
				`  Refused by the policy: ${refused.slice(0, 5).map((b) => blockLine(db, b)).join("; ")}${refused.length > 5 ? ` (+${refused.length - 5} more)` : ""}. If the work needs one of these, ask the user and propose a change with request_policy_approval; never route around it. If the worker strayed outside the scope, direct later intents back into it.`,
			);
		for (const y of yieldedBy(db, id).filter((r) => r.kind === "finding")) {
			const similar = similarFindings(db, y.id);
			if (similar.length) lines.push(`  ${labelOf(db, y.id)} may duplicate ${labelsOf(db, similar).join(", ")}: compare with get_node; if they share a root cause, keep the better-evidenced finding and mark the other with set_finding_state (state duplicate, duplicate_of) before prove_goal`);
		}
		const leads = leadsOf(i);
		const open = openLeadsOf(db, i);
		if (open.length) {
			lines.push(`  Leads from ${name} (follow up the ones worth pursuing with intents that name them in leads, as "${name} L${open[0]}", and close the others with dismiss_lead):`);
			for (const n of open) {
				const l = leads[n - 1]!;
				lines.push(
					`    L${n}. ${truncate(String(l.title), 160)} · evidence: ${truncate(String(l.evidence).replace(/\s+/g, " "), 200)}${l.component_ids?.length ? ` · components ${l.component_ids.map((c: number) => `#${c}`).join(", ")}` : ""}`,
				);
			}
		}
	}
	if (autoStarted.length) lines.push(`- Started from queue: ${labelsOf(db, autoStarted).join(", ")}`);
	return lines.join("\n");
}

/**
 * What an ended run came to, for the front session's closing summary: the front session is not told
 * what the planner and the workers did while the run was in progress, so it reads the outcome here.
 */
export function renderRunResult(db: Db, runId: number): string {
	const goals = listGoals(db, runId);
	const counts = intentCounts(db, runId) as Record<string, number>;
	const findings = db
		.prepare(
			"SELECT n.seq, n.title, fa.severity, fa.verification_status FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.kind = 'finding' AND n.state = 'reported' ORDER BY CASE fa.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, n.id",
		)
		.all(runId) as Row[];
	const MAX = 30;
	const lines = ["Goals:", ...goals.map((g) => `  ${nodeLabel(g)} [${g.state}] ${truncate(g.title, 160)}${g.body.resolution?.reason ? ` | ${truncate(String(g.body.resolution.reason), 200)}` : ""}`)];
	lines.push(findings.length ? `Findings (${findings.length}, most severe first):` : "Findings: none reported");
	for (const f of findings.slice(0, MAX)) lines.push(`  finding #${f.seq} ${f.severity} (${f.verification_status}) ${truncate(f.title, 140)}`);
	if (findings.length > MAX) lines.push(`  (+${findings.length - MAX} more in the report)`);
	const ended = ["done", "blocked", "exhausted", "failed", "cancelled"].filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
	lines.push(`Intents: ${ended.join(", ") || "none"}`);
	lines.push(...disputeLines(db, runId));
	lines.push(...revisionLines(db, runId));
	return lines.join("\n");
}

export function renderCheckpoint(db: Db, runId: number): string {
	const run = getRun(db, runId) as RunRow;
	const scope = getScope(db, runId);
	const goals = listGoals(db, runId);
	const plan = planOf(db, runId);
	const counts = intentCounts(db, runId);
	const intents = listIntents(db, runId);
	const recent = intents
		.filter((i) => ["done", "blocked", "exhausted", "failed", "cancelled"].includes(i.state))
		.slice(-8)
		.map((i) => `${nodeLabel(i)} ${i.state}`)
		.join(", ");
	const facts = listFacts(db, { runId, limit: 10 }).facts;
	const findings = db
		.prepare(
			"SELECT n.seq, n.title, fa.severity FROM nodes n JOIN finding_attrs fa ON fa.node_id = n.id WHERE n.run_id = ? AND n.state = 'reported' ORDER BY n.id",
		)
		.all(runId) as Row[];
	const lines = [
		`## Security review run #${runId} checkpoint (generated from pi-security DB, event #${maxEventId(db, runId)})`,
		`Request (verbatim): ${run.request}`,
		`Status: ${run.status}${run.scope_confirmed_at ? ` · Scope confirmed at ${run.scope_confirmed_at}` : ""}`,
	];
	if (scope) {
		lines.push(`Scope targets: ${scope.targets.map((t) => `${t.kind} ${t.locator}`).join("; ")} · modes: ${scope.modes.join(", ")}`);
		if (scope.in_scope.length) lines.push(`In scope: ${scope.in_scope.join("; ")}`);
		if (scope.out_of_scope.length) lines.push(`Out of scope: ${scope.out_of_scope.join("; ")}`);
	}
	lines.push(...renderRoeLines(db, runId));
	lines.push("Goals (verbatim):");
	for (const g of goals) lines.push(`  ${nodeLabel(g)} [${g.state}${goalCompletion(g) === "exhaustive" ? ", exhaustive" : ""}] ${g.title} | success criteria: ${g.body.success_criteria}`);
	if (plan.length) {
		lines.push("Plan:");
		for (const s of plan) lines.push(`  ${s.ord}. [${s.status}] ${s.text}`);
	}
	lines.push(`Intents: running ${counts.running} · queued ${counts.queued} · open ${counts.open} · recent outcomes: ${recent || "none"}`);
	if (facts.length) lines.push(`Key facts: ${facts.map((f) => `${labelOf(db, f.id)} ${truncate(f.title, 80)}`).join("; ")}`);
	if (findings.length) lines.push(`Findings: ${findings.map((f) => `finding #${f.seq} ${f.severity} ${truncate(f.title, 80)}`).join("; ")}`);
	lines.push(...disputeLines(db, runId));
	lines.push(...revisionLines(db, runId));
	lines.push("The pi-security DB is the source of truth. Call run_overview for current detail.");
	return lines.join("\n");
}
