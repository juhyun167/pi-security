// The tools of a planner round. A round runs inside this pi process (pi-subagents' delegation), so its
// tools are served here, by the session that drives the run: the record tools of src/mcp/tools.ts on
// the session's own database connection, and the control tools on the engine. Nothing of this is
// reachable from the front session's model.
import { z } from "zod";
import { zodToJsonSchema } from "zod-to-json-schema";
import { type Db, transaction } from "../core/db.ts";
import { leakedFields, leakedFieldsMessage, restoreEscapes } from "../core/input.ts";
import { resolveRef, resolveRefs, seqOf, seqsOf } from "../core/refs.ts";
import { addNote, createRequest, dismissLead, getRequest, MAX_ACTIVE_NOTES, NOTE_MAX_CHARS, pendingRequests, retireNote, type UserRequest } from "../core/rounds.ts";
import { requireLiveRun, ReviewError, truncate } from "../core/store.ts";
import { slimSchema } from "../mcp/server.ts";
import { MAX_RESULT_CHARS, PLANNER_TOOLS, schemaFieldNames, type ToolContext, type ToolDef } from "../mcp/tools.ts";
import { ROUND_ENDING_NOTE } from "../prompts.ts";
import type { Engine } from "./engine.ts";

export interface PlannerCallContext extends ToolContext {
	engine: Engine;
	/** A request of the planner was recorded: it is shown to the user, and a later round is told the answer. */
	announce: (request: UserRequest) => void;
	/** Check a policy draft and record it as a request for the user. Throws when the draft is invalid. */
	draftPolicy: (params: { rules?: unknown; advisories?: unknown; reason?: unknown }) => Promise<UserRequest>;
	/** Check a login request and record it; pi-security opens the window for the user. Throws when it cannot be asked for. */
	draftLogin: (params: { name: string; url: string; reason: string; check_url?: string }) => UserRequest;
	/** The round is stopped in under a minute. */
	endingSoon: () => boolean;
	/** A call changed the record (goals may be resolved, the status line is stale). */
	changed: (tool: string) => void | Promise<void>;
}

export interface PlannerTool {
	name: string;
	description: string;
	input: z.ZodRawShape;
	handler: (ctx: PlannerCallContext, args: any) => unknown | Promise<unknown>;
}

/** How to write a policy; shared by the front session's tool and the planner's. */
export const POLICY_RULES_HELP =
	"Write the rules from concrete hosts, ports, and ranges in the user's request and never widen them on your own: allow the in-scope targets and anything else the review needs (for example a package registry to build or decompile the target; ask the user when unsure), and deny what the request excludes (production hosts, other subnets, other ports).\n- net.connect (host or cidr, optional ports) decides whole connections; http.request (the same plus methods and/or paths) decides single HTTP(S) requests. A matching deny wins over any allow, and what no rule allows is already denied: never add a catch-all deny (such as host \"*\"), which would also block the allowed targets.\n- In paths, * is one segment and a trailing ** is the path itself and everything below (\"/b/**\" covers /b, /b/x, /b/x/y); a user's \"/b/*\" normally means \"/b/**\". \"Only /b on a.com\" is one allow http.request rule with paths [\"/b/**\"]; \"a.com except /b\" is allow net.connect a.com plus deny http.request a.com paths [\"/b/**\"].\n- Write http.request rules only when the user limits methods or paths (\"read-only\", \"GET only\", \"stay out of /admin\"): any such rule turns on HTTP inspection for the whole run, which stops non-HTTP protocols, WebSocket, gRPC, Java clients, and TRACE for every host (the dialog tells the user). When the review must send manipulated paths (path traversal checks) to a host, prefer allowing the host and denying only the excluded paths. Query strings, headers, and bodies cannot be restricted.\n- browser.use (effect allow, no other fields) gives workers a headless browser; its traffic follows the other rules.\n- ida.use (effect allow, no other fields) gives workers IDA Pro for compiled binaries; its Python runs outside the sandbox.\n- Requirements the user states that rules cannot express go in advisories, in the user's words: shown to the model, not enforced. Add none of your own.";

const intentRef = (ctx: PlannerCallContext, value: unknown, field = "intent_id") => resolveRef(ctx.db, value, { runId: requireLiveRun(ctx.db).id, kinds: ["intent"], field });
const shown = (db: Db, r: Record<string, unknown>) => (typeof r.intent_id === "number" ? { ...r, intent_id: seqOf(db, r.intent_id) } : r);
const optionSchema = z.object({ label: z.string().describe("Display text, 1-5 words"), description: z.string().optional() });

const ruleSchema = z.object({
	effect: z.enum(["allow", "deny"]),
	action: z.enum(["net.connect", "http.request", "browser.use", "ida.use"]),
	host: z.string().optional().describe("Exact name, IP address, *.domain, or *"),
	cidr: z.string().optional().describe("Address range such as 10.0.0.0/8 (instead of host)"),
	ports: z.string().optional().describe("Ports and ranges, e.g. 80,443,8000-8100; omit for all ports"),
	methods: z.array(z.string()).optional().describe('http.request: HTTP methods, e.g. ["GET","HEAD"]; omit for all'),
	paths: z.array(z.string()).optional().describe("http.request: path patterns starting with /; omit for all"),
	note: z.string().optional().describe("Where the rule comes from (e.g. the user's words)"),
});

const ROUND_TOOLS: PlannerTool[] = [
	{
		name: "add_note",
		description: `Record a planning judgment that later rounds must know and cannot read from the records: a direction you decided against and why, what you are waiting for, how you read a user direction. One or two sentences (at most ${NOTE_MAX_CHARS} characters). A note is not evidence. Do not write what is true of the target into a note: that is a fact, and only a worker records facts, so dispatch an intent to establish it. Later rounds see every active note, and at most ${MAX_ACTIVE_NOTES} can be active: retire notes that no longer apply, that the records contradict, or that this note replaces with retire_note_ids. Hints are the user's and cannot be retired here.`,
		input: { text: z.string().min(3).optional(), retire_note_ids: z.array(z.number().int().positive()).optional() },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			if (!a.text && !a.retire_note_ids?.length) throw new ReviewError("give text, retire_note_ids, or both");
			// One step: when the new note is refused, the notes it was to replace stay active.
			const id = transaction(ctx.db, () => {
				for (const n of (a.retire_note_ids ?? []) as number[]) retireNote(ctx.db, run.id, n, "note", "planner");
				return a.text ? addNote(ctx.db, run.id, "note", "planner", a.text) : undefined;
			});
			return { ...(id !== undefined ? { note_id: id } : {}), ...(a.retire_note_ids?.length ? { retired: a.retire_note_ids } : {}) };
		},
	},
	{
		name: "dismiss_lead",
		description: "Close a lead of a finished intent that will not be pursued (out of scope, already covered, not worth it), with a reason. A lead that no intent names in leads and no round dismissed is shown again in every round.",
		input: { intent_id: z.number().int().positive(), lead: z.number().int().positive().describe("The lead's number: 2 for L2"), reason: z.string().min(3) },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			dismissLead(ctx.db, run.id, intentRef(ctx, a.intent_id), a.lead, a.reason);
			return { ok: true };
		},
	},
	{
		name: "request_user_decision",
		description:
			'Ask the user something only they can decide (for example whether to abandon goals no reasonable direction remains for, or which of two readings of the request they mean). It only asks; nothing is done for the user, so offer no option that needs pi-security to act (a login: request_user_login). You cannot wait for the answer: the question is shown to the user and a later round is told the answer. Give 2-4 options; the user may also type an answer. To ask about abandoning goals, name them in goal_ids and include an option whose label starts with "Abandon".',
		input: {
			question: z.string().min(10).describe("Complete question with the facts the user needs to decide"),
			options: z.array(optionSchema).min(2).max(4),
			goal_ids: z.array(z.number().int().positive()).optional().describe("Goals the question is about"),
		},
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const goals = resolveRefs(ctx.db, a.goal_ids, { runId: run.id, kinds: ["goal"], field: "goal_ids" }) ?? [];
			const open = pendingRequests(ctx.db, run.id).filter((r) => r.kind === "decision");
			if (open.length >= 3) throw new ReviewError(`${open.length} questions already wait for the user (${open.map((r) => `#${r.id}`).join(", ")}); do not ask more until they are answered`);
			const options = a.options as Array<{ label: string; description?: string }>;
			const req = createRequest(ctx.db, {
				runId: run.id,
				kind: "decision",
				askedBy: "planner",
				title: truncate(a.question, 100),
				body: `${a.question}\n${options.map((o) => `  - ${o.label}${o.description ? `: ${o.description}` : ""}`).join("\n")}`,
				payload: { question: a.question, options: options.map((o) => o.label), descriptions: options.map((o) => o.description ?? ""), goal_ids: goals },
			});
			ctx.announce(req);
			return { pending: true, request_id: req.id, next: "The question is shown to the user. Do not wait: go on with other work, or end the round. A later round is told the answer." };
		},
	},
	{
		name: "request_user_login",
		description:
			"Have the user log in to the target in a browser window when only a person can (MFA, CAPTCHA, bot protection, single sign-on). pi-security opens the window; when the user is done it saves the cookies and storage under name for the workers (user_logins in get_assignment). You cannot wait: a later round is told what was saved and whether the session is logged in. Needs an approved browser.use rule. One request per account.",
		input: {
			name: z.string().describe("Name for the saved login, e.g. alice or admin (letters, digits, - and _)"),
			url: z.string().describe("Page where the login starts"),
			reason: z.string().min(3).describe("Which account to log in with and what for, shown to the user"),
			check_url: z.string().optional().describe("A page only a logged-in user can open (inbox, account settings); the window opens it before saving to check the session"),
		},
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const open = pendingRequests(ctx.db, run.id).filter((r) => r.kind === "login");
			const same = open.find((r) => (r.payload.params as { name?: string } | undefined)?.name === a.name);
			if (same) throw new ReviewError(`login request #${same.id} for "${a.name}" already waits for the user; a later round is told the result. Do not ask again until then.`);
			if (open.length >= 3) throw new ReviewError(`${open.length} login requests already wait for the user; do not ask for more until they are answered`);
			const req = ctx.draftLogin({ name: a.name, url: a.url, reason: a.reason, ...(a.check_url ? { check_url: a.check_url } : {}) });
			return { pending: true, request_id: req.id, next: "The login window is offered to the user. Do not wait, and do not dispatch work that needs this login yet: a later round is told the result." };
		},
	},
	{
		name: "request_policy_approval",
		description: `Draft a new version of the network policy (rules of engagement) of the live security review run for the user's approval. It is the only way to allow network access for review commands. You cannot wait for the answer: the draft is shown to the user and a later round is told whether it was approved; an approved version is enforced at once on every bash command of every worker. Returns pending with a request number, or an error when the draft is invalid.\n${POLICY_RULES_HELP}`,
		input: {
			rules: z.array(ruleSchema).max(100),
			advisories: z.array(z.string()).optional().describe("Requirements that rules cannot express"),
			reason: z.string().min(3).describe("What this policy is for, or what changed and why"),
		},
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const open = pendingRequests(ctx.db, run.id).filter((r) => r.kind === "policy");
			if (open.length) throw new ReviewError(`policy request #${open[0]!.id} already waits for the user; a later round is told the answer. Do not draft another one until then.`);
			const req = await ctx.draftPolicy(a);
			return { pending: true, request_id: req.id, next: "The draft is shown to the user. Do not wait: go on with work the policy in force allows. A later round is told the answer." };
		},
	},
	{
		name: "dispatch_intents",
		description:
			"Start workers for open intents of the live security review run. Each intent runs in its own background worker. Only a limited number of workers run at once; the rest are queued and start automatically when a slot frees. Intents in waiting_for_target start when the intents named there end (target_use). Returns started, queued, running count, and capacity. A later round is told what the workers recorded.",
		input: { intent_ids: z.array(z.number().int().positive()).min(1).describe("Numbers of open intents to start") },
		handler: async (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			let ids: number[];
			try {
				ids = resolveRefs(ctx.db, a.intent_ids, { runId: run.id, kinds: ["intent"], field: "intent_ids" })!;
			} catch (error) {
				throw error instanceof ReviewError ? new ReviewError(`${error.message}. ${ctx.engine.openIntentsNote(run.id)}`) : error;
			}
			const r = await ctx.engine.dispatchIntents(ids);
			const nums = (v: unknown) => seqsOf(ctx.db, v as number[]);
			return {
				...r,
				started: nums(r.started),
				queued_waiting: nums(r.queued_waiting),
				newly_queued: nums(r.newly_queued),
				skipped: Object.fromEntries(Object.entries((r.skipped ?? {}) as Record<string, string>).map(([k, v]) => [String(seqOf(ctx.db, Number(k)) ?? k), v])),
			};
		},
	},
	{
		name: "stop_intent",
		description: "Cancel a queued or open intent, or stop the worker of a running intent in the live security review run, with a reason. Use it when an intent is off scope, duplicated, or no longer needed. Results the worker already recorded are kept.",
		input: { intent_id: z.number().int().positive(), reason: z.string().min(3) },
		handler: async (ctx, a) => shown(ctx.db, await ctx.engine.stopIntent(intentRef(ctx, a.intent_id), String(a.reason))),
	},
	{
		name: "steer_intent",
		description:
			"Send a message to the worker of a running intent in the live security review run, for example to stop a long wait, narrow its next step, or ask it to record what it has and complete. The worker reads the message after its current tool call finishes; a running command is not interrupted.",
		input: { intent_id: z.number().int().positive(), message: z.string().min(3) },
		handler: async (ctx, a) => shown(ctx.db, await ctx.engine.steerIntent(intentRef(ctx, a.intent_id), String(a.message))),
	},
	{
		name: "resume_intent",
		description:
			"Continue a blocked, exhausted, or failed intent of the live security review run in its retained worker session, with an instruction for the worker. The worker keeps its earlier context, so nothing it learned is lost. Use it to answer a blocked worker's question, after an infrastructure failure (model API stall or error, a tool call that never returned), or when an exhausted worker was close to done, instead of re-creating the intent from scratch. It needs a free worker slot, and is refused while target_use keeps the intent from running.",
		input: { intent_id: z.number().int().positive(), message: z.string().min(3) },
		handler: async (ctx, a) => shown(ctx.db, await ctx.engine.resumeIntent(intentRef(ctx, a.intent_id), String(a.message))),
	},
];

/** abandon_goal needs the user's recorded consent: an answered request about the goal. */
function withConsent(def: ToolDef): PlannerTool {
	return {
		name: def.name,
		description:
			"Mark an open goal as abandoned with a reason. Needs request_id: the number of a request_user_decision request about this goal that the user answered in favor of abandoning it. When the last open goal is resolved, the run completes.",
		input: { ...def.input, request_id: z.number().int().positive() },
		handler: (ctx, a) => {
			const run = requireLiveRun(ctx.db);
			const req = getRequest(ctx.db, a.request_id);
			if (!req || req.run_id !== run.id || req.kind !== "decision") throw new ReviewError(`request #${a.request_id} is not a decision request of this run`);
			if (req.state !== "answered") throw new ReviewError(`request #${a.request_id} is ${req.state}; a goal is abandoned only after the user agreed`);
			const goal = resolveRef(ctx.db, a.goal_id, { runId: run.id, kinds: ["goal"], field: "goal_id" });
			const goals = (req.payload.goal_ids ?? []) as number[];
			if (!goals.includes(goal)) throw new ReviewError(`request #${a.request_id} did not ask about goal #${a.goal_id}; ask the user about this goal first`);
			const choice = String(req.answer?.choice ?? "");
			if (!/^abandon/i.test(choice.trim())) throw new ReviewError(`the user answered request #${a.request_id} with "${truncate(choice, 120)}", which does not agree to abandoning; follow the answer instead`);
			const { request_id: _r, ...rest } = a;
			return def.handler(ctx, rest);
		},
	};
}

/** Record tools the planner does not get: the scope is confirmed by the user in the front session. */
const FRONT_ONLY = new Set(["define_run"]);

function build(): PlannerTool[] {
	const out: PlannerTool[] = [];
	for (const def of PLANNER_TOOLS) {
		if (FRONT_ONLY.has(def.name)) continue;
		out.push(def.name === "abandon_goal" ? withConsent(def) : { name: def.name, description: def.description, input: def.input, handler: (ctx, a) => def.handler(ctx, a) });
	}
	return [...out, ...ROUND_TOOLS];
}

export const PLANNER_ROUND_TOOLS: PlannerTool[] = build();

/** Name, description, and JSON schema of every planner tool, as the round's agent declares them. */
export function plannerToolDeclarations(): Array<{ name: string; description: string; parameters: unknown }> {
	return PLANNER_ROUND_TOOLS.map((t) => ({ name: t.name, description: t.description, parameters: slimSchema(zodToJsonSchema(z.object(t.input), { $refStrategy: "none" })) }));
}

/** Tools after which the run may be complete. */
const RESOLVING = new Set(["prove_goal", "abandon_goal"]);

/** Run a planner tool. Returns the text for the model; throws (with the text) when the call is refused or fails. */
export async function callPlannerTool(name: string, ctx: PlannerCallContext, rawArgs: unknown): Promise<string> {
	const tool = PLANNER_ROUND_TOOLS.find((t) => t.name === name);
	if (!tool) throw new Error(`pi-security: there is no planner tool named ${name}`);
	// What the model sent is repaired and checked before any tool sees it (docs/DESIGN.md §23).
	const input = restoreEscapes(rawArgs ?? {});
	const leaked = leakedFields(input, schemaFieldNames(tool.input ?? {}));
	if (leaked.length) throw new Error(leakedFieldsMessage(tool.name, leaked));
	const parsed = z.object(tool.input).strict().safeParse(input);
	if (!parsed.success) throw new Error(`Invalid arguments for ${tool.name}: ${parsed.error.issues.map((i) => `${i.path.join(".") || "(input)"}: ${i.message}`).join("; ")}`);
	let value: unknown;
	try {
		value = await tool.handler(ctx, parsed.data);
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		throw new Error(error instanceof ReviewError ? message : `pi-security error: ${message}`);
	}
	let text = typeof value === "string" ? value : JSON.stringify(value, null, 1);
	if (text.length > MAX_RESULT_CHARS) text = `${text.slice(0, MAX_RESULT_CHARS)}\n…[truncated ${text.length - MAX_RESULT_CHARS} chars; narrow the query or page with limit/cursor]`;
	await ctx.changed(tool.name);
	// The run just completed: nothing more is to be recorded, whatever time the round has left.
	if (RESOLVING.has(tool.name) && /"open_goals": 0\b/.test(text)) return text;
	return ctx.endingSoon() ? `${text}\n\n${ROUND_ENDING_NOTE}` : text;
}
