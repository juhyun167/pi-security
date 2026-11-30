// Parent-session orchestration for pi-security (docs/DESIGN.md §3).
import { spawn as spawnDetached } from "node:child_process";
import {
	CONFIG_DIR_NAME,
	convertToLlm,
	type ExtensionAPI,
	type ExtensionCommandContext,
	type ExtensionContext,
	getAgentDir,
	serializeConversation,
} from "@earendil-works/pi-coding-agent";
import { Text } from "@earendil-works/pi-tui";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { BINDING_NAMESPACE, recordFiles, type WorkerBinding } from "../child/worker-ext.ts";
import { loadConfig, type PiSecurityConfig } from "../config.ts";
import { ActivityRecorder } from "../core/activity.ts";
import { type Db, nowIso, openDb } from "../core/db.ts";
import { blockCursor, getEnforcement, getPolicy, listBlocks, savePolicy, setEnforcement } from "../core/policy-store.ts";
import { PolicyEnforcer, toolWritePath } from "../policy/enforcer.ts";
import { browserAllowed, sshBlockedByHttpRules, diffPolicy, idaAllowed, isCatchAllDeny, needsInspection, type Policy, PolicyError, type PolicyRule, renderPolicy, ruleLine, validatePolicy } from "../policy/policy.ts";
import { describeIda, type IdaAvailability, idaAvailability, piPackageDirs } from "../ida/install.ts";
import { endIda, ownedIda } from "../ida/processes.ts";
import { idaSelfTest } from "../ida/selftest.ts";
import { formatBytes, IDA_DIR_NAME, removeStore, storeSummary } from "../ida/store.ts";
import { IDA_TOOL_NAMES, isForeignIdaTool } from "../ida/tool.ts";
import { type BrowserAvailability, browserAvailability, loginBrowserAvailability } from "../browser/install.ts";
import { LOGIN_NAME, loginPlacement, userLogin } from "../browser/login.ts";
import { browserSelfTest } from "../browser/selftest.ts";
import { loginsDir } from "../core/overview.ts";
import { type BashMode, sandboxedBashTool } from "../sandbox/bash.ts";
import { attributionPatched, chooseBwrapPath, type CommandSandbox, createSandbox, explainSandboxFailure, resolveUpstream, tunnelPatched, type UpstreamProxy, upstreamInspectionPatched } from "../sandbox/runtime.ts";
import { type OverviewBaseline, overviewBaseline, renderCheckpoint, renderOverviewDelta, renderOverviewText, renderWakeChanges, requestFile } from "../core/overview.ts";
import { renderReport } from "../core/report.ts";
import { intentDirName, labelOf, nodeLabel, numberedSince, resolveRefs, seqOf, seqsOf } from "../core/refs.ts";
import { addPlannerUsage, deleteRun, deletionPreview, messageModel, messageUsage, removePaths, sessionModel, sessionUsage, setWorkerUsage, workerPaths } from "../core/runs.ts";
import {
	addEvent,
	claimNextQueued,
	countOpenGoals,
	createRun,
	finalizeIntent,
	findIntentBySubagentRun,
	getLiveRun,
	getNodeRow,
	getRun,
	getRunLanguage,
	getScope,
	intentSubagentRunIds,
	type IntentState,
	intentCounts,
	continueHeldIntent,
	heldIntents,
	holdIntent,
	isLive,
	isPaused,
	MODEL_API_PAUSE,
	listGoals,
	listIntents,
	markIntentResumed,
	maxEventId,
	type NodeRow,
	queueIntents,
	recordAttention,
	recordSteer,
	requestCancel,
	requireResumable,
	ReviewError,
	type RunRow,
	type RunStatus,
	setIntentSubagent,
	setPendingConfirmation,
	setReportPath,
	setRunSession,
	setHoldMode,
	setRunPaused,
	setRunResumed,
	setRunStatus,
	strandedIntents,
	truncate,
	releaseHeld,
	cancelContinuation,
	continueRun,
	latestEndedRun,
	listContinuations,
	pendingContinuation,
} from "../core/store.ts";
import { nodeBinary, serverLaunch } from "../mcp/launch.ts";
import { SERVER_VERSION } from "../mcp/server.ts";
import { collectReport } from "../report/collect.ts";
import { type Complete, consolidate, TruncatedReplyError } from "../report/consolidate.ts";
import { REPORT_MARKER, renderConsolidatedReport } from "../report/render.ts";
import { clampReportThinking } from "../report/thinking.ts";

/** Consolidated report written by /security-review report, in the working directory. */
export const CONSOLIDATED_REPORT_FILE = "security-review.md";
/** Model replies of the last /security-review report, under the data directory. */
export const REPORT_DEBUG_FILE = "report-debug.json";
import { PLANNER_TOOLS, WORKER_TOOLS } from "../mcp/tools.ts";
import {
	activeMessage,
	finalMessage,
	kickoffMessage,
	PLANNER_SECTION_KEY,
	type PlannerPhase,
	plannerPrompt,
	RESTART_NOTE,
	resumeMessage,
	type BrowserState,
	type IdaState,
	stallMessage,
	noChangeMessage,
	endedWorkerMessage,
	SUMMARY_INSTRUCTIONS,
	wakeMessage,
	workerPrompt,
	workerTask,
	continueMessage,
} from "../prompts.ts";
import { footerText, type Phase } from "../ui/footer.ts";
import { type DialogResult, type DialogSpec, SecurityDialog, YES_NO } from "../ui/dialog.ts";
import { policyApprovalSections } from "../ui/policy-view.ts";
import { SecurityPanel, type PanelTab, type WebEntry } from "../ui/panel.ts";
import { CONTROL_NOTICE_TYPE, controlEventOf, guardContext, isWorkerNotice, WAKE_TYPE, WORKER_AGENT, WORKER_AGENT_PREFIX, WORKER_BROWSER_AGENT, workerAgentName } from "./context-guard.ts";
import { detectWebTools, matchesWorkerRun, plannerToolsReady, selectTools, subagentControlTarget, type ToolInfoLike, WakeQueue } from "./policy.ts";
import { WEB_FETCH_TOOLS, WEB_TOOLS, webToolRefusal } from "../policy/web-guard.ts";
import { diagnoseWorker, failureWords, isModelApiFailure } from "./worker-diagnosis.ts";
import { type AsyncCompletePayload, ASYNC_COMPLETE_EVENT, registerRuntimeAgent, SubagentsClient } from "./subagents.ts";

export const MCP_SERVER_NAME = "pi-security";
export const MCP_TOOL_PREFIX = "mcp__pi_security__";
export const PLANNER_TOOL_NAMES = PLANNER_TOOLS.map((t) => `${MCP_TOOL_PREFIX}${t.name}`);
export const CONTROL_TOOLS = ["dispatch_intents", "stop_intent", "steer_intent", "resume_intent", "request_policy_approval", "request_user_login"];
/** Declared only while the policy allows the browser (docs/DESIGN.md §26.7). */
export const BROWSER_CONTROL_TOOLS = ["request_user_login"];
/**
 * Tools declared while the run is scoping: reading the record and prior runs, the policy dialog, and
 * define_run. Every planner and control tool is declared once the run is active (docs/DESIGN.md §18).
 */
export const SCOPING_TOOLS = [
	...["run_overview", "list_runs", "get_run_overview", "search_history", "get_node", "list_facts", "list_findings", "list_components", "get_component", "define_run"].map(
		(t) => `${MCP_TOOL_PREFIX}${t}`,
	),
	"request_policy_approval",
];
/** Refusals by one worker that make pi-security flag the intent for the planner. */
const REFUSAL_ATTENTION_THRESHOLD = 5;
/** Answers to "Open the login window?" when the window's connections can be told apart. */
const LOGIN_CHOICES = ["Yes, and let other hosts through for this login", "Yes, with the policy's rules only", "No"] as const;

/** Shown (in English) when the sandbox cannot be used; the user decides whether to continue without it. */
export function sandboxWarning(reason: string): string {
	return [
		`Sandbox unavailable: ${reason}`,
		"",
		"Bash commands run by this security review (planner and workers) will NOT be restricted by the approved policy. Its network rules will reach those commands only as instructions to the model.",
		"",
		`To enable it: ${sandboxHelp(reason)}`,
	].join("\n");
}

export function sandboxHelp(reason: string): string {
	if (/user namespaces the Linux sandbox needs/i.test(reason))
		return "run scripts/setup-ubuntu-bwrap.sh from the pi-security package with sudo once (it installs a dedicated bubblewrap with its own AppArmor profile; system settings stay unchanged), then start the review again.";
	if (/upstream proxy/i.test(reason))
		return "Point HTTP_PROXY/HTTPS_PROXY at an HTTP or HTTPS proxy (on a SOCKS-only network, run a local HTTP-to-SOCKS bridge such as gost or privoxy), or set upstreamProxy in pi-security.json.";
	if (process.platform === "linux") return "On Linux the sandbox needs bubblewrap, socat and ripgrep (for example: apt-get install bubblewrap socat ripgrep).";
	if (process.platform === "darwin") return "On macOS the sandbox uses /usr/bin/sandbox-exec; check that it exists and that pi-security's dependencies are installed (npm install).";
	return "The sandbox supports macOS and Linux.";
}
/** Enforcement reason of a run started with "sandbox": false. */
export const SANDBOX_SETTING_OFF = 'turned off by the setting "sandbox": false in pi-security.json';

/** pi-subagents attention signals (needs_attention) for async runs. */
const CONTROL_EVENT = "subagent:control-event";
const PLANNER_TOOLS_TIMEOUT_MS = 10_000;
/** Every this many wakes the wake message carries the whole run state again (docs/DESIGN.md §8.4). */
export const FULL_WAKE_EVERY = 20;
const STATUS_KEY = "pi-security";
/** Review records live in a hidden directory so they stay out of the target's tree and out of default searches. */
export const DATA_DIR_NAME = ".pi-security";
/** Location used by earlier development builds; only detected to point users at the new one. */
const LEGACY_DATA_DIR_NAME = "pi-security";
const STALL_TYPE = "pi-security:stall";
import { restoreEscapes } from "../core/input.ts";
import { withThinkingFrame } from "../ui/style.ts";
import { currentWebServer, keepFor, onSessionShutdown, startWeb, stopWeb } from "../web/host.ts";
import { readWebRecord } from "../web/instance.ts";
import { detectLanguageName } from "../core/language.ts";
import { builtInLabels, type CompleteFn, ensureLabels, labelPack } from "../report/label-pack.ts";

const FINAL_TYPE = "pi-security:final";
const NOTICE_TYPE = "pi-security:notice";
/** Starts the first turn of the execution phase after define_run (docs/DESIGN.md §18). */
const PHASE_TYPE = "pi-security:phase";
const RESUME_TYPE = "pi-security:resume";
/** The planner's first message in a run reopened with /security-review continue (docs/DESIGN.md §32). */
const CONTINUE_TYPE = "pi-security:continue";
const ASK_TOOL = "ask_user_question";
const ASK_BLOCKED_EVENT = "rpiv:ask-user:blocked";
const MAX_STALL_INTERVENTIONS = 2;

export class SecurityReviewController {
	private readonly subagents: SubagentsClient;
	private config: PiSecurityConfig;
	private ctx: ExtensionContext | undefined;
	private cwd = process.cwd();
	private sessionId = "";
	private db: Db | undefined;
	private runId: number | undefined;
	private mcpRegistered = false;
	private removedTools: string[] = [];
	/** Tools declared for the planner's current agent run, for correcting misnamed calls (context-guard (d)). */
	private declaredTools: ReadonlySet<string> | undefined;
	/** The web extension's tools workers get, when this session has one (docs/DESIGN.md §28.2). */
	private webTools: { extension: string; tools: string[] } | undefined;
	private agentRegistration: { dispose(): void } | undefined;
	private browserAgentRegistration: { dispose(): void } | undefined;
	private browserAgentError: string | undefined;
	/** Worker agents with the IDA tools (docs/DESIGN.md §34.5), by name; the error of the first that failed. */
	private idaAgentRegistrations = new Map<string, { dispose(): void }>();
	private idaAgentError: string | undefined;
	/** Directories of ida-mcp pi packages loaded in this session, where the server can run from. */
	private idaPackages: string[] = [];
	/** Servers that passed the self-test in this session (by description), so re-approvals do not test again. */
	private idaTested = new Set<string>();
	private idaReapTimer: ReturnType<typeof setTimeout> | undefined;
	private readonly browserLogin: typeof userLogin | undefined;
	private agentError: string | undefined;
	private unsubs: Array<() => void> = [];
	private poller: ReturnType<typeof setInterval> | undefined;
	private footerClear: ReturnType<typeof setTimeout> | undefined;
	private lastCursor = -1;
	private plannerBusy = false;
	/** The run whose activity this agent turn belongs to: kept until the turn ends, so the reply that closes a run is recorded too. */
	private activityRun: number | undefined;
	/** The planner's tool calls and messages (docs/DESIGN.md §30). */
	private readonly activity = new ActivityRecorder({
		db: () => this.db,
		runId: () => {
			if (this.plannerMode()) this.activityRun = this.runId;
			return this.activityRun;
		},
		actor: "planner",
		level: () => this.config.activityLog,
	});
	/** Languages whose report texts are being translated right now. */
	private labelJobs = new Set<string>();
	/** The worker notice that started the current agent run; before_agent_start already answered it. */
	private startingNotice: unknown;
	private askOpen = new Set<string>();
	private wakes = new WakeQueue();
	/** User-made policy changes the planner has not been told about yet. */
	private policyNotices: string[] = [];
	private wakeTimer: ReturnType<typeof setTimeout> | undefined;
	private lastWakeCursor = 0;
	/**
	 * The run state the planner was last shown, which the next wake is compared with (docs/DESIGN.md §8.4).
	 * Undefined whenever that message may no longer be in the planner's context: the next wake then
	 * carries the whole state.
	 */
	private overviewBaseline: OverviewBaseline | undefined;
	/** Wakes sent since the last one that carried the whole run state. */
	private wakesSinceFull = 0;
	/** Notes the context guard added to misnamed tool calls, kept so those results never change again. */
	private readonly toolNotes = new Map<string, string>();
	private stallCount = 0;
	private stallCursor = -1;
	private runToIntent = new Map<string, number>();
	private pumpChain: Promise<number[]> = Promise.resolve([]);
	private finishing = false;
	/** /security-review pause is stopping the workers (docs/DESIGN.md §31). */
	private pausing = false;
	/** The error of the planner's latest reply, when that reply failed; cleared by a reply that did not. */
	private plannerError: string | undefined;
	/** Set when the planner's run ended in an error: the run pauses once it has settled (docs/DESIGN.md §35). */
	private plannerFailed: string | undefined;
	/** Changes the planner had not been told when the model API's failure paused the run; told after resume. */
	private pausedWakes: { ids: number[]; started: number[] } | undefined;
	/** resume is sorting out what continues; the queue waits so held intents go first. */
	private resuming = false;
	/** Run chosen in the control panel's Runs tab; /security-review continue reopens it (docs/DESIGN.md §32). */
	private chosenRunId: number | undefined;
	/** Planner phase whose instructions the current agent run started with. */
	private promptPhase: PlannerPhase | undefined;
	/** define_run activated the run during this agent run; the next run starts the execution phase. */
	private phaseSwitch = false;
	private adopted = false;
	private ticks = 0;
	private panelOpen: (() => void) | undefined;
	/** Switch the open panel to a tab (/security-review runs while it is open). */
	private panelShow: ((tab: PanelTab) => void) | undefined;
	private readonly sandboxFactory: () => CommandSandbox;
	private sandbox: CommandSandbox | undefined;
	private sandboxStarted = false;
	private sandboxFailure: string | undefined;
	private upstream: UpstreamProxy | undefined;
	private upstreamDescription: string | undefined;
	private bashRegistered = false;
	private lastBlockId = 0;
	private refusalFlagged = new Set<number>();
	private enforcer: PolicyEnforcer | undefined;
	private enforcerCwd = "";

	private readonly pi: ExtensionAPI;

	private readonly browserAvailable: () => BrowserAvailability;
	private readonly browserTest: (sandbox: CommandSandbox | undefined, inspect: boolean) => Promise<string | undefined>;
	private readonly idaAvailable: () => IdaAvailability;
	private readonly idaTest: (a: Extract<IdaAvailability, { ok: true }>, root: string) => Promise<string | undefined>;

	constructor(
		pi: ExtensionAPI,
		opts: {
			sandboxFactory?: () => CommandSandbox;
			/** Tests: whether the browser is installed, and its self-test (docs/DESIGN.md §26.6). */
			browser?: { availability?: () => BrowserAvailability; selfTest?: (sandbox: CommandSandbox | undefined, inspect: boolean) => Promise<string | undefined>; login?: typeof userLogin };
			/** Tests: whether IDA and ida-mcp are installed, and their self-test (docs/DESIGN.md §34.3). */
			ida?: { availability?: () => IdaAvailability; selfTest?: (a: Extract<IdaAvailability, { ok: true }>, root: string) => Promise<string | undefined> };
		} = {},
	) {
		this.pi = pi;
		this.subagents = new SubagentsClient(pi);
		this.config = loadConfig(getAgentDir(), undefined).config;
		this.sandboxFactory = opts.sandboxFactory ?? createSandbox;
		this.browserAvailable = opts.browser?.availability ?? browserAvailability;
		this.browserLogin = opts.browser?.login;
		this.browserTest = opts.browser?.selfTest ?? ((sandbox, inspect) => browserSelfTest(sandbox, inspect, nodeBinary()));
		this.idaAvailable =
			opts.ida?.availability ?? (() => idaAvailability({ ...(this.config.idaMcpPath ? { configured: this.config.idaMcpPath } : {}), piPackages: this.idaPackages }));
		this.idaTest = opts.ida?.selfTest ?? ((a, root) => idaSelfTest(a, root));
	}

	/** Policy enforcement for the planner session's own bash. */
	private planner(): PolicyEnforcer {
		if (!this.enforcer || this.enforcerCwd !== this.cwd) {
			this.enforcerCwd = this.cwd;
			this.enforcer = new PolicyEnforcer({
				db: () => this.db,
				runId: () => (this.plannerMode() ? this.runId : undefined),
				actor: "planner",
				cwd: this.cwd,
				protectedPaths: recordFiles(this.dbPath),
				inspecting: () => !!this.sandbox?.inspecting(),
				onBlock: () => this.refresh(true),
			});
		}
		return this.enforcer;
	}

	// ── paths ─────────────────────────────────────────────────────

	private get baseDir(): string {
		return join(this.cwd, DATA_DIR_NAME);
	}
	private get dbPath(): string {
		return join(this.baseDir, "security.db");
	}
	private runDir(runId: number): string {
		return join(this.baseDir, "runs", String(runId));
	}
	/** pi-security's IDA directory, shared by every run of this directory (docs/DESIGN.md §34.4). */
	private get idaRoot(): string {
		return join(this.baseDir, IDA_DIR_NAME);
	}
	/** runs/<run>/intents/<intent number> (docs/DESIGN.md §33). */
	private artifactDir(intent: NodeRow): string {
		return join(this.runDir(intent.run_id), "intents", intentDirName(this.db!, intent));
	}

	/** Intents named in a planner tool's input, as internal ids of the live run (docs/DESIGN.md §33). */
	private intentRefs(values: unknown, field: string): number[] {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!Array.isArray(values)) throw new ReviewError(`${field} must list intents`);
		return resolveRefs(this.db, values, { runId: run.id, kinds: ["intent"], field })!;
	}

	private intentRef(value: unknown): number {
		return this.intentRefs([value], "intent_id")[0]!;
	}

	/**
	 * Said once to the planner of a run made before records were numbered per run (docs/DESIGN.md §33):
	 * the numbers in its earlier messages no longer name the same records.
	 */
	private numberingNote(runId: number): string {
		const db = this.db;
		if (!db || numberedSince(db, runId)) return "";
		const key = `numbering_noted:${runId}`;
		if (db.prepare("SELECT 1 FROM meta WHERE key = ?").get(key)) return "";
		db.prepare("INSERT INTO meta(key, value) VALUES (?, ?)").run(key, nowIso());
		return "[pi-security] Record numbers have changed: each run now numbers its goals, intents, facts, and findings from 1. Numbers in earlier messages of this conversation are out of date; read the current ones (run_overview, get_node) before using any.\n\n";
	}

	/** A result of stop_intent, steer_intent, or resume_intent, with the intent's number. */
	private shownIntent(result: Record<string, unknown>): Record<string, unknown> {
		return this.db && typeof result.intent_id === "number" ? { ...result, intent_id: seqOf(this.db, result.intent_id) } : result;
	}

	private ensureDb(): Db {
		if (this.db) return this.db;
		mkdirSync(this.baseDir, { recursive: true });
		const ignore = join(this.baseDir, ".gitignore");
		if (!existsSync(ignore)) writeFileSync(ignore, "# pi-security review records and artifacts\n*\n");
		this.db = openDb(this.dbPath);
		return this.db;
	}

	private run(): RunRow | undefined {
		return this.db && this.runId ? getRun(this.db, this.runId) : undefined;
	}

	/** The planner works on the run: it is live and not paused (a paused run has no planner turns, docs/DESIGN.md §31). */
	private plannerMode(): boolean {
		const run = this.run();
		return this.mcpRegistered && isLive(run) && !isPaused(run);
	}

	// ── installation ──────────────────────────────────────────────

	install(): void {
		const pi = this.pi;
		pi.registerCommand("security-review", {
			description: "Start an authorized security review run (or: pause | resume [message] | stop | report | runs | web)",
			getArgumentCompletions: (prefix: string) => {
				const items = ["pause", "resume", "continue", "stop", "report", "runs", "web", "web open", "web stop"].filter((s) => s.startsWith(prefix)).map((s) => ({ value: s, label: s }));
				return items.length ? items : null;
			},
			handler: async (args, ctx) => this.onCommand(args, ctx),
		});

		pi.registerTool({
			name: "dispatch_intents",
			label: "Dispatch intents",
			description:
				"Start workers for open intents of the live security review run. Each intent runs in its own background worker. At most 4 workers run at once; the rest are queued and start automatically when a slot frees. Returns started, queued, running count, and capacity. After dispatching, end your turn; a pi-security wake message starts your next turn when workers finish.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_ids: { type: "array", items: { type: "integer" }, minItems: 1, description: "Ids of open intents to start" } },
				required: ["intent_ids"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				let ids: number[] = [];
				try {
					if (Array.isArray(params?.intent_ids) && params.intent_ids.length) ids = this.intentRefs(params.intent_ids, "intent_ids");
				} catch (error) {
					throw error instanceof ReviewError && this.db && this.runId ? new ReviewError(`${error.message}. ${this.openIntentsNote(this.runId)}`) : error;
				}
				const result = this.shownDispatch(await this.dispatchIntents(ids));
				return { content: [{ type: "text", text: JSON.stringify(result, null, 1) }], details: result };
			},
		});

		pi.registerTool({
			name: "stop_intent",
			label: "Stop intent",
			description:
				"Cancel a queued intent or stop the worker of a running intent in the live security review run, with a reason. Use it when an intent is off scope, duplicated, or no longer needed. Results the worker already recorded are kept.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_id: { type: "integer" }, reason: { type: "string", minLength: 3 } },
				required: ["intent_id", "reason"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.shownIntent(await this.stopIntent(this.intentRef(params.intent_id), String(params.reason)));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "steer_intent",
			label: "Steer intent",
			description:
				"Send a message to the worker of a running intent in the live security review run, for example to stop a long wait, narrow its next step, or ask it to record what it has and complete. The worker reads the message after its current tool call finishes; a running command is not interrupted.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_id: { type: "integer" }, message: { type: "string", minLength: 3 } },
				required: ["intent_id", "message"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.shownIntent(await this.steerIntent(this.intentRef(params.intent_id), String(params.message)));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "resume_intent",
			label: "Resume intent",
			description:
				"Continue a failed or exhausted intent of the live security review run in its retained worker session, with an instruction for the worker. The worker keeps its earlier context, so nothing it learned is lost. Use it after an infrastructure failure (model API stall or error, a tool call that never returned) or when an exhausted worker was close to done, instead of re-creating the intent from scratch. It needs a free worker slot.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_id: { type: "integer" }, message: { type: "string", minLength: 3 } },
				required: ["intent_id", "message"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.shownIntent(await this.resumeIntent(this.intentRef(params.intent_id), String(params.message)));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "request_policy_approval",
			label: "Request policy approval",
			description:
				"Show a network policy (rules of engagement) for the live security review run to the user and ask for approval. It is the only way to allow network access for review commands. Each approval creates a new version that is enforced at once on every bash command of the planner and the workers. Returns approved true with the version, or approved false with the user's feedback.\nWrite the rules from concrete hosts, ports, and ranges in the user's request and never widen them on your own: allow the in-scope targets and anything else the review needs (for example a package registry to build or decompile the target; ask the user when unsure), and deny what the request excludes (production hosts, other subnets, other ports).\n- net.connect (host or cidr, optional ports) decides whole connections; http.request (the same plus methods and/or paths) decides single HTTP(S) requests. A matching deny wins over any allow, and what no rule allows is already denied: never add a catch-all deny (such as host \"*\"), which would also block the allowed targets.\n- In paths, * is one segment and a trailing ** is the path itself and everything below (\"/b/**\" covers /b, /b/x, /b/x/y); a user's \"/b/*\" normally means \"/b/**\". \"Only /b on a.com\" is one allow http.request rule with paths [\"/b/**\"]; \"a.com except /b\" is allow net.connect a.com plus deny http.request a.com paths [\"/b/**\"].\n- Write http.request rules only when the user limits methods or paths (\"read-only\", \"GET only\", \"stay out of /admin\"): any such rule turns on HTTP inspection for the whole run, which stops non-HTTP protocols, WebSocket, gRPC, Java clients, and TRACE for every host (the dialog tells the user). When the review must send manipulated paths (path traversal checks) to a host, prefer allowing the host and denying only the excluded paths, and confirm that with the user. Query strings, headers, and bodies cannot be restricted.\n- browser.use (effect allow, no other fields) gives workers a headless browser; its traffic follows the other rules.\n- ida.use (effect allow, no other fields) gives workers IDA Pro for compiled binaries; its Python runs outside the sandbox.\n- Requirements that rules cannot express (low request rates, no account lockout, testing windows, file handling, not modifying other users' data) go in advisories: shown to the model, not enforced.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: {
					rules: {
						type: "array",
						maxItems: 100,
						items: {
							type: "object",
							properties: {
								effect: { type: "string", enum: ["allow", "deny"] },
								action: { type: "string", enum: ["net.connect", "http.request", "browser.use", "ida.use"] },
								host: { type: "string", description: "Exact name, IP address, *.domain, or *" },
								cidr: { type: "string", description: "Address range such as 10.0.0.0/8 (instead of host)" },
								ports: { type: "string", description: "Ports and ranges, e.g. 80,443,8000-8100; omit for all ports" },
								methods: { type: "array", items: { type: "string" }, description: "http.request: HTTP methods, e.g. [\"GET\",\"HEAD\"]; omit for all" },
								paths: { type: "array", items: { type: "string" }, description: "http.request: path patterns starting with /; omit for all" },
								note: { type: "string", description: "Where the rule comes from (e.g. the user's words)" },
							},
							required: ["effect", "action"],
							additionalProperties: false,
						},
					},
					advisories: { type: "array", items: { type: "string" }, description: "Requirements that rules cannot express" },
					reason: { type: "string", minLength: 3, description: "What this policy is for, or what changed and why" },
				},
				required: ["rules", "reason"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any, _signal, _onUpdate, ctx) => {
				const params = restoreEscapes(input);
				const result = await this.requestPolicyApproval(params, ctx as ExtensionContext);
				return { content: [{ type: "text", text: JSON.stringify(result, null, 1) }], details: result };
			},
		});

		pi.registerTool({
			name: "request_user_login",
			label: "Request user login",
			description:
				"Ask the user to log in to the target in a browser window when only a person can (MFA, CAPTCHA, single sign-on). Its traffic follows the approved rules (on macOS the window itself runs outside the OS sandbox and is held to them by the sandbox proxy), and you cannot drive it. When the user is done, pi-security saves the cookies and storage under name; workers see the saved login in get_assignment (user_logins) and load it with state-load. Needs an approved browser.use rule. The user may let the window also reach hosts no rule covers (an identity provider, CDNs) for this login only; those hosts come back as observed_hosts, and workers still cannot reach them until you request them once with request_policy_approval. Returns what was saved (cookie domains and counts, never values), observed_hosts and refused hosts.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: {
					name: { type: "string", description: "Name for the saved login, e.g. alice or admin (letters, digits, - and _)" },
					url: { type: "string", description: "Page where the login starts" },
					reason: { type: "string", minLength: 3, description: "What the login is for, shown to the user" },
				},
				required: ["name", "url", "reason"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any, _signal, _onUpdate, ctx) => {
				const params = restoreEscapes(input);
				const result = await this.requestUserLogin(params, ctx as ExtensionContext);
				return { content: [{ type: "text", text: JSON.stringify(result, null, 1) }], details: result };
			},
		});

		pi.registerShortcut(this.config.panelShortcut as never, {
			description: "Toggle the pi-security control panel",
			handler: async (ctx) => this.togglePanel(ctx),
		});

		for (const type of [WAKE_TYPE, STALL_TYPE, FINAL_TYPE, PHASE_TYPE, NOTICE_TYPE, RESUME_TYPE]) {
			pi.registerMessageRenderer(type, (message, options, theme) => {
				const text = typeof message.content === "string" ? message.content : "";
				const first = text.split("\n")[0] ?? "";
				const body = options.expanded ? text : `${first}${text.includes("\n") ? theme.fg("dim", "  (expand for details)") : ""}`;
				return new Text(theme.fg("accent", body), options.outputPad ?? 0, 0);
			});
		}

		pi.on("session_start", async (_event, ctx) => this.onSessionStart(ctx));
		pi.on("session_shutdown", async (event) => {
			this.activity.close();
			this.onShutdown();
			await onSessionShutdown((event as { reason?: string } | undefined)?.reason);
		});
		pi.on("before_agent_start", async (event, ctx) => {
			const notice =
				event.messageType === "custom" && this.config.hideWorkerNotifications && isWorkerNotice(event.message as any, this.workerRunIds());
			if (notice) {
				this.absorbNotice(event.message);
				// This notice is answered here (wake or abort), not by the message_end replacement.
				this.startingNotice = event.message;
			}
			// A paused run starts no turn for its workers' notices, whatever the notice setting (docs/DESIGN.md §31).
			if (!notice && event.messageType === "custom" && isPaused(this.run()) && isWorkerNotice(event.message as any, this.workerRunIds())) {
				ctx.abort();
				return undefined;
			}
			const planner = this.plannerMode();
			// Prompt section and tool selection are applied on every run, including runs that end up aborted,
			// so the declared prompt never flips between runs (which would also break the provider cache).
			if (planner && !this.plannerReady()) await this.waitForPlannerTools(PLANNER_TOOLS_TIMEOUT_MS);
			this.applyPromptState(event.systemPromptOptions, planner);
			if (!notice) return undefined;
			// A run started by a pi-subagents notice about our workers becomes the wake turn: the wake
			// message carries the same information rendered from the DB at this moment.
			if (planner) {
				const wake = this.takeWake(false);
				if (wake) return { message: wake };
			}
			ctx.abort();
			return undefined;
		});
		pi.on("tool_call", async (event) => {
			// The planner's web tools also run outside the sandbox: the same refusals as for workers.
			if (this.plannerMode() && this.db && this.runId && [...WEB_TOOLS, ...WEB_FETCH_TOOLS].includes(event.toolName as never)) {
				const reason = await webToolRefusal(event.toolName, event.input, { policy: getPolicy(this.db, this.runId)?.policy, scope: getScope(this.db, this.runId) });
				if (reason) return { block: true, reason };
			}
			// IDA set up outside pi-security runs outside the sandbox and outside ida.use (docs/DESIGN.md §34.7).
			if (this.plannerMode() && isForeignIdaTool(event.toolName))
				return {
					block: true,
					reason: `pi-security: during a security review run, binaries are analyzed by workers, not by you: IDA would run outside the sandbox and the approved rules. ${this.idaReady().ok ? "Have the user approve an allow ida.use rule, then dispatch an intent that names the binary; its worker gets the ida_* tools." : `IDA is not available to workers here (${(this.idaReady() as { reason: string }).reason}).`}`,
				};
			if (this.plannerMode()) {
				const path = toolWritePath(event.toolName, event.input);
				const reason = path ? this.planner().checkRecordWrite(path) : undefined;
				if (reason) return { block: true, reason: `pi-security: ${reason}. Use the pi-security tools to change the review record.` };
			}
			if (event.toolName !== "subagent") return;
			const input = event.input ?? {};
			if (this.plannerMode() && JSON.stringify(input).includes(WORKER_AGENT) && !subagentControlTarget(input))
				return { block: true, reason: "Use dispatch_intents to start pi-security workers; it enforces the concurrency limit and binds each worker to its intent." };
			const control = subagentControlTarget(input);
			if (control && matchesWorkerRun(control.id, this.workerRunIds()))
				return {
					block: true,
					reason: `Run ${control.id} is a pi-security worker. Control it through pi-security so the review record stays consistent: steer_intent to message a running worker, resume_intent to continue a failed or exhausted one, stop_intent to stop one. subagent status is still allowed.`,
				};
			return undefined;
		});
		pi.on("tool_result", async (event) => {
			if (event.toolName !== ASK_TOOL || event.isError || !this.plannerMode()) return;
			this.recordConfirmation(event.toolCallId, event.input, event.content);
		});
		pi.on("tool_execution_start", async (event) => this.activity.toolStart(event.toolCallId, event.toolName, event.args));
		pi.on("tool_execution_end", async (event) => {
			this.activity.toolEnd(event.toolCallId, event.toolName, event.result, event.isError, event.durationMs);
			if (!this.plannerMode() || event.isError) return;
			if (event.toolName === `${MCP_TOOL_PREFIX}prove_goal` || event.toolName === `${MCP_TOOL_PREFIX}abandon_goal`) await this.checkCompletion();
			else if (event.toolName.startsWith(MCP_TOOL_PREFIX)) this.refresh(true);
			if (event.toolName === `${MCP_TOOL_PREFIX}define_run`) void this.prepareLabels();
			if (event.toolName === `${MCP_TOOL_PREFIX}define_run` && (this.promptPhase === "scoping" || this.promptPhase === "continuing") && this.plannerPhase() === "active") this.startPhaseSwitch();
		});
		pi.on("message_end", async (event) => this.replaceNotice((event as { message?: unknown }).message) as never);
		pi.on("message_end", async (event) => {
			this.activity.message((event as { message?: unknown }).message);
			const reply = (event as { message?: { role?: string; stopReason?: string; errorMessage?: string } }).message;
			if (reply?.role === "assistant") this.plannerError = reply.stopReason === "error" ? reply.errorMessage || "unknown error" : undefined;
			// Planner tokens and cost, per reply, while a run is live in this session (docs/DESIGN.md §19.2).
			const usage = messageUsage((event as { message?: unknown }).message);
			if (usage && this.db && this.runId && this.plannerMode()) {
				try {
					addPlannerUsage(this.db, this.runId, usage, messageModel((event as { message?: unknown }).message));
				} catch {
					// usage is informational; never disturb the planner
				}
			}
		});
		pi.on("agent_start", async () => {
			this.plannerBusy = true;
			this.refresh(true);
		});
		pi.on("agent_settled", async () => {
			this.plannerBusy = false;
			// The planner's run ended in a model API error: the run pauses, now that pi has given up retrying.
			const failed = this.plannerFailed;
			this.plannerFailed = undefined;
			if (failed !== undefined) await this.pauseForFailure(`${MODEL_API_PAUSE} for the planner: ${failed}`);
			// Workers stopped from outside while the planner was busy: the run pauses once it settles.
			this.pauseIfStranded();
			this.activityRun = undefined;
			this.startingNotice = undefined;
			if (this.phaseSwitch) this.finishPhaseSwitch();
			// Changes that arrived while the planner was busy are delivered now, rendered fresh.
			if (this.wakes.pending || this.policyNotices.length) this.scheduleWake();
			this.refresh(true);
		});
		pi.on("agent_before_settle", async (event) => this.onBeforeSettle(event));
		// context_with_system, not context: pi gives context handlers the conversation without its system
		// messages, and when one returns a changed list it puts a single merged system message in front
		// instead of the original ones. The request then begins differently from the previous one and
		// nothing is read from the provider cache (measured on the first wake of every run, docs/DESIGN.md
		// §8.4). Here the system messages pass through untouched, in place.
		pi.on("context_with_system" as never, (async (event: { messages: unknown[] }) => {
			const messages = guardContext(event.messages as any[], {
				hideWorkerNotifications: this.config.hideWorkerNotifications,
				workerRunIds: new Set(this.runToIntent.keys()),
				...(this.declaredTools ? { declaredTools: this.declaredTools } : {}),
				toolNotes: this.toolNotes,
			});
			return messages ? { messages: messages as any } : undefined;
		}) as never);
		pi.on("session_before_compact", async (event, ctx) => this.onBeforeCompact(event, ctx));
		// The messages that showed the run state may be gone from the context (summarized, or on another
		// branch): the next wake carries the whole state again.
		for (const event of ["session_compact", "session_tree"] as const) pi.on(event as never, (async () => this.forgetOverview()) as never);
	}

	// ── session lifecycle ─────────────────────────────────────────

	private async onSessionStart(ctx: ExtensionContext): Promise<void> {
		this.ctx = ctx;
		this.cwd = ctx.cwd;
		this.sessionId = ctx.sessionManager.getSessionId();
		const projectDir = ctx.isProjectTrusted() ? join(ctx.cwd, CONFIG_DIR_NAME) : undefined;
		const loaded = loadConfig(getAgentDir(), projectDir);
		this.config = loaded.config;
		for (const w of loaded.warnings) ctx.ui.notify(w, "warning");
		if (existsSync(join(ctx.cwd, LEGACY_DATA_DIR_NAME, "security.db")) && !existsSync(this.dbPath))
			ctx.ui.notify(
				`pi-security: review records now live in ${DATA_DIR_NAME}/. Earlier records in ${LEGACY_DATA_DIR_NAME}/ are not used; move them with: mv ${LEGACY_DATA_DIR_NAME} ${DATA_DIR_NAME}`,
				"warning",
			);

		// A web UI kept across a session replacement serves this directory only (docs/web-ui/ARCHITECTURE.md §3.4).
		await keepFor(ctx.cwd);
		this.registerWorkerAgent();
		this.unsubs.push(this.pi.events.on(ASYNC_COMPLETE_EVENT, (payload) => void this.onWorkerComplete(payload as AsyncCompletePayload)));
		this.unsubs.push(this.pi.events.on(CONTROL_EVENT, (payload) => this.onControlEvent(payload)));
		this.unsubs.push(
			this.pi.events.on(ASK_BLOCKED_EVENT, (payload) => {
				const p = payload as { active?: boolean; toolCallId?: string };
				const key = p.toolCallId ?? "?";
				if (p.active) this.askOpen.add(key);
				else this.askOpen.delete(key);
				this.refresh(true);
			}),
		);

		if (!existsSync(this.dbPath)) return;
		try {
			this.ensureDb();
		} catch (error) {
			ctx.ui.notify(`pi-security: cannot open ${this.dbPath}: ${(error as Error).message}`, "error");
			return;
		}
		const live = getLiveRun(this.db!);
		// IDA an earlier pi session left running (it quit or crashed with a call in flight, docs/DESIGN.md §34.6).
		// Not while another session's run may have workers using it.
		if (!live || isPaused(live) || (live.pi_session_id === this.sessionId && intentCounts(this.db!, live.id).running === 0)) void this.reapIda(live?.id, "by an earlier pi session");
		if (!live) return;
		if (isPaused(live)) {
			// Nothing runs while paused; the footer says so and resume picks it up (docs/DESIGN.md §31).
			this.runId = live.id;
			this.refresh(true);
			ctx.ui.notify(`pi-security: run #${live.id} is paused. /security-review resume [message] continues it.`, "info");
		} else if (live.pi_session_id === this.sessionId) {
			await this.enterMode(live);
			await this.reconcileWorkers();
		} else {
			ctx.ui.notify(`pi-security: run #${live.id} is ${live.status} in another session. Use /security-review resume to continue it here.`, "info");
		}
	}

	private onShutdown(): void {
		void this.sandbox?.stop();
		this.sandbox = undefined;
		this.sandboxStarted = false;
		this.bashRegistered = false;
		if (this.poller) clearInterval(this.poller);
		if (this.wakeTimer) clearTimeout(this.wakeTimer);
		if (this.footerClear) clearTimeout(this.footerClear);
		this.poller = this.wakeTimer = this.footerClear = undefined;
		for (const u of this.unsubs.splice(0)) u();
		this.agentRegistration?.dispose();
		this.agentRegistration = undefined;
		this.browserAgentRegistration?.dispose();
		this.browserAgentRegistration = undefined;
		for (const r of this.idaAgentRegistrations.values()) r.dispose();
		this.idaAgentRegistrations.clear();
		if (this.idaReapTimer) clearTimeout(this.idaReapTimer);
		this.idaReapTimer = undefined;
		this.panelOpen?.();
		try {
			this.db?.close();
		} catch {
			// ignore
		}
		this.db = undefined;
		this.runId = undefined;
		this.mcpRegistered = false;
		this.runToIntent.clear();
	}

	private registerWorkerAgent(): void {
		// Web tools of another extension, given to workers too (docs/DESIGN.md §28.2).
		this.webTools = detectWebTools(this.pi.getAllTools() as ToolInfoLike[], WEB_TOOLS);
		// An ida-mcp pi package of this session can serve the workers' IDA tools (docs/DESIGN.md §34.2).
		this.idaPackages = piPackageDirs(this.pi.getAllTools() as ToolInfoLike[]);
		this.agentRegistration?.dispose();
		this.browserAgentRegistration?.dispose();
		this.browserAgentRegistration = undefined;
		for (const r of this.idaAgentRegistrations.values()) r.dispose();
		this.idaAgentRegistrations.clear();
		const reg = registerRuntimeAgent(this.pi, WORKER_AGENT, this.workerAgentDefinition({ browser: false, ida: false }));
		if (reg.ok) {
			this.agentRegistration = { dispose: reg.dispose };
			this.agentError = undefined;
		} else {
			this.agentError = reg.error;
			return;
		}
		// Workers of runs whose policy allows the browser (docs/DESIGN.md §26.6): the browser tool and its instructions.
		const browser = registerRuntimeAgent(this.pi, WORKER_BROWSER_AGENT, this.workerAgentDefinition({ browser: true, ida: false }));
		if (browser.ok) {
			this.browserAgentRegistration = { dispose: browser.dispose };
			this.browserAgentError = undefined;
		} else this.browserAgentError = browser.error;
		// Workers of runs whose policy allows IDA (docs/DESIGN.md §34.5), without and with the browser.
		this.idaAgentError = undefined;
		for (const withBrowser of [false, true]) {
			const name = workerAgentName({ browser: withBrowser, ida: true });
			const r = registerRuntimeAgent(this.pi, name, this.workerAgentDefinition({ browser: withBrowser, ida: true }));
			if (r.ok) this.idaAgentRegistrations.set(name, { dispose: r.dispose });
			else this.idaAgentError ??= r.error;
		}
	}

	/** Whether workers can get IDA: it and ida-mcp are installed, and the IDA worker agent is registered. */
	private idaReady(): IdaAvailability {
		const a = this.idaAvailable();
		if (!a.ok) return a;
		if (!this.idaAgentRegistrations.has(workerAgentName({ browser: false, ida: true })))
			return { ok: false, reason: `the IDA worker agent could not be registered with pi-subagents (${this.idaAgentError ?? "not registered"})` };
		return a;
	}

	/** Whether workers can use IDA on this machine, for the planner prompt. */
	private idaState(): IdaState {
		const a = this.idaReady();
		return a.ok ? { available: true } : { available: false, reason: a.reason };
	}

	/** Whether workers can get the browser: it is installed, and the browser worker agent is registered. */
	private browserReady(): BrowserAvailability {
		const a = this.browserAvailable();
		if (!a.ok) return a;
		if (!this.browserAgentRegistration) return { ok: false, reason: `the browser worker agent could not be registered with pi-subagents (${this.browserAgentError ?? "not registered"})` };
		return a;
	}

	private workerAgentDefinition({ browser, ida }: { browser: boolean; ida: boolean }) {
		const extra = [browser ? "a headless browser" : "", ida ? "IDA Pro" : ""].filter(Boolean).join(" and ");
		return {
			description: `Executes one pi-security review intent${extra ? ` with ${extra}` : ""} and records results through pi-security tools.`,
			systemPrompt: workerPrompt({ browser, web: this.webTools?.tools, ...(ida ? { ida: { maxTimeoutSeconds: this.config.idaExecuteTimeoutSeconds } } : {}) }),
			systemPromptMode: "replace" as const,
			tools: ["read", "grep", "find", "ls", "bash", "write", ...(browser ? ["browser"] : []), ...(ida ? IDA_TOOL_NAMES : []), ...(this.webTools?.tools ?? []), ...WORKER_TOOLS.map((t) => t.name)],
			extensions: [],
			subagentOnlyExtensions: [
				join(new URL("..", import.meta.url).pathname, "child", "worker-ext.ts"),
				...(this.webTools ? [this.webTools.extension] : []),
				...this.config.workerExtensions,
			],
			defaultAsync: true,
			defaultContext: "fresh" as const,
			defaultTimeoutMs: this.config.workerTimeoutMinutes * 60_000,
			inheritProjectContext: false,
			inheritGlobalContext: false,
			inheritSkills: false,
			...(this.config.workerModel ? { model: this.config.workerModel } : {}),
			...(this.config.workerThinking ? { thinking: this.config.workerThinking } : {}),
		};
	}

	private async enterMode(run: RunRow): Promise<void> {
		this.runId = run.id;
		this.finishing = false;
		this.phaseSwitch = false;
		this.stallCount = 0;
		this.wakes.clear();
		this.lastWakeCursor = maxEventId(this.db!, run.id);
		this.forgetOverview();
		this.ensureRequestFile(run);
		if (this.footerClear) clearTimeout(this.footerClear);
		this.runToIntent.clear();
		for (const i of listIntents(this.db!, run.id)) for (const rid of intentSubagentRunIds(i)) this.runToIntent.set(rid, i.id);
		this.lastBlockId = blockCursor(this.db!, run.id).maxId;
		this.refusalFlagged.clear();
		this.ensureMcpServer();
		this.ensureBash();
		if (getEnforcement(this.db!, run.id)?.sandbox !== "disabled") {
			this.sandboxFailure = await this.ensureSandbox();
			if (this.sandboxFailure)
				this.ctx?.ui.notify(
					`pi-security: the sandbox could not start (${this.sandboxFailure}). Bash commands of run #${run.id} are refused until it works; workers refuse them too. Use /security-review stop if this persists.`,
					"error",
				);
		}
		await this.waitForPlannerTools(PLANNER_TOOLS_TIMEOUT_MS);
		if (!this.poller) this.poller = setInterval(() => this.tick(), 1000);
		this.refresh(true);
		// A run in this session starts the web UI too (docs/web-ui/ARCHITECTURE.md §3.2).
		await this.openWeb("run");
	}

	/**
	 * The web UI of this directory for the control panel: a link this session's server keeps valid, or
	 * the address another pi session serves it at (that session gives the links).
	 */
	private webEntry(): WebEntry | undefined {
		const own = currentWebServer(this.cwd);
		if (own) return { kind: "link", url: own.standingLink() };
		const record = readWebRecord(this.cwd);
		if (!record || record.pid === process.pid) return undefined;
		try {
			process.kill(record.pid, 0);
		} catch {
			return undefined; // a record left behind by a pi that ended without removing it
		}
		return { kind: "elsewhere", origin: `http://127.0.0.1:${record.port}`, pid: record.pid };
	}

	/** Start the web UI without a notice (the control panel shows the link). A failure only leaves it off. */
	private async startWebQuietly(): Promise<void> {
		try {
			await startWeb({ cwd: this.cwd, dbPath: this.dbPath, ...(this.config.webPort ? { port: this.config.webPort } : {}) });
		} catch {
			// the panel's web line says the UI is not running; /security-review web reports why
		}
	}

	/**
	 * /security-review web [open | stop], and the start of a run: start this directory's web UI and give
	 * the user a one-time access link. Runs are not needed: the page reads the records already here.
	 */
	private async openWeb(how: "command" | "open" | "run"): Promise<void> {
		const ui = this.ctx?.ui;
		const before = currentWebServer(this.cwd);
		if (how === "run" && before) return;
		const result = await startWeb({ cwd: this.cwd, dbPath: this.dbPath, ...(this.config.webPort ? { port: this.config.webPort } : {}) });
		if (result.kind === "failed") {
			ui?.notify(`pi-security: the web UI could not start: ${result.reason}`, how === "run" ? "warning" : "error");
			return;
		}
		if (result.kind === "elsewhere") {
			if (how !== "run")
				ui?.notify(
					`pi-security: another pi session (pid ${result.pid}) serves this directory's web UI at http://127.0.0.1:${result.port}. Run /security-review web in that session for an access link.`,
					"info",
				);
			return;
		}
		const link = result.server.accessLink();
		ui?.notify(
			`pi-security web UI${result.kind === "started" ? " started" : ""}: ${link}\nThe link works once, within 2 minutes. /security-review web gives a new one.`,
			"info",
		);
		if (how === "open") openInBrowser(link);
	}

	// ── sandbox and policy ────────────────────────────────────────

	/** Start the sandbox for this session (once). Returns a reason when it is unavailable. */
	private async ensureSandbox(): Promise<string | undefined> {
		const up = resolveUpstream(process.env, this.config.upstreamProxy);
		if (up.problem) return up.problem;
		this.upstream = up.upstream;
		this.upstreamDescription = up.description;
		if (this.sandboxStarted) return undefined;
		this.sandbox ??= this.sandboxFactory();
		try {
			const bwrapPath = chooseBwrapPath(this.config.sandboxBwrapPath);
			await this.sandbox.start((host, port, context) => this.planner().judge(host, port, context), up.upstream, {
				...(bwrapPath ? { bwrapPath } : {}),
				...(this.config.targetCaCerts.length ? { targetCaCerts: this.config.targetCaCerts } : {}),
				requestJudge: (request, context) => this.planner().judgeRequest(request, context),
				tunnelJudge: (host, port, head) => this.planner().judgeTunnel(host, port, head),
			});
			this.sandboxStarted = true;
			return undefined;
		} catch (error) {
			return explainSandboxFailure((error as Error).message);
		}
	}

	/** Replace pi's bash with one that runs in the sandbox while a run needs it (and as pi's bash otherwise). */
	private ensureBash(): void {
		if (this.bashRegistered) return;
		this.pi.registerTool(sandboxedBashTool(this.pi, this.cwd, () => this.bashMode()) as never);
		this.bashRegistered = true;
	}

	private bashMode(): BashMode {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.plannerMode()) return { kind: "direct" };
		if (getEnforcement(db, run.id)?.sandbox === "disabled") return { kind: "direct" };
		if (!this.sandboxStarted || !this.sandbox) {
			const reason = this.sandboxFailure ?? "the sandbox is not running";
			this.planner().recordSandboxFailure(reason);
			return { kind: "refuse", reason };
		}
		return { kind: "sandbox", sandbox: this.sandbox, fs: this.planner().sandboxFs(), upstream: !!this.upstream, inspect: this.planner().wantsInspection() };
	}

	async requestPolicyApproval(params: { rules?: unknown; advisories?: unknown; reason?: unknown }, ctx: ExtensionContext): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!ctx?.hasUI) throw new ReviewError("policy approval needs an interactive session");
		const reason = String(params?.reason ?? "").trim();
		if (reason.length < 3) throw new ReviewError("reason is required");
		let policy;
		try {
			// Only the user switches rules off (control panel); a draft cannot carry that flag.
			const rules = Array.isArray(params?.rules) ? (params.rules as Array<Record<string, unknown>>).map((r) => (r && typeof r === "object" ? { ...r, disabled: undefined } : r)) : params?.rules;
			policy = validatePolicy({ rules: rules as never, advisories: (Array.isArray(params?.advisories) ? params.advisories : []) as string[] });
		} catch (error) {
			if (error instanceof PolicyError) throw new ReviewError(`the policy is invalid: ${error.message}`);
			throw error;
		}
		const catchAll = policy.rules.find(isCatchAllDeny);
		if (catchAll)
			throw new ReviewError(
				`the policy is invalid: ${ruleLine(catchAll)} denies every connection, and a matching deny wins over every allow, so it would also block the allowed targets. Remove it: what no rule allows is already denied.`,
			);
		const previous = getPolicy(db, run.id);
		// What the user switched off stays off when the planner proposes the same rule or advisory again.
		if (previous) {
			const key = (r: PolicyRule) => ruleLine({ ...r, id: "", disabled: false });
			const off = new Set(previous.policy.rules.filter((r) => r.disabled).map(key));
			for (const r of policy.rules) if (off.has(key(r))) r.disabled = true;
			policy.advisories_off = previous.policy.advisories_off.filter((a) => policy.advisories.includes(a));
		}
		const proxyNote = needsInspection(policy) ? this.inspectionProxyNote() : undefined;
		// SSH in inspection mode (docs/DESIGN.md §28.5): refused where HTTP rules also apply, or everywhere without the runtime patch.
		const tunnelNotes = needsInspection(policy)
			? tunnelPatched()
				? sshBlockedByHttpRules(policy).map((l) => `Warning: ${l}`)
				: ["Warning: with HTTP inspection on, this installation refuses SSH and every other protocol the proxy cannot read, for every host (run npm run patch-srt to let SSH reach hosts without HTTP rules)."]
			: [];
		const browserNote = browserAllowed(policy) && !browserAllowed(previous?.policy) ? await this.checkBrowser(policy) : undefined;
		const idaNote = idaAllowed(policy) && !idaAllowed(previous?.policy) ? await this.checkIda() : undefined;
		const version = (previous?.version ?? 0) + 1;
		const diff = previous ? diffPolicy(previous.policy, policy) : undefined;
		const full = [
			renderPolicy(policy),
			...(proxyNote ? ["", proxyNote] : []),
			...(browserNote ? ["", browserNote] : []),
			...(idaNote ? ["", idaNote] : []),
			...(tunnelNotes.length ? ["", ...tunnelNotes] : []),
		];
		// What changed comes first: on a re-approval it is what the user decides on, and the full policy can be long.
		const body = [
			`Purpose: ${reason}`,
			...(diff
				? ["", `Changes from version ${previous!.version}:`, ...(diff.added.length ? diff.added.map((l) => `  + ${l}`) : []), ...(diff.removed.length ? diff.removed.map((l) => `  - ${l}`) : []), ...(diff.added.length + diff.removed.length ? [] : ["  (no rule changes)"])]
				: []),
			"",
			...full,
		].join("\n");
		const question = "Approve this policy? It takes effect immediately for the planner and every worker of this run.";
		const key = `policy-${version}`;
		this.askOpen.add(key);
		this.refresh(true);
		let approved = false;
		let feedback = "";
		try {
			const answer = await this.ask(ctx, {
				title: `pi-security: rules of engagement for run #${run.id} (version ${version})`,
				body,
				sections: (theme) =>
					policyApprovalSections(theme, {
						reason,
						version,
						policy,
						...(previous ? { previous: { version: previous.version, policy: previous.policy } } : {}),
						warnings: [proxyNote, browserNote, idaNote, ...tunnelNotes].filter((n): n is string => !!n),
					}),
				question,
				choices: YES_NO,
				cancel: 1,
				feedback: { choice: 1, prompt: "What should change in the policy? (optional)" },
			});
			approved = answer.choice === 0;
			feedback = answer.feedback ?? "";
		} finally {
			this.askOpen.delete(key);
		}
		if (!approved) {
			addEvent(db, run.id, "policy_rejected", "user", `policy draft v${version} rejected${feedback ? `: ${truncate(feedback, 200)}` : ""}`);
			this.refresh(true);
			return {
				approved: false,
				feedback: feedback || "(no feedback given)",
				in_force: previous ? `version ${previous.version}` : "none (all connections are refused)",
				next: "Nothing changed. Revise the rules with the user's feedback and call request_policy_approval again, or ask the user what they want.",
			};
		}
		const saved = savePolicy(db, run.id, policy, reason, { method: "ui.confirm", at: nowIso(), digest: createHash("sha256").update(`${body}\n\n${question}`).digest("hex") });
		// Which IDA and ida-mcp the workers use, for the record (docs/DESIGN.md §34.3).
		if (idaNote) addEvent(db, run.id, "ida_allowed", "system", idaNote.replace(/^Note: /, ""));
		this.refresh(true);
		return {
			approved: true,
			version: saved,
			policy: renderPolicy(policy),
			...(tunnelNotes.length ? { warnings: tunnelNotes.map((n) => n.replace(/^Warning: /, "")) } : {}),
			next:
				run.status === "scoping"
					? "Call define_run once the scope and goals are confirmed. Bash commands now follow this policy."
					: "The new policy is in force for the planner and every worker. Tell running workers about changes that matter to them with steer_intent.",
		};
	}

	/**
	 * Before the user is asked to allow the browser: it must be installed, and it must start in this
	 * session's sandbox and obey it (docs/DESIGN.md §26.6). Throws with the reason otherwise; returns a
	 * note for the dialog.
	 */
	private async checkBrowser(policy: Policy): Promise<string | undefined> {
		const available = this.browserReady();
		if (!available.ok) throw new ReviewError(`browser.use cannot be approved: ${available.reason}. Remove the browser.use rule, or tell the user what to install.`);
		const run = this.run();
		const disabled = !!this.db && !!run && getEnforcement(this.db, run.id)?.sandbox === "disabled";
		if (disabled) return "Warning: this run has no sandbox, so the browser runs without it and the rules reach it only as instructions to the model.";
		if (!this.sandboxStarted || !this.sandbox) throw new ReviewError(`browser.use cannot be approved: the sandbox is not running (${this.sandboxFailure ?? "not started"})`);
		const failure = await this.browserTest(this.sandbox, needsInspection(policy));
		if (failure) throw new ReviewError(`browser.use cannot be approved: ${failure}. Remove the browser.use rule and tell the user.`);
		return undefined;
	}

	/**
	 * Before the user is asked to allow IDA (docs/DESIGN.md §34.3): IDA and ida-mcp must be installed, and
	 * the server must open and analyze a sample in IDA. Throws with the reason otherwise; returns what
	 * will run, for the dialog.
	 */
	private async checkIda(): Promise<string> {
		const a = this.idaReady();
		if (!a.ok) throw new ReviewError(`ida.use cannot be approved: ${a.reason}. Remove the ida.use rule, or tell the user what to install.`);
		const what = describeIda(a);
		if (!this.idaTested.has(what)) {
			this.ctx?.ui.notify("pi-security: checking IDA before asking you (starts ida-mcp and opens a sample; the first time may take a minute)…", "info");
			const failure = await this.idaTest(a, this.idaRoot);
			if (failure) throw new ReviewError(`ida.use cannot be approved: ${failure}. Remove the ida.use rule and tell the user.`);
			this.idaTested.add(what);
		}
		return `Note: workers will use ${what}. Its Python code runs outside the sandbox.`;
	}

	/** request_user_login: the user logs in in a browser window; the state is saved for workers (docs/DESIGN.md §26.7). */
	async requestUserLogin(params: { name?: unknown; url?: unknown; reason?: unknown }, ctx: ExtensionContext): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!ctx?.hasUI) throw new ReviewError("a user login needs an interactive session");
		const pv = getPolicy(db, run.id);
		if (!browserAllowed(pv?.policy)) throw new ReviewError("the policy does not allow the browser; approve an allow browser.use rule first");
		const name = String(params?.name ?? "").trim();
		const url = String(params?.url ?? "").trim();
		const reason = String(params?.reason ?? "").trim();
		if (!LOGIN_NAME.test(name)) throw new ReviewError("name must be 1-40 letters, digits, '-' or '_', starting with a letter or digit");
		if (!/^https?:\/\//i.test(url)) throw new ReviewError("url must start with http:// or https://");
		const available = this.browserLogin ? { ok: true as const } : loginBrowserAvailability(this.config.browserLoginChannel);
		if (!available.ok) throw new ReviewError(`the login browser is not available: ${available.reason}`);
		const disabled = getEnforcement(db, run.id)?.sandbox === "disabled";
		if (!disabled && (!this.sandboxStarted || !this.sandbox)) throw new ReviewError(`the sandbox is not running (${this.sandboxFailure ?? "not started"})`);
		const placement = loginPlacement(this.config.browserLoginChannel, !disabled);
		if (placement.where === "refused") throw new ReviewError(`the login browser cannot be opened: ${placement.reason}. Tell the user.`);
		const canObserve = !disabled && attributionPatched();
		const key = `login-${name}`;
		this.askOpen.add(key);
		this.refresh(true);
		try {
			const consent = await this.ask(ctx, {
				title: `pi-security: log in for run #${run.id} ("${name}")`,
				body: [
					`Purpose: ${reason}`,
					`Page: ${url}`,
					"",
					"A browser window will open for you to log in. Only you control it; the model cannot.",
					disabled
						? "This run has no sandbox: the window's connections are not restricted."
						: placement.where === "sandbox"
							? `The window runs inside the OS sandbox, like the workers' browser. Its connections follow policy v${pv!.version}.`
							: `The window runs outside the OS sandbox. Its connections go through the sandbox proxy and follow policy v${pv!.version}.`,
					...(canObserve
						? [
								"",
								"A login often passes through hosts the policy does not cover (an identity provider, CDNs for scripts and fonts):",
								`- ${LOGIN_CHOICES[0]}: for this window only, such hosts are let through and recorded. Hosts a deny rule names stay refused. The page's scripts can then reach any other host from this machine, as in your own browser. Afterwards the planner gets the list (hosts and ports only) and asks you once to approve the ones workers need.`,
								`- ${LOGIN_CHOICES[1]}: such hosts are refused; the login may not complete.`,
							]
						: disabled
							? []
							: ["Hosts the policy does not allow (for example an identity provider) are refused."]),
					`When you have logged in, choose Done here. pi-security saves the cookies and storage to ${relative(this.cwd, join(loginsDir(this.runDir(run.id)), `${name}.json`))} for the workers and closes the window.`,
				].join("\n"),
				question: "Open the login window?",
				choices: canObserve ? [...LOGIN_CHOICES] : YES_NO,
				cancel: canObserve ? 2 : 1,
			});
			const observe = canObserve && consent.choice === 0;
			if (consent.choice !== 0 && !(canObserve && consent.choice === 1)) {
				addEvent(db, run.id, "user_login_declined", "user", `login "${name}" declined`);
				return { saved: false, note: "The user declined to open the login window. Ask what they want instead." };
			}
			const result = await (this.browserLogin ?? userLogin)({
				name,
				url,
				dir: loginsDir(this.runDir(run.id)),
				...(!disabled && this.sandbox ? { sandbox: this.sandbox } : {}),
				inspect: needsInspection(pv!.policy),
				observe,
				channel: this.config.browserLoginChannel,
				timeoutMs: this.config.browserLoginTimeoutMinutes * 60_000,
				node: nodeBinary(),
				waitForUser: async () =>
					(
						await this.ask(ctx, {
							title: `pi-security: log in as "${name}"`,
							body: `Log in in the browser window that opened (${url}). Choose Done when the logged-in page is shown, or Cancel to close the window without saving. The window closes on its own after ${this.config.browserLoginTimeoutMinutes} min.`,
							choices: ["Done", "Cancel"],
							cancel: 1,
						})
					).choice === 0,
			});
			const cookies = result.cookies.map((c) => `${c.domain} (${c.count})`).join(", ") || "none";
			const target = (o: { host: string; port?: number }) => `${o.host}${o.port !== undefined ? `:${o.port}` : ""}`;
			const observedText = observe
				? `; hosts outside the policy were let through for this window only (the user's choice): ${result.observed.length ? result.observed.map(target).join(", ") : "none reached"}`
				: "";
			addEvent(
				db,
				run.id,
				result.saved ? "user_login" : "user_login_failed",
				"user",
				result.saved
					? `login "${name}" at ${url} saved: cookies ${cookies}, ${result.origins} origin(s) with storage${result.refused.length ? `; refused: ${result.refused.length}` : ""}; the window ran ${disabled ? "without a sandbox" : result.placement === "sandbox" ? "inside the OS sandbox" : "outside the OS sandbox, with the rules applied through its proxy setting"}${observedText}`
					: `login "${name}" not saved: ${result.note ?? ""}${observedText}`,
			);
			this.refresh(true);
			return {
				saved: result.saved,
				...(result.file ? { state_file: relative(this.cwd, result.file) } : {}),
				cookies: result.cookies,
				storage_origins: result.origins,
				refused: result.refused.slice(0, 10),
				...(observe
					? {
							observed_hosts: result.observed.slice(0, 60).map((o) => ({
								host: o.host,
								...(o.port !== undefined ? { port: o.port } : {}),
								count: o.count,
								...(o.requestsOnly ? { note: "the policy allows connecting; some requests (method or path) were outside its HTTP rules" } : {}),
							})),
							...(result.observed.length > 60 ? { observed_hosts_omitted: result.observed.length - 60 } : {}),
						}
					: {}),
				...(result.note ? { note: result.note } : {}),
				next: [
					result.saved ? "Workers see this login in get_assignment (user_logins). Mention it in the intents that need it." : "Nothing was saved. Ask the user how to continue.",
					...(observe && result.observed.length
						? [
								"observed_hosts were reachable for the login window only; workers are still refused there. If workers must reach some of them to use this login (the identity provider when the session is renewed, hosts serving the application's scripts or API), add them all in ONE request_policy_approval call now (allow net.connect with host and ports), so the user approves once. Leave out hosts that only serve analytics, ads or fonts.",
							]
						: []),
					...(!observe && result.refused.length
						? [
								canObserve
									? "Hosts were refused during the login. If it did not complete, call request_user_login again and tell the user in reason that choosing to let other hosts through shows every host the login needs in one pass; do not add hosts one refusal at a time."
									: "Hosts were refused during the login. If it did not complete, request the refused hosts it needs with request_policy_approval, then ask for the login again.",
							]
						: []),
				].join(" "),
			};
		} catch (error) {
			if (error instanceof ReviewError) throw error;
			throw new ReviewError(`the login browser failed: ${(error as Error).message}`);
		} finally {
			this.askOpen.delete(key);
			this.refresh(true);
		}
	}

	/** Warning for the approval dialog when HTTP inspection meets an organization proxy that it cannot use. */
	private inspectionProxyNote(): string | undefined {
		const up = resolveUpstream(process.env, this.config.upstreamProxy);
		if (!up.upstream || upstreamInspectionPatched()) return undefined;
		return `Warning: an organization proxy is configured (${up.description ?? "environment"}), and this installation's sandbox runtime cannot send inspected HTTPS through it. HTTPS targets that are only reachable through that proxy will fail with 502 while HTTP inspection is on. Fix: run "npm run patch-srt" in the pi-security package directory, then /reload.`;
	}

	/**
	 * Switch rules and advisories on or off from the control panel. This is the user's own decision,
	 * so it is stored as a new policy version without a dialog, and the planner is told.
	 */
	applyConstraintToggles(change: { rules: Record<string, boolean>; advisories: Record<string, boolean> }): { version?: number; error?: string } {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) return { error: "there is no live run" };
		const current = getPolicy(db, run.id);
		if (!current) return { error: "no policy has been approved yet" };
		const lines: string[] = [];
		const rules = current.policy.rules.map((r) => {
			const off = change.rules[r.id];
			if (off === undefined || off === !!r.disabled) return r;
			lines.push(`${off ? "switched off" : "switched on"}: ${ruleLine({ ...r, disabled: false })}`);
			const next = { ...r };
			if (off) next.disabled = true;
			else delete next.disabled;
			return next;
		});
		const offSet = new Set(current.policy.advisories_off);
		for (const a of current.policy.advisories) {
			const off = change.advisories[a];
			if (off === undefined || off === offSet.has(a)) continue;
			lines.push(`${off ? "switched off" : "switched on"}: advisory "${a}"`);
			if (off) offSet.add(a);
			else offSet.delete(a);
		}
		if (!lines.length) return {};
		const policy: Policy = { rules, advisories: current.policy.advisories, advisories_off: current.policy.advisories.filter((a) => offSet.has(a)) };
		const reason = `User change in the control panel: ${lines.join("; ")}`;
		const version = savePolicy(db, run.id, policy, reason, { method: "panel", at: nowIso(), digest: createHash("sha256").update(renderPolicy(policy)).digest("hex") });
		addEvent(db, run.id, "policy_changed_by_user", "user", `policy v${version}: ${lines.join("; ")}`);
		this.policyNotices.push(`The user changed the rules of engagement in the control panel (now policy v${version}): ${lines.join("; ")}. The change is already in force for you and every worker. Tell running workers with steer_intent if it matters to their work.`);
		this.queueWake(undefined);
		this.refresh(true);
		return { version };
	}

	/** Flag sandbox failures and workers that keep hitting the policy, so the planner sees them. */
	private checkRefusals(): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.plannerMode()) return;
		const fresh = listBlocks(db, run.id, { afterId: this.lastBlockId });
		if (fresh.length) this.lastBlockId = fresh[fresh.length - 1]!.id;
		for (const b of fresh) {
			if (b.action !== "sandbox" || !b.intent_id) continue;
			this.ctx?.ui.notify(`pi-security: the sandbox failed in the worker of ${labelOf(db, b.intent_id)}: ${b.reason}. Its commands are refused.`, "warning");
			this.queueWake(b.intent_id);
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
				this.queueWake(h.intent_id);
		}
	}

	/**
	 * Register the planner MCP server once per session and keep it. pi cannot unregister MCP tools
	 * (withdrawn tools turn "hidden" and reconnect asynchronously), so toggling the server per run made
	 * the next run's first request go out without the tools. Visibility is controlled per agent run in
	 * before_agent_start instead.
	 */
	private ensureMcpServer(): void {
		if (this.mcpRegistered) return;
		const launch = serverLaunch();
		this.pi.registerMcpServer(MCP_SERVER_NAME, {
			command: launch.command,
			args: launch.args,
			env: { PI_SECURITY_ROLE: "planner", PI_SECURITY_DB: this.dbPath, PI_SECURITY_CWD: this.cwd },
			cwd: this.cwd,
			exposure: "direct",
			description: "pi-security review record: planner and history tools for the live security review run",
		} as never);
		this.mcpRegistered = true;
	}

	/** Leave planner mode. The MCP server stays registered; the next agent run drops the tools. */
	private exitMode(): void {
		if (this.poller) clearInterval(this.poller);
		this.poller = undefined;
		this.wakes.clear();
		this.refresh(true);
		// A run chosen in the control panel stays in the footer: it is what /security-review continue reopens.
		if (this.chosenRunId === undefined) this.footerClear = setTimeout(() => this.ctx?.ui.setStatus(STATUS_KEY, undefined), 30_000);
	}

	/**
	 * The language the planner prompt names. With outputLanguage "auto" the scoping phase names none:
	 * the planner follows the user and declares the language in define_run.
	 */
	private plannerLanguage(phase: PlannerPhase): string | undefined {
		if (this.config.outputLanguage !== "auto") return this.config.outputLanguage;
		const run = this.run();
		return phase === "scoping" || !this.db || !run ? undefined : getRunLanguage(this.db, run.id)?.name;
	}

	/** The language read from the request at run start; while the planner names none, it still selects the Korean style rules. */
	private detectedLanguage(): string | undefined {
		const run = this.run();
		return this.db && run ? getRunLanguage(this.db, run.id)?.name : undefined;
	}

	/** One model call without tools, for texts pi-security needs outside the conversation. */
	private modelCall(ctx: Pick<ExtensionContext, "model" | "modelRegistry"> | undefined): CompleteFn | undefined {
		const model = ctx?.model;
		if (!ctx || !model) return undefined;
		return async (system, user) => {
			const reply = (await ctx.modelRegistry
				.streamSimple(model, { systemPrompt: system, messages: [{ role: "user", content: [{ type: "text", text: user }], timestamp: Date.now() }] } as never, {} as never)
				.result()) as { content?: Array<{ type: string; text?: string }>; stopReason?: string; errorMessage?: string };
			if (reply.stopReason === "error" || reply.stopReason === "aborted") throw new Error(reply.errorMessage || `model call ${reply.stopReason}`);
			return (reply.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
		};
	}

	/**
	 * A run in a language other than Korean or English: have the reports' fixed texts translated now, in
	 * the background, so they are there when the run ends (docs/DESIGN.md §25.4).
	 */
	private async prepareLabels(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run) return;
		const language = getRunLanguage(db, run.id)?.name;
		if (builtInLabels(language) || this.labelJobs.has(language!)) return;
		this.labelJobs.add(language!);
		try {
			const result = await ensureLabels(db, language, this.modelCall(this.ctx));
			if (result.status === "failed") this.ctx?.ui.notify(`pi-security: the report headings could not be translated into ${language} (${result.error}); they will be in English. /security-review report tries again.`, "warning");
		} catch {
			// the reports fall back to the English texts
		} finally {
			this.labelJobs.delete(language!);
		}
	}

	private plannerReady(): boolean {
		return plannerToolsReady(this.pi.getAllTools() as never, PLANNER_TOOL_NAMES);
	}

	private async waitForPlannerTools(timeoutMs: number): Promise<boolean> {
		const deadline = Date.now() + timeoutMs;
		while (Date.now() < deadline) {
			if (this.plannerReady()) return true;
			await new Promise((r) => setTimeout(r, 50));
		}
		return this.plannerReady();
	}

	/** Whether workers can use the browser on this machine (docs/DESIGN.md §26.6), for the planner prompt. */
	private browserState(): BrowserState {
		const a = this.browserReady();
		return a.ok ? { available: true } : { available: false, reason: a.reason };
	}

	/** Planner section and tool selection for one agent run (see before_agent_start). */
	private applyPromptState(opts: { sections: Record<string, string | undefined>; selectedTools: string[] }, planner: boolean): void {
		const phase = planner ? this.plannerPhase() : undefined;
		this.promptPhase = phase;
		if (phase)
			opts.sections[PLANNER_SECTION_KEY] = plannerPrompt(this.plannerLanguage(phase), phase, this.config.maxWorkers, this.browserState(), !!this.webTools?.tools.length, this.detectedLanguage(), this.idaState());
		else if (opts.sections[PLANNER_SECTION_KEY] !== undefined) delete opts.sections[PLANNER_SECTION_KEY];
		const ownTools = [...PLANNER_TOOL_NAMES, ...CONTROL_TOOLS];
		// request_user_login only while the policy allows the browser.
		const db = this.db;
		const run = this.run();
		const browser = !!db && !!run && browserAllowed(getPolicy(db, run.id)?.policy);
		const activeTools = browser ? ownTools : ownTools.filter((t) => !BROWSER_CONTROL_TOOLS.includes(t));
		const { selected, removed } = selectTools({
			selected: opts.selectedTools,
			planner,
			tools: this.pi.getAllTools() as never,
			ownTools,
			phaseTools: phase === "scoping" || phase === "continuing" ? SCOPING_TOOLS : activeTools,
			ownPrefix: MCP_TOOL_PREFIX,
			extraPlannerTools: [ASK_TOOL],
			// IDA tools of other extensions or MCP servers are taken away while the run is live (docs/DESIGN.md §34.7).
			plannerDenied: ["edit", "write", ...this.pi.getAllTools().map((t) => t.name).filter(isForeignIdaTool)],
			removed: this.removedTools,
		});
		opts.selectedTools = selected;
		this.removedTools = removed;
		this.declaredTools = planner ? new Set(selected) : undefined;
	}

	/** The live run's planner phase: scoping until define_run records the confirmed scope. */
	private plannerPhase(): PlannerPhase {
		const run = this.run();
		if (run?.status !== "scoping") return "active";
		// A reopened run that was scoped before only adds to its scope and goals (docs/DESIGN.md §32).
		return run.scope_confirmed_at && this.db && pendingContinuation(this.db, run.id) ? "continuing" : "scoping";
	}

	/**
	 * define_run activated the run. The execution instructions and tools replace the scoping ones
	 * together when the next agent run starts (prompt sections change only at that point; tools
	 * added in the middle of a run were called with wrong names in end-to-end runs).
	 */
	private startPhaseSwitch(): void {
		this.phaseSwitch = true;
	}

	/**
	 * After the agent run that called define_run: start the first execution-phase run, unless the
	 * planner already dispatched intents (the next wake then starts it).
	 */
	private finishPhaseSwitch(): void {
		this.phaseSwitch = false;
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.plannerMode() || this.finishing || run.status !== "active") return;
		// In a reopened run only the intents since the user confirmed what it adds count (docs/DESIGN.md §32).
		const since = listContinuations(db, run.id).at(-1)?.confirmed_at ?? "";
		if (listIntents(db, run.id).some((i) => i.state !== "open" && i.created_at >= since)) return;
		this.pi.sendMessage({ customType: PHASE_TYPE, content: activeMessage(run.id, !!since), display: true, details: { runId: run.id } }, { triggerTurn: true, deliverAs: "followUp" });
	}

	/** Every worker run id known for the current run, including runs replaced by resume_intent. */
	private workerRunIds(): Set<string> {
		return new Set(this.runToIntent.keys());
	}

	// ── command ───────────────────────────────────────────────────

	private async onCommand(args: string, ctx: ExtensionCommandContext): Promise<void> {
		this.ctx = ctx;
		const text = args.trim();
		if (!text) {
			ctx.ui.notify("Usage: /security-review <request> | pause | resume [message] | continue <message> | stop | report | runs | web [open | stop]", "info");
			return;
		}
		try {
			if (text === "stop") return await this.stopRun(ctx);
			if (text === "pause") return await this.pauseRun(ctx);
			if (text === "resume" || text.startsWith("resume ")) return await this.resumeRun(ctx, text.slice("resume".length).trim());
			if (text === "continue" || text.startsWith("continue ")) return await this.continueEndedRun(ctx, text.slice("continue".length).trim());
			if (text === "report") return await this.writeConsolidatedReport(ctx);
			if (text === "runs") return await this.togglePanel(ctx, "Runs");
			if (text === "web" || text === "web open") return await this.openWeb(text === "web" ? "command" : "open");
			if (text === "web stop") {
				ctx.ui.notify((await stopWeb("stopped with /security-review web stop")) ? "pi-security: the web UI stopped." : "pi-security: the web UI is not running in this session.", "info");
				return;
			}
			await this.startRun(text, ctx);
		} catch (error) {
			ctx.ui.notify(`pi-security: ${(error as Error).message}`, "error");
		}
	}

	/** /security-review report: consolidate the findings of all completed runs into ./security-review.md (docs/DESIGN.md §17). */
	private async writeConsolidatedReport(ctx: ExtensionCommandContext): Promise<void> {
		if (!this.db && !existsSync(this.dbPath)) {
			ctx.ui.notify("pi-security: there is no review record in this directory yet.", "info");
			return;
		}
		const db = this.ensureDb();
		const input = collectReport(db);
		if (!input) {
			ctx.ui.notify("pi-security: no review run has completed in this directory, so there is nothing to report.", "info");
			return;
		}
		const target = join(this.cwd, CONSOLIDATED_REPORT_FILE);
		if (existsSync(target)) {
			const first = readFileSync(target, "utf8").split("\n", 1)[0] ?? "";
			if (!first.startsWith(REPORT_MARKER)) {
				if (!ctx.hasUI) throw new Error(`${CONSOLIDATED_REPORT_FILE} exists and was not written by pi-security; move it away first`);
				const answer = await this.ask(ctx, {
					title: "pi-security: overwrite security-review.md?",
					body: `${target} exists and was not written by pi-security.`,
					question: "Overwrite it with the consolidated report?",
					choices: YES_NO,
					initial: 1,
					cancel: 1,
				});
				if (answer.choice !== 0) return;
			}
		}
		let model = ctx.model;
		let modelName = model ? `${model.provider}/${model.id}` : undefined;
		if (this.config.reportModel) {
			const [provider, ...rest] = this.config.reportModel.split("/");
			const found = ctx.modelRegistry.find(provider!, rest.join("/"));
			if (found) {
				model = found;
				modelName = this.config.reportModel;
			} else ctx.ui.notify(`pi-security: reportModel ${this.config.reportModel} was not found; using ${modelName ?? "no model"}.`, "warning");
		}
		// The level is set explicitly: without one, adapters apply their own default (high effort for current Claude models).
		const thinking = model ? clampReportThinking(model as never, this.config.reportThinking) : undefined;
		const complete: Complete | undefined = model
			? async (system, user) => {
					const reply = await ctx.modelRegistry
						.streamSimple(
							model!,
							{ systemPrompt: system, messages: [{ role: "user", content: [{ type: "text", text: user }], timestamp: Date.now() }] } as never,
							(thinking && thinking !== "off" ? { reasoning: thinking } : {}) as never,
						)
						.result();
					const r = reply as { content?: Array<{ type: string; text?: string }>; stopReason?: string; errorMessage?: string };
					if (r.stopReason === "error" || r.stopReason === "aborted") throw new Error(r.errorMessage || `model call ${r.stopReason}`);
					// A reply cut off at the output limit is split into smaller requests instead of being retried as is.
					if (r.stopReason === "length") throw new TruncatedReplyError();
					return (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
				}
			: undefined;
		ctx.ui.notify(
			`pi-security: writing ${CONSOLIDATED_REPORT_FILE} from ${input.findings.length} finding(s) of ${input.runs.length} completed run(s)${modelName ? ` with ${modelName} (thinking ${thinking}${thinking !== this.config.reportThinking ? `; reportThinking ${this.config.reportThinking} is not available for this model` : ""})` : " without a model (recorded text only)"}...`,
			"info",
		);
		// Fixed texts of a language that is not built in: translated once and stored (docs/DESIGN.md §25.4).
		if (!builtInLabels(input.languageName)) {
			const translated = await ensureLabels(db, input.languageName, complete ? (system, user) => complete(system, user) : undefined);
			if (translated.status === "failed") ctx.ui.notify(`pi-security: the report headings could not be translated into ${input.languageName} (${translated.error}); they are in English.`, "warning");
			const labels = labelPack(db, input.languageName);
			if (labels) input.labels = labels;
		}
		const started = Date.now();
		const result = await consolidate(input, complete, { onProgress: (m) => ctx.ui.setStatus?.("pi-security-report", `◆ report: ${m}`) });
		ctx.ui.setStatus?.("pi-security-report", undefined);
		writeFileSync(target, renderConsolidatedReport(input, result, { cwd: this.cwd, version: SERVER_VERSION, ...(modelName ? { model: modelName, thinking } : {}) }));
		// Every model reply with the problems found in it, for diagnosing fallbacks (the directory is git-ignored).
		const debugFile = join(this.baseDir, REPORT_DEBUG_FILE);
		try {
			writeFileSync(
				debugFile,
				JSON.stringify({ written: new Date().toISOString(), model: modelName ?? null, thinking: thinking ?? null, language: result.language, notes: result.notes, calls: result.transcript }, null, 1),
			);
		} catch {
			// diagnostics only
		}
		const fallbacks = result.entries.filter((e) => e.fallback).length;
		const firstNote = result.notes[0] ? ` First problem: ${result.notes[0].length > 240 ? `${result.notes[0].slice(0, 240)}…` : result.notes[0]}. Details: ${relative(this.cwd, debugFile)}.` : "";
		ctx.ui.notify(
			`pi-security: wrote ${target} (${result.entries.length} entries from ${input.findings.length} findings, ${result.language === "ko" ? "Korean" : "English"}, ${Math.round((Date.now() - started) / 1000)} s${fallbacks || result.groupingFallback || result.summaryFallback ? `; recorded text used for ${fallbacks} entr${fallbacks === 1 ? "y" : "ies"}${result.groupingFallback ? ", grouping" : ""}${result.summaryFallback ? ", summary" : ""}` : ""}).${fallbacks || result.groupingFallback || result.summaryFallback ? firstNote : ""}`,
			fallbacks || result.groupingFallback || result.summaryFallback ? "warning" : "info",
		);
	}

	/** What a run needs before the planner starts: the user, pi-subagents, the worker agent, and ask_user_question. */
	private async checkPrerequisites(ctx: ExtensionCommandContext): Promise<void> {
		if (!ctx.hasUI) throw new Error("/security-review needs an interactive session (scope confirmation requires the user)");
		if (!(await this.subagents.available())) throw new Error("pi-subagents is not available. Install it with: pi install npm:pi-subagents");
		if (!this.agentRegistration) this.registerWorkerAgent();
		if (!this.agentRegistration) throw new Error(`cannot register the security-worker agent: ${this.agentError}`);
		if (!this.pi.getAllTools().some((t) => t.name === ASK_TOOL))
			throw new Error("ask_user_question is not available. Install it with: pi install npm:@juicesharp/rpiv-ask-user-question");
	}

	/**
	 * The run the control panel shows and /security-review continue reopens unless another one was chosen
	 * in the Runs tab: this session's run, else the live run, else the run that ended last.
	 */
	private defaultRunId(): number | undefined {
		if (this.runId) return this.runId;
		if (!this.db) return undefined;
		return (getLiveRun(this.db) ?? latestEndedRun(this.db))?.id;
	}

	/** The run chosen in the control panel's Runs tab, kept while pi runs; undefined for the default. */
	private chooseRun(runId: number | undefined): void {
		if (runId === this.chosenRunId) return;
		this.chosenRunId = runId;
		// The footer shows the run /security-review continue would reopen (docs/DESIGN.md §32).
		if (this.footerClear) clearTimeout(this.footerClear);
		this.footerClear = undefined;
		this.refresh(true);
	}

	/**
	 * /security-review continue [message]: reopen the ended run chosen in the control panel (by default the
	 * latest), with the user's instruction (docs/DESIGN.md §32). Live and paused runs are resume's.
	 */
	private async continueEndedRun(ctx: ExtensionCommandContext, message: string): Promise<void> {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (live)
			throw new Error(
				`run #${live.id} is ${isPaused(live) ? "paused" : live.status}${live.pi_session_id !== this.sessionId ? " in another session" : ""}. /security-review continue reopens a run that has ended; use /security-review ${isPaused(live) || live.pi_session_id !== this.sessionId ? "resume" : "pause"} or stop for run #${live.id}.`,
			);
		const chosen = this.chosenRunId !== undefined ? getRun(db, this.chosenRunId) : undefined;
		const targetId = chosen?.id ?? this.defaultRunId();
		const target = targetId !== undefined ? getRun(db, targetId) : undefined;
		if (!target) throw new Error("there is no run to continue. Start one with /security-review <request>.");
		if (target.status === "completed" && !message)
			throw new Error(`run #${target.id} is completed: say what to do next, as in /security-review continue <message>.`);
		await this.checkPrerequisites(ctx);
		const { status } = continueRun(db, target.id, { message, sessionId: this.sessionId });
		const run = getRun(db, target.id)!;
		await this.enterMode(run);
		await ctx.waitForIdle();
		ctx.ui.notify(
			`pi-security: run #${run.id} (${target.status}) continued in this session.${
				status === "scoping" && target.scope_confirmed_at
					? " The planner drafts what your message adds and asks you to confirm it; /security-review stop before then leaves the run as it was."
					: ""
			}`,
			"info",
		);
		const content = this.numberingNote(run.id) + continueMessage({ runId: run.id, previous: target.status, withMessage: !!message, scoped: !!target.scope_confirmed_at, overview: renderOverviewText(db, run.id) });
		this.lastWakeCursor = maxEventId(db, run.id);
		this.rememberOverview(run.id);
		this.pi.sendMessage({ customType: CONTINUE_TYPE, content, display: true, details: { runId: run.id } }, { triggerTurn: !message, deliverAs: "followUp" });
		if (message) this.pi.sendUserMessage(message, { deliverAs: "followUp" });
	}

	private async startRun(request: string, ctx: ExtensionCommandContext): Promise<void> {
		await this.checkPrerequisites(ctx);
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (live) {
			throw new Error(
				isPaused(live)
					? `run #${live.id} is paused. Use /security-review resume to continue it, or /security-review stop to end it first.`
					: live.pi_session_id === this.sessionId
					? `run #${live.id} is still ${live.status}. Use /security-review stop first.`
					: `run #${live.id} is ${live.status} in another session. Use /security-review resume or stop.`,
			);
		}
		this.ensureMcpServer();
		if (!(await this.waitForPlannerTools(PLANNER_TOOLS_TIMEOUT_MS)))
			throw new Error(`the pi-security planner tools did not become available within ${PLANNER_TOOLS_TIMEOUT_MS / 1000} s. Check the "${MCP_SERVER_NAME}" server with /mcp.`);
		// Rules of engagement are enforced by the sandbox; without it the user decides explicitly, either
		// here or beforehand with "sandbox": false in pi-security.json (docs/DESIGN.md §15.5).
		const turnedOff = !this.config.sandbox;
		let failure: string | undefined;
		if (turnedOff) {
			failure = SANDBOX_SETTING_OFF;
			const up = resolveUpstream(process.env, this.config.upstreamProxy);
			this.upstream = up.upstream;
			this.upstreamDescription = up.description;
		} else {
			failure = await this.ensureSandbox();
			if (!failure) failure = await this.sandbox!.selfTest();
		}
		if (failure && !turnedOff) {
			const answer = await this.ask(ctx, {
				title: "pi-security: sandbox unavailable",
				body: sandboxWarning(failure),
				question: "Continue this run without the sandbox?",
				choices: YES_NO,
				initial: 1,
				cancel: 1,
			});
			if (answer.choice !== 0) throw new Error(`run not started: the sandbox is unavailable (${failure}). ${sandboxHelp(failure)}`);
		}
		this.sandboxFailure = undefined;
		// The run's language (docs/DESIGN.md §25): the setting, or with "auto" what the request is written in until define_run names it.
		const fixed = this.config.outputLanguage !== "auto";
		const run = createRun(db, { request, sessionId: this.sessionId, language: { name: fixed ? this.config.outputLanguage : detectLanguageName(request), fixed } });
		this.chosenRunId = undefined;
		setEnforcement(db, run.id, {
			sandbox: failure ? "disabled" : "enforced",
			...(failure ? { reason: failure } : {}),
			...(this.upstreamDescription ? { upstream: this.upstreamDescription } : {}),
		});
		mkdirSync(join(this.runDir(run.id), "intents"), { recursive: true });
		if (turnedOff)
			ctx.ui.notify(
				`pi-security: run #${run.id} runs WITHOUT the sandbox ("sandbox": false in pi-security.json). Bash commands of the planner and workers are not restricted by the approved policy; its rules reach them only as instructions to the model.`,
				"warning",
			);
		await this.enterMode(run);
		await ctx.waitForIdle();
		const kickoff = kickoffMessage(request, run.id, this.cwd);
		// The kickoff prompt is not something the user said; the request is shown from the run itself.
		this.activity.ignoreUserText(kickoff);
		this.pi.sendUserMessage(kickoff);
	}

	private async stopRun(ctx: ExtensionCommandContext): Promise<void> {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (!live) throw new Error("there is no live run to stop");
		const pending = live.status === "scoping" && live.scope_confirmed_at ? pendingContinuation(db, live.id) : undefined;
		if (pending) return await this.cancelContinuing(ctx, live.id, pending.previous_status);
		const keep = "Stop and keep the run (partial report)";
		const discard = "Stop and delete the run";
		const options = [keep, discard, "Cancel (keep running)"];
		const choice = options[(await this.ask(ctx, { title: `Stop security review run #${live.id}?`, body: "", choices: options, vertical: true, cancel: 2 })).choice ?? 2];
		if (choice !== keep && choice !== discard) return;
		if (choice === discard) {
			const answer = await this.ask(ctx, { title: `Delete run #${live.id}?`, body: this.deletionMessage(live.id), question: "Delete this run?", choices: YES_NO, initial: 1, cancel: 1 });
			if (answer.choice !== 0) return;
		}
		if (this.runId !== live.id) {
			this.runId = live.id;
		}
		// Stop means now: no further wake starts a turn, and the planner's turn in progress is aborted
		// instead of being left to finish. finishRun stops every worker at once.
		this.finishing = true;
		this.wakes.clear();
		if (!ctx.isIdle()) ctx.abort();
		if (choice === keep) {
			await this.finishRun("aborted", "stopped by user", false);
			return;
		}
		await this.finishRun("aborted", "stopped and deleted by user", false, { discard: true });
		ctx.ui.notify(this.removeRun(live.id), "info");
	}

	/**
	 * Stop a reopened run before the user confirmed what the instruction adds: it goes back to how it
	 * ended, report included (docs/DESIGN.md §32).
	 */
	private async cancelContinuing(ctx: ExtensionCommandContext, runId: number, previous: string): Promise<void> {
		const back = `Cancel the continuation (run #${runId} stays ${previous})`;
		const options = [back, "Keep going"];
		const choice = options[(await this.ask(ctx, { title: `Stop security review run #${runId}?`, body: "", choices: options, vertical: true, cancel: 1 })).choice ?? 1];
		if (choice !== back) return;
		this.runId = runId;
		this.finishing = true;
		this.wakes.clear();
		if (!ctx.isIdle()) ctx.abort();
		cancelContinuation(this.db!, runId);
		this.exitMode();
		ctx.ui.notify(`pi-security: run #${runId} is ${previous} again, as it was before /security-review continue. Its report is unchanged.`, "info");
	}

	/**
	 * Ask the user a question in pi-security's own dialog: the body scrolls and the choices stay on screen
	 * (docs/DESIGN.md §21). Without a terminal UI it falls back to pi's confirm, select, and input.
	 */
	/** pi's theme with the window frame in the color of the current thinking level, like pi's input box (docs/DESIGN.md §24.2). */
	private windowTheme(theme: unknown): never {
		return withThinkingFrame(theme as never, () => this.pi.getThinkingLevel()) as never;
	}

	private async ask(ctx: any, spec: DialogSpec): Promise<DialogResult> {
		if (ctx.mode === "tui" && typeof ctx.ui.custom === "function") {
			const result = await ctx.ui.custom(
				(tui: never, theme: never, _kb: unknown, done: (r: DialogResult) => void) => new SecurityDialog(tui, this.windowTheme(theme), spec, done),
				{
					overlay: true,
					overlayOptions: { anchor: "center", width: "80%", minWidth: 60, maxHeight: "90%", margin: 1 } as never,
					blocked: { kind: "permission", message: spec.title },
				} as never,
			);
			if (result && typeof result === "object") return result as DialogResult;
		}
		const text = [spec.body, spec.question].filter(Boolean).join("\n\n");
		let choice: number | undefined;
		if (spec.choices === YES_NO) choice = (await ctx.ui.confirm(spec.title, text)) ? 0 : 1;
		else {
			const picked = await ctx.ui.select(text ? `${spec.title}\n${text}` : spec.title, spec.choices);
			choice = picked === undefined ? spec.cancel : spec.choices.indexOf(picked);
		}
		const feedback = spec.feedback && spec.feedback.choice === choice ? ((await ctx.ui.input?.(spec.feedback.prompt, "")) ?? "").trim() : undefined;
		return { choice, ...(feedback !== undefined ? { feedback } : {}) };
	}

	/** Body of the delete confirmation: what goes and what stays (docs/DESIGN.md §19.3). */
	deletionMessage(runId: number): string {
		const p = this.db ? deletionPreview(this.db, runId) : undefined;
		if (!p) return `Run #${runId} no longer exists.`;
		return [
			`Removes ${p.findings} finding(s), ${p.facts} fact(s), ${p.intents} intent(s), ${p.components} component(s) only this run used, its report and artifacts (${relative(this.cwd, this.runDir(runId))}/), and its worker sessions.`,
			...(p.laterIntents
				? [`${p.laterIntents} intent(s) of later runs started from this run's records; they lose that link, and their own facts and findings stay.`]
				: []),
			"This cannot be undone. Your planner conversation in the pi session is not changed.",
		].join("\n");
	}

	/**
	 * Delete a run from the DB and the file system. Refuses the live run of this session (stop it first).
	 * Used by the panel after its own yes/no prompt; returns the message to show.
	 */
	deleteRunFromPanel(runId: number): { message?: string; error?: string } {
		const db = this.db;
		if (!db) return { error: "no review database" };
		const run = getRun(db, runId);
		if (!run) return { error: `run #${runId} no longer exists` };
		if (isLive(run) && this.runId === runId && this.plannerMode()) return { error: `run #${runId} is running in this session; use /security-review stop and choose delete` };
		try {
			return { message: this.removeRun(runId) };
		} catch (error) {
			return { error: (error as Error).message };
		}
	}

	/** What pi-security keeps for IDA in this directory (docs/DESIGN.md §34.4), for the Runs tab. */
	idaStoreLine(): string | undefined {
		const s = storeSummary(this.idaRoot);
		return s ? `${s.binaries} binar${s.binaries === 1 ? "y" : "ies"} with their IDA databases, ${formatBytes(s.bytes)} in ${relative(this.cwd, this.idaRoot)}/ (shared by all runs)` : undefined;
	}

	/**
	 * Delete pi-security's IDA directory: the copies, their databases with every name and comment workers
	 * added, ida-mcp's logs of the Python calls, and the server's environment. Refused while IDA runs.
	 */
	removeIdaStore(): { message?: string; error?: string } {
		const run = this.run();
		if (this.db && run && isLive(run) && intentCounts(this.db, run.id).running > 0 && idaAllowed(getPolicy(this.db, run.id)?.policy))
			return { error: `run #${run.id} has workers that may use IDA; delete it after they finish or the run is paused` };
		const running = ownedIda(this.idaRoot);
		if (running.length) return { error: `IDA is still running for pi-security (process ${running.map((p) => p.pid).join(", ")}); try again in a minute` };
		try {
			removeStore(this.idaRoot);
			return { message: `pi-security: deleted ${relative(this.cwd, this.idaRoot)}/ (analysis copies, IDA databases, ida-mcp logs).` };
		} catch (error) {
			return { error: (error as Error).message };
		}
	}

	private removeRun(runId: number): string {
		const db = this.ensureDb();
		const deleted = deleteRun(db, runId);
		const files = removePaths([this.runDir(runId), ...workerPaths(deleted.workers)]);
		if (this.runId === runId) {
			this.runId = undefined;
			if (this.footerClear) clearTimeout(this.footerClear);
			this.footerClear = undefined;
			this.ctx?.ui.setStatus(STATUS_KEY, undefined);
		}
		const stale = deleted.status === "completed" && existsSync(join(this.cwd, CONSOLIDATED_REPORT_FILE));
		return [
			`pi-security: run #${runId} deleted (${deleted.findings} finding(s), ${deleted.facts} fact(s)).`,
			files.failed.length ? ` Could not remove: ${files.failed.join("; ")}.` : "",
			stale ? ` ${CONSOLIDATED_REPORT_FILE} still includes it; run /security-review report to rebuild it.` : "",
		].join("");
	}

	// ── pause and resume (docs/DESIGN.md §31) ─────────────────────

	/**
	 * /security-review pause: the planner's turn ends and every worker stops, keeping its session; their
	 * intents wait (held) for resume. Nothing is lost and nothing runs until then.
	 */
	private async pauseRun(ctx: ExtensionCommandContext): Promise<void> {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (!live) throw new Error("there is no live run to pause");
		if (isPaused(live)) {
			ctx.ui.notify(`pi-security: run #${live.id} is already paused. /security-review resume [message] continues it.`, "info");
			return;
		}
		if (live.pi_session_id !== this.sessionId || this.runId !== live.id || !this.plannerMode())
			throw new Error(`run #${live.id} runs in another pi session; pause it there, or /security-review resume here first`);
		const { running, kept } = await this.pauseLive(live.id, "user", "by the user", false);
		ctx.ui.notify(`pi-security: run #${live.id} paused.${this.stoppedWords(running, kept)} /security-review resume [message] continues it.`, "info");
	}

	/** " 2 workers stopped, their sessions are kept." for a pause's notice; "" when no worker ran. */
	private stoppedWords(running: number, kept: number): string {
		if (!running) return "";
		const sessions = kept < running ? ` (${kept} keep${kept === 1 ? "s its" : " their"} session)` : running === 1 ? ", its session is kept" : ", their sessions are kept";
		return ` ${plural(running, "worker")} stopped${sessions}.`;
	}

	/**
	 * Pause the live run of this session: the record first, then the planner's turn and every worker.
	 * `keepWakes`: what the planner had not been told yet is kept for after resume (a pause the user
	 * did not ask for); a pause by the user drops it, as the user's message leads the next turn.
	 */
	private async pauseLive(runId: number, actor: string, reason: string, keepWakes: boolean): Promise<{ running: number; kept: number }> {
		const db = this.ensureDb();
		this.pausing = true;
		try {
			if (this.wakeTimer) clearTimeout(this.wakeTimer);
			this.wakeTimer = undefined;
			if (keepWakes && this.wakes.pending) {
				const taken = this.wakes.take();
				this.pausedWakes = { ids: [...(this.pausedWakes?.ids ?? []), ...taken.ids], started: [...(this.pausedWakes?.started ?? []), ...taken.started] };
			}
			this.wakes.clear();
			// The record first: a worker that ends while it is being paused is then read as paused, not failed.
			setRunPaused(db, runId, actor, reason);
			const ctx = this.ctx;
			if (ctx && !ctx.isIdle()) ctx.abort();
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
			this.refresh(true);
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
	private async pauseForFailure(reason: string): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || isPaused(run) || this.finishing || this.pausing || run.pi_session_id !== this.sessionId) return;
		try {
			const { running, kept } = await this.pauseLive(run.id, "system", reason, true);
			this.ctx?.ui.notify(`pi-security: run #${run.id} paused: ${reason}.${this.stoppedWords(running, kept)} /security-review resume [message] continues it when the cause is gone.`, "warning");
		} catch (error) {
			this.ctx?.ui.notify(`pi-security: run #${run.id} could not be paused after a model API failure: ${error instanceof Error ? error.message : String(error)}`, "error");
		}
	}

	/**
	 * Workers stopped outside pi-security (pi-subagents' stop) leave their intents held; once none runs
	 * and the planner is not in a turn, the run is paused like /security-review pause (docs/DESIGN.md §31).
	 */
	private pauseIfStranded(): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || isPaused(run) || this.finishing || this.pausing || this.plannerBusy) return;
		if (intentCounts(db, run.id).running > 0) return;
		if (!heldIntents(db, run.id).some((i) => !i.body.hold?.released)) return;
		if (this.wakeTimer) clearTimeout(this.wakeTimer);
		this.wakeTimer = undefined;
		this.wakes.clear();
		setRunPaused(db, run.id, "user", "its workers were stopped");
		this.refresh(true);
		this.ctx?.ui.notify(`pi-security: run #${run.id} paused: its workers were stopped. /security-review resume [message] continues it.`, "info");
	}

	/**
	 * /security-review resume [message]: continue the live run in this session. A paused run, or one whose
	 * workers were stopped from outside, continues where it stopped: each held intent goes on in its
	 * worker's session when it can be revived, or with a new worker that reads what was recorded.
	 */
	private async resumeRun(ctx: ExtensionCommandContext, message = ""): Promise<void> {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (!live) throw new Error("there is no paused or live run to resume. /security-review continue <message> reopens a run that has ended.");
		if (live.pi_session_id !== this.sessionId) {
			setRunSession(db, live.id, this.sessionId);
			this.adopted = true;
		}
		const wasPaused = isPaused(live);
		let held: NodeRow[];
		this.resuming = true;
		try {
			if (wasPaused) setRunResumed(db, live.id, "user", message ? "by the user, with a message" : "by the user");
			await this.enterMode(getRun(db, live.id)!);
			await this.reconcileWorkers();
			// Workers stopped before pause existed: their intents failed only because of the stop.
			if (!wasPaused && intentCounts(db, live.id).running === 0) {
				const stranded = strandedIntents(db, live.id);
				for (const i of stranded) holdIntent(db, i.id, "restart", "its worker was stopped");
				if (stranded.length) addEvent(db, live.id, "run_status", "user", "run resumed: by the user; its stopped workers continue");
			}
			held = releaseHeld(db, live.id);
			// What the planner had not been told when a model API failure paused the run: told with its next wake.
			if (this.pausedWakes) {
				for (const id of this.pausedWakes.ids) this.wakes.add(id);
				this.wakes.add(undefined, this.pausedWakes.started);
				this.pausedWakes = undefined;
			}
		} finally {
			this.resuming = false;
		}
		await ctx.waitForIdle();
		await this.pump();
		this.refresh(true);
		ctx.ui.notify(`pi-security: run #${live.id} resumed in this session.${held.length ? ` ${plural(held.length, "intent")} continue${held.length === 1 ? "s" : ""}.` : ""}`, "info");
		if (!wasPaused && !held.length) {
			// A run taken over from another session: the planner reads the current state.
			this.sendWake(true);
			if (message) this.pi.sendUserMessage(message, { deliverAs: "followUp" });
			return;
		}
		const note = this.resumeNote(live.id, held.map((h) => h.id), !!message);
		this.lastWakeCursor = maxEventId(db, live.id);
		this.rememberOverview(live.id);
		this.pi.sendMessage({ customType: RESUME_TYPE, content: note, display: true, details: { runId: live.id } }, { triggerTurn: !message, deliverAs: "followUp" });
		if (message) this.pi.sendUserMessage(message, { deliverAs: "followUp" });
	}

	/** What the planner reads first after a pause: which intents continue and how. */
	private resumeNote(runId: number, heldIds: number[], withMessage: boolean): string {
		const db = this.db!;
		const continuing = heldIds.map((id) => {
			const n = getNodeRow(db, id)!;
			const last = (n.body.resumes as Array<{ message?: string }> | undefined)?.at(-1)?.message ?? "";
			const how = n.state !== "running" ? ("waiting" as const) : /^continued/.test(last) ? ("session" as const) : ("restart" as const);
			return { id: n.seq, title: n.title, how };
		});
		return this.numberingNote(runId) + resumeMessage({ runId, continuing, withMessage, overview: renderOverviewText(db, runId) });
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
		this.refresh(true);
		return {
			started,
			queued_waiting: listIntents(this.db, run.id, ["queued"]).map((i) => i.id),
			newly_queued: queued,
			skipped,
			running: counts.running,
			capacity: this.config.maxWorkers,
			next: "End your turn now. A pi-security wake message will start your next turn when workers finish.",
		};
	}

	/** Usually numbers guessed before add_intents returned: name the intents that can be dispatched. */
	private openIntentsNote(runId: number): string {
		const open = listIntents(this.db!, runId, ["open"]).map((i) => nodeLabel(i));
		return `Open intents: ${open.join(", ") || "none"}. Use the numbers add_intents returned, after it has returned.`;
	}

	/** dispatch_intents' result with intent numbers instead of internal ids. */
	private shownDispatch(r: Record<string, unknown>): Record<string, unknown> {
		const db = this.db!;
		const nums = (v: unknown) => seqsOf(db, v as number[]);
		return {
			...r,
			started: nums(r.started),
			queued_waiting: nums(r.queued_waiting),
			newly_queued: nums(r.newly_queued),
			skipped: Object.fromEntries(Object.entries((r.skipped ?? {}) as Record<string, string>).map(([k, v]) => [String(seqOf(db, Number(k)) ?? k), v])),
		};
	}

	private pump(): Promise<number[]> {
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
		const binding: WorkerBinding = {
			runId: run.id,
			intentId: intent.id,
			db: this.dbPath,
			cwd: this.cwd,
			artifactDir,
			bashTimeoutSeconds: this.config.workerBashTimeoutSeconds,
			sandbox: getEnforcement(db, run.id)?.sandbox === "disabled" ? "disabled" : "enforced",
			...(this.upstream ? { upstreamProxy: this.upstream } : {}),
			...(chooseBwrapPath(this.config.sandboxBwrapPath) ? { bwrapPath: chooseBwrapPath(this.config.sandboxBwrapPath) } : {}),
			...(this.config.targetCaCerts.length ? { targetCaCerts: this.config.targetCaCerts } : {}),
			activity: this.config.activityLog,
		};
		// The browser agent while the policy allows the browser and it is installed (docs/DESIGN.md §26.6).
		const browser = browserAllowed(getPolicy(db, run.id)?.policy) && this.browserReady().ok;
		if (this.webTools?.tools.length) binding.web = this.webTools.tools;
		if (browser) binding.browser = { commandTimeoutSeconds: this.config.browserCommandTimeoutSeconds, idleTimeoutSeconds: this.config.browserIdleTimeoutSeconds };
		// IDA agents while the policy allows IDA and it is installed (docs/DESIGN.md §34.5).
		const idaState = idaAllowed(getPolicy(db, run.id)?.policy) ? this.idaReady() : undefined;
		const ida = !!idaState?.ok && this.idaAgentRegistrations.has(workerAgentName({ browser, ida: true }));
		if (ida && idaState?.ok)
			binding.ida = { server: idaState.server, uv: idaState.uv, ...(idaState.uvx ? { uvx: idaState.uvx } : {}), root: this.idaRoot, executeTimeoutSeconds: this.config.idaExecuteTimeoutSeconds };
		// An intent held by a pause (docs/DESIGN.md §31): its interrupted worker's session is revived when it
		// can be; otherwise a new worker takes it over.
		const hold = intent.body.hold as { mode?: string; run_id?: string | null; failure?: unknown } | undefined;
		if (hold?.mode === "session" && hold.run_id) {
			const why = hold.failure ? "The review run was paused because the model API failed, and the user has resumed it" : "The user paused the review run and has resumed it";
			const revived = await this.subagents.resume(
				hold.run_id,
				`[pi-security] ${why}. Continue ${nodeLabel(intent)} where you stopped: finish what you were doing, record what you learn, and end with complete_intent.`,
			);
			if (revived.ok) {
				this.runToIntent.set(revived.runId, intent.id);
				continueHeldIntent(db, intent.id, { runId: revived.runId, asyncDir: revived.asyncDir }, "session");
				return true;
			}
		}
		const task = workerTask({ runId: run.id, intentId: intent.seq, title: intent.title, objective: intent.body.objective, doneWhen: intent.body.done_when, method: intent.body.method, goals, language: getRunLanguage(db, run.id)?.name });
		const result = await this.subagents.spawn({
			agent: workerAgentName({ browser, ida }),
			task: hold ? `${task}\n\n${RESTART_NOTE}` : task,
			cwd: this.cwd,
			timeoutMs: this.config.workerTimeoutMinutes * 60_000,
			extensionBindings: { [BINDING_NAMESPACE]: binding },
		});
		if (!result.ok) {
			finalizeIntent(db, intent.id, "failed", { completion: { success: false, summary: `worker could not be started: ${result.error}` } }, "system", "spawn failed");
			this.queueWake(intent.id);
			return false;
		}
		this.runToIntent.set(result.runId, intent.id);
		if (hold) continueHeldIntent(db, intent.id, { runId: result.runId, asyncDir: result.asyncDir }, "restart");
		else setIntentSubagent(db, intent.id, { runId: result.runId, asyncDir: result.asyncDir });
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
		this.refresh(true);
		return { intent_id: intentId, state: node.state };
	}

	async steerIntent(intentId: number, message: string): Promise<Record<string, unknown>> {
		const run = this.run();
		if (!this.db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		const node = getNodeRow(this.db, intentId);
		if (!node || node.run_id !== run.id || node.kind !== "intent") throw new ReviewError(`the intent does not exist in run #${run.id}`);
		const name = nodeLabel(node);
		if (node.state !== "running") throw new ReviewError(`${name} is ${node.state}; only running intents can be steered${["failed", "exhausted"].includes(node.state) ? " (use resume_intent)" : ""}`);
		const rid = node.body.subagent?.runId as string | undefined;
		if (!rid) throw new ReviewError(`${name} has no worker yet`);
		const reply = await this.subagents.steer(rid, `[pi-security planner, ${name}] ${message}`);
		if (!reply.ok) throw new ReviewError(`the message could not be delivered: ${reply.error}`);
		recordSteer(this.db, intentId, message, reply.delivery);
		this.refresh(true);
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
			throw new ReviewError(`all ${this.config.maxWorkers} worker slots are busy; end your turn and resume after a wake, or stop an intent first`);
		const text = `[pi-security planner] Continue ${name} in this session. ${message}
First record anything you already learned with record_facts, then continue until done_when, and finish with complete_intent.`;
		const reply = await this.subagents.resume(subagentRunId, text);
		if (!reply.ok)
			throw new ReviewError(
				`the worker session could not be resumed (${reply.error}). Create a new intent with parent_ids ["${name}"] instead; it can read this intent's artifact directory.`,
			);
		markIntentResumed(this.db, intentId, { runId: reply.runId, asyncDir: reply.asyncDir }, message);
		this.runToIntent.set(reply.runId, intentId);
		this.refresh(true);
		return { intent_id: intentId, state: "running", next: "End your turn now. A pi-security wake message will start your next turn when the worker finishes." };
	}

	/** A pi-subagents notice reached before_agent_start: keep its attention signal (the event may have been missed). */
	private absorbNotice(message: unknown): void {
		const m = message as { customType?: string; details?: unknown } | undefined;
		if (m?.customType === CONTROL_NOTICE_TYPE) this.onControlEvent(m.details);
	}

	/** A worker needs attention (a tool open for long, no activity): record it and tell the planner. */
	private onControlEvent(payload: unknown): void {
		const db = this.db;
		const e = controlEventOf(payload);
		if (!db || !e?.runId || !this.plannerMode()) return;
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
			this.queueWake(intentId);
			this.refresh(true);
		}
	}

	private async onWorkerComplete(payload: AsyncCompletePayload): Promise<void> {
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
				this.refresh(true);
				await this.pauseForFailure(`${MODEL_API_PAUSE} for the worker of ${nodeLabel(node)}: ${words}`);
				return;
			}
		}
		if (!node.body.cancel && !node.body.outcome?.outcome && !this.finishing && (interrupted || stopped || this.pausing || isPaused(this.run()))) {
			holdIntent(db, intentId, interrupted ? "session" : "restart", interrupted ? "its worker was interrupted" : "its worker was stopped");
			// A worker stopped from outside may have been killed in the middle of an IDA call (docs/DESIGN.md §34.6).
			if (this.runId && intentCounts(db, this.runId).running === 0) this.scheduleIdaReap(5000, "after its workers were stopped");
			this.refresh(true);
			this.pauseIfStranded();
			return;
		}
		let state: IntentState;
		if (node.body.cancel) state = "cancelled";
		else if (node.body.outcome?.outcome) state = node.body.outcome.outcome as IntentState;
		else state = payload.success ? "done" : "failed";
		const first = payload.results?.[0];
		const completion = {
			success: payload.success === true,
			state: payload.state,
			summary: truncate(String(payload.summary ?? first?.output ?? "").replace(WORKER_AGENT_PREFIX, ""), 2000),
			...(first?.error ? { error: truncate(first.error, 500) } : {}),
			...(first?.sessionFile ? { session_file: first.sessionFile } : {}),
			...(!node.body.outcome && state === "done" ? { note: "worker ended without complete_intent" } : {}),
			...(state === "failed" ? { diagnosis: diagnoseWorker(first?.sessionFile, { summary: String(payload.summary ?? ""), error: first?.error }) } : {}),
		};
		finalizeIntent(db, intentId, state, { completion, attention: null }, "system", completion.summary.slice(0, 120));
		this.queueWake(intentId);
		const started = await this.pump();
		if (started.length) this.queueWake(undefined, started);
		if (this.runId && intentCounts(db, this.runId).running === 0) this.scheduleIdaReap(15_000, "after the last worker ended");
		this.refresh(true);
	}

	/**
	 * IDA processes of this directory that no running worker needs any more (docs/DESIGN.md §34.6). IDA
	 * exits by itself when its last lease goes; one still running `delayMs` later with no worker running
	 * is held by a call that never ended (a worker killed in the middle of it). It is told to save and
	 * exit, and killed if it does not.
	 */
	private scheduleIdaReap(delayMs: number, reason: string): void {
		if (this.idaReapTimer) clearTimeout(this.idaReapTimer);
		const runId = this.runId;
		this.idaReapTimer = setTimeout(() => {
			this.idaReapTimer = undefined;
			const db = this.db;
			const run = runId && db ? getRun(db, runId) : undefined;
			if (db && run && isLive(run) && intentCounts(db, run.id).running > 0) return;
			void this.reapIda(runId, reason);
		}, delayMs);
		this.idaReapTimer.unref?.();
	}

	private async reapIda(runId: number | undefined, reason: string): Promise<void> {
		const root = this.idaRoot;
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

	/** Worker tokens and cost from its session file, replaced in full each time it ends (docs/DESIGN.md §19.2). */
	private recordWorkerUsage(node: NodeRow | undefined, sessionFile: string | undefined): void {
		if (!this.db || !node || !sessionFile) return;
		try {
			const usage = sessionUsage(sessionFile);
			if (usage) setWorkerUsage(this.db, node.run_id, node.id, sessionFile, usage, sessionModel(sessionFile));
		} catch {
			// informational only
		}
	}

	private async reconcileWorkers(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run) return;
		for (const intent of listIntents(db, run.id, ["running"])) {
			const rid = intent.body.subagent?.runId as string | undefined;
			if (!rid) {
				finalizeIntent(db, intent.id, "failed", { completion: { success: false, summary: "worker was never started (session ended during dispatch)" } }, "system", "lost");
				this.queueWake(intent.id);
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

	// ── wake, stall, completion ───────────────────────────────────

	/** The planner may no longer have the last run state in its context: the next wake carries all of it. */
	private forgetOverview(): void {
		this.overviewBaseline = undefined;
		this.wakesSinceFull = 0;
	}

	/** A message with the whole run state (resume, continue) is being sent: later wakes are compared with it. */
	private rememberOverview(runId: number): void {
		this.overviewBaseline = overviewBaseline(this.db!, runId);
		this.wakesSinceFull = 0;
	}

	/**
	 * The run's request verbatim in runs/<run>/request.md. Tools give the model a long request cut short
	 * and name this file (requestView); without the file they give the whole text.
	 */
	private ensureRequestFile(run: RunRow): void {
		try {
			const file = requestFile(this.runDir(run.id));
			if (existsSync(file)) return;
			mkdirSync(this.runDir(run.id), { recursive: true });
			writeFileSync(file, run.request);
		} catch {
			// without the file the request is given whole
		}
	}

	/** Remember a change for the next wake. Nothing is sent while the planner is busy. */
	private queueWake(intentId: number | undefined, started: number[] = []): void {
		this.wakes.add(intentId, started);
		if (!this.plannerBusy) this.scheduleWake();
	}

	private scheduleWake(): void {
		if (this.wakeTimer) clearTimeout(this.wakeTimer);
		this.wakeTimer = setTimeout(() => this.sendWake(false), this.config.wakeDebounceMs);
	}

	/**
	 * Render the wake message from the DB now and consume the pending changes. Returns undefined when
	 * there is nothing to report or the run is no longer live, so a finished run never gets a wake.
	 */
	/**
	 * A pi-subagents notice about our workers that joins a planner run in progress is replaced, as it
	 * enters the conversation, by a wake rendered from the DB at that moment (docs/DESIGN.md §22). The
	 * planner then sees the results before its next step, and no request is sent with nothing new in it,
	 * which the provider rejects.
	 */
	private replaceNotice(message: unknown): { message: Record<string, unknown> } | undefined {
		const m = message as Record<string, any> | undefined;
		if (!m || m.role !== "custom" || !this.config.hideWorkerNotifications || !isWorkerNotice(m, this.workerRunIds())) return undefined;
		if (m === this.startingNotice) {
			this.startingNotice = undefined;
			return undefined;
		}
		this.absorbNotice(m);
		const run = this.run();
		const live = !!run && this.plannerMode() && !this.finishing;
		const wake = live ? this.takeWake(false, true) : undefined;
		if (wake) this.stallCount = 0;
		const replacement = wake ?? {
			customType: NOTICE_TYPE,
			content: live ? noChangeMessage(run!.id) : endedWorkerMessage(),
			display: false,
			details: live ? { runId: run!.id } : {},
		};
		return { message: { role: "custom", timestamp: m.timestamp ?? Date.now(), ...replacement } };
	}

	private takeWake(force: boolean, joining = false): { customType: string; content: string; display: true; details: Record<string, unknown> } | undefined {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.plannerMode() || this.finishing) {
			this.wakes.clear();
			this.policyNotices = [];
			return undefined;
		}
		if (!force && !this.wakes.pending && !this.policyNotices.length) return undefined;
		if (countOpenGoals(db, run.id) === 0 && listGoals(db, run.id).length > 0) {
			this.wakes.clear();
			this.policyNotices = [];
			return undefined;
		}
		if (this.wakeTimer) clearTimeout(this.wakeTimer);
		this.wakeTimer = undefined;
		const { ids, started } = this.wakes.take();
		// Kept in the changes, which a superseded wake keeps too.
		const numbering = this.numberingNote(run.id).replace(/^\[pi-security\] /, "- ").trim();
		const changes = [numbering, ...this.policyNotices.splice(0).map((n) => `- ${n}`), renderWakeChanges(db, ids, started)].filter(Boolean).join("\n");
		const toEvent = maxEventId(db, run.id);
		const fromEvent = this.lastWakeCursor + 1;
		this.lastWakeCursor = toEvent;
		// A wake that joins a run in progress names the intents created but not started, which the planner
		// may have planned without the changes this wake reports.
		const undispatched = joining ? listIntents(db, run.id, ["open"]).map((i) => i.seq) : [];
		// Only the sections that differ from what the planner was last shown; the whole state when that
		// is unknown, and again after FULL_WAKE_EVERY wakes so a missed case cannot last.
		const state = renderOverviewDelta(db, run.id, this.wakesSinceFull >= FULL_WAKE_EVERY - 1 ? undefined : this.overviewBaseline);
		this.overviewBaseline = state.baseline;
		this.wakesSinceFull = state.full ? 0 : this.wakesSinceFull + 1;
		return {
			customType: WAKE_TYPE,
			content: wakeMessage({ runId: run.id, time: new Date().toLocaleTimeString(), fromEvent, toEvent, changes, overview: state.text, full: state.full, undispatched }),
			display: true,
			details: { runId: run.id, changes, fromEvent, toEvent, full: state.full, sections: state.shown },
		};
	}

	private sendWake(force: boolean): void {
		this.wakeTimer = undefined;
		// The planner became busy after the timer was set: deliver after it settles instead.
		if (this.plannerBusy) return;
		const wake = this.takeWake(force);
		if (wake) this.pi.sendMessage(wake, { triggerTurn: true, deliverAs: "followUp" });
	}

	private onBeforeSettle(event: { entries: any[]; outcome: string }): { entries: any[]; continue: boolean } | undefined {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !this.plannerMode() || this.finishing) return undefined;
		// The run ends in an error after pi's own retries: it pauses once it has settled (docs/DESIGN.md §35).
		if (event.outcome === "error" && this.config.pauseOnProviderError) this.plannerFailed = failureWords({ cause: "model_error", last_error: this.plannerError });
		if (event.outcome !== "completed") return undefined;
		// define_run was just called: let the run settle so the next one starts with the execution
		// instructions (finishPhaseSwitch) instead of nudging the planner under the scoping ones.
		if (this.phaseSwitch) return undefined;
		// Worker changes that arrived during this run: continue the run with a fresh wake instead of
		// settling, so the planner never decides on state it has not seen.
		if (this.wakes.pending || this.policyNotices.length) {
			const wake = this.takeWake(false);
			if (wake) {
				this.stallCount = 0;
				return { entries: [...event.entries, { type: "custom_message", ...wake }], continue: true };
			}
		}
		if (run.status !== "active") return undefined;
		const open = countOpenGoals(db, run.id);
		const counts = intentCounts(db, run.id);
		if (open === 0 || counts.running + counts.queued > 0) {
			this.stallCount = 0;
			return undefined;
		}
		const cursor = maxEventId(db, run.id);
		if (cursor !== this.stallCursor) this.stallCount = 0;
		if (this.stallCount >= MAX_STALL_INTERVENTIONS) {
			setRunStatus(db, run.id, "needs_attention", "system", "no work in progress while goals remain open");
			this.stallCount = 0;
			this.ctx?.ui.notify(`pi-security: run #${run.id} needs your attention: no work is in progress and ${open} goal(s) are open.`, "warning");
			this.refresh(true);
			return undefined;
		}
		this.stallCount++;
		this.stallCursor = cursor;
		return {
			entries: [...event.entries, { type: "custom_message", customType: STALL_TYPE, content: stallMessage(run.id, open), display: true, details: { runId: run.id } }],
			continue: true,
		};
	}

	private async checkCompletion(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || this.finishing) return;
		// A run continued with an instruction is scoping with every earlier goal resolved: it ends only after
		// the user confirmed what the instruction adds (docs/DESIGN.md §32).
		if (run.status === "scoping") return this.refresh(false);
		if (listGoals(db, run.id).length > 0 && countOpenGoals(db, run.id) === 0) await this.finishRun("completed", "all goals resolved", true);
		else this.refresh(false);
	}

	/** End the run: stop workers, cancel pending intents, write the report, leave planner mode. */
	private async finishRun(status: RunStatus, reason: string, final: boolean, opts: { discard?: boolean } = {}): Promise<string> {
		const db = this.db!;
		const runId = this.runId!;
		this.finishing = true;
		if (this.wakeTimer) clearTimeout(this.wakeTimer);
		this.wakeTimer = undefined;
		this.wakes.clear();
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
			this.exitMode();
			return "";
		}
		const reportFile = join(this.runDir(runId), "report.md");
		mkdirSync(this.runDir(runId), { recursive: true });
		writeFileSync(reportFile, renderReport(db, runId, { runDir: this.runDir(runId), version: SERVER_VERSION, labels: labelPack(db, getRunLanguage(db, runId)?.name) }));
		const shown = relative(this.cwd, reportFile);
		setReportPath(db, runId, shown);
		// The MCP server stays registered, so parallel sibling calls (e.g. two prove_goal) still complete;
		// the next agent run no longer declares the pi-security tools.
		this.exitMode();
		if (final) {
			this.pi.sendMessage(
				{ customType: FINAL_TYPE, content: finalMessage(runId, status, shown), display: true, details: { runId } },
				{ triggerTurn: true, deliverAs: "followUp" },
			);
		}
		this.ctx?.ui.notify(`pi-security: run #${runId} ${status}. Report: ${shown}`, "info");
		return shown;
	}

	// ── confirmation and compaction ───────────────────────────────

	private recordConfirmation(toolCallId: string, input: unknown, content: unknown): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run) return;
		const dispatched = listIntents(db, run.id).some((i) => i.state !== "open");
		if (run.status !== "scoping" && dispatched) return;
		const answers = Array.isArray(content)
			? (content as Array<{ type: string; text?: string }>)
					.filter((c) => c.type === "text")
					.map((c) => c.text ?? "")
					.join("\n")
			: String(content ?? "");
		if (!answers.trim()) return;
		setPendingConfirmation(db, run.id, { tool_call_id: toolCallId, questions: (input as { questions?: unknown })?.questions ?? input, answers, at: new Date().toISOString() });
	}

	private async onBeforeCompact(event: any, ctx: ExtensionContext): Promise<any> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) return undefined;
		const prep = event.preparation;
		const checkpoint = renderCheckpoint(db, run.id);
		let notes = "";
		let usage: unknown;
		try {
			const model = ctx.model;
			if (model) {
				const conversation = serializeConversation(convertToLlm([...(prep.messagesToSummarize ?? []), ...(prep.turnPrefixMessages ?? [])]));
				const prompt = `${SUMMARY_INSTRUCTIONS}\n\n${prep.previousSummary ? `<previous-summary>\n${prep.previousSummary}\n</previous-summary>\n\n` : ""}<conversation>\n${truncate(conversation, 400_000)}\n</conversation>`;
				const reply = await ctx.modelRegistry.complete(
					model,
					{ systemPrompt: "You summarize conversations. Output only the requested summary.", messages: [{ role: "user", content: [{ type: "text", text: prompt }], timestamp: Date.now() }] } as never,
					{ signal: event.signal } as never,
				);
				notes = ((reply.content ?? []) as Array<{ type: string; text?: string }>)
					.filter((c) => c.type === "text")
					.map((c) => c.text ?? "")
					.join("\n")
					.trim();
				usage = (reply as { usage?: unknown }).usage;
			}
		} catch {
			notes = "";
		}
		if (!notes) notes = prep.previousSummary ? `(carried over from the previous summary)\n${prep.previousSummary}` : "(no planner notes)";
		return {
			compaction: {
				summary: `${checkpoint}\n\n## Planner notes (summarized conversation)\n${notes}`,
				firstKeptEntryId: prep.firstKeptEntryId,
				tokensBefore: prep.tokensBefore,
				details: { runId: run.id, eventCursor: maxEventId(db, run.id) },
				...(usage ? { usage } : {}),
			},
		};
	}

	// ── UI ────────────────────────────────────────────────────────

	private footerOpts() {
		const phase: Phase = this.askOpen.size ? "awaiting_user" : this.plannerBusy ? "planner" : "idle";
		return { phase, maxWorkers: this.config.maxWorkers, shortcut: this.config.panelShortcut, theme: this.ctx?.ui.theme, continueHint: !!this.db && !getLiveRun(this.db) };
	}

	/** This session's run while it is live; otherwise the run chosen in the control panel, if any. */
	private footerRunId(): number | undefined {
		const run = this.run();
		if (run && isLive(run)) return run.id;
		return this.chosenRunId !== undefined && this.db && getRun(this.db, this.chosenRunId) ? this.chosenRunId : this.runId;
	}

	private refresh(force: boolean): void {
		const db = this.db;
		const runId = this.footerRunId();
		if (!db || !runId || !this.ctx) return;
		try {
			const cursor = maxEventId(db, runId);
			if (!force && cursor === this.lastCursor) return;
			this.lastCursor = cursor;
			this.ctx.ui.setStatus(STATUS_KEY, footerText(db, runId, this.footerOpts()));
		} catch {
			// transient DB contention: next tick
		}
	}

	private tick(): void {
		this.ticks++;
		this.refresh(false);
		if (this.ticks % 2 === 0) this.checkRefusals();
		// Poll-based completion detection backs up the tool_execution_end hook.
		if (this.ticks % 5 === 0) void this.checkCompletion();
		// A run adopted from another session does not receive pi-subagents completion events.
		if (this.adopted && this.ticks % 15 === 0) void this.reconcileWorkers();
	}

	private async togglePanel(ctx: ExtensionContext, tab?: PanelTab): Promise<void> {
		if (this.panelOpen && tab) {
			this.panelShow?.(tab);
			return;
		}
		if (this.panelOpen) {
			this.panelOpen();
			return;
		}
		if (ctx.mode !== "tui") {
			ctx.ui.notify("The pi-security panel is available in the terminal UI only.", "info");
			return;
		}
		if (!this.db && existsSync(this.dbPath)) this.ensureDb();
		// Opening the panel starts this directory's web UI too, with or without a run; the panel shows its link.
		if (!this.webEntry()) await this.startWebQuietly();
		const panelRunId = () => this.defaultRunId();
		await ctx.ui.custom<void>(
			(tui, theme, _kb, done) => {
				let closed = false;
				const close = () => {
					if (closed) return;
					closed = true;
					this.panelOpen = undefined;
					this.panelShow = undefined;
					panel.dispose();
					done();
				};
				const panel = new SecurityPanel(tui, this.windowTheme(theme), () => this.db, panelRunId, this.config.panelShortcut, close, {
					live: (runId) => !!this.runId && this.plannerMode() && runId === this.runId,
					apply: (change) => this.applyConstraintToggles(change),
					deletion: (runId) => this.deletionMessage(runId),
					remove: (runId) => {
						const result = this.deleteRunFromPanel(runId);
						if (result.message) ctx.ui.notify(result.message, "info");
						return result;
					},
					web: () => this.webEntry(),
					view: { get: () => this.chosenRunId, set: (runId) => this.chooseRun(runId) },
					ida: {
						summary: () => this.idaStoreLine(),
						remove: () => {
							const result = this.removeIdaStore();
							if (result.message) ctx.ui.notify(result.message, "info");
							return result;
						},
					},
				}, tab);
				this.panelOpen = close;
				this.panelShow = (t) => panel.show(t);
				return panel;
			},
			{ overlay: true, overlayOptions: { anchor: "right-center", width: "62%", minWidth: 60, maxHeight: "90%", margin: 1 } as never },
		);
	}
}

function plural(n: number, one: string, many = `${one}s`): string {
	return `${n} ${n === 1 ? one : many}`;
}

/** Open a URL in the default browser. The link is also shown in pi, so a failure here only costs a click. */
function openInBrowser(url: string): void {
	const command = process.platform === "darwin" ? "open" : process.platform === "win32" ? "cmd" : "xdg-open";
	const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
	try {
		spawnDetached(command, args, { detached: true, stdio: "ignore" }).on("error", () => {}).unref();
	} catch {
		// the link in pi still works
	}
}
