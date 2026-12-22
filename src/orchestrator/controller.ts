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
import { fileURLToPath } from "node:url";
import { BINDING_NAMESPACE, recordFiles, type WorkerBinding } from "../child/worker-ext.ts";
import { loadConfig, type PiSecurityConfig, PLANNER_THINKING_LEVELS } from "../config.ts";
import { clockWords, parsePauseTime, spanWords } from "../core/pause-schedule.ts";
import { ActivityRecorder, messageText } from "../core/activity.ts";
import { type Db, nowIso, openDb } from "../core/db.ts";
import { blockCursor, getEnforcement, getPolicy, savePolicy, setEnforcement } from "../core/policy-store.ts";
import { PolicyEnforcer, toolWritePath } from "../policy/enforcer.ts";
import { browserAllowed, sshBlockedByHttpRules, diffPolicy, idaAllowed, isCatchAllDeny, needsInspection, type Policy, PolicyError, type PolicyRule, renderPolicy, ruleLine, validatePolicy } from "../policy/policy.ts";
import { describeIda, type IdaAvailability, idaAvailability, piPackageDirs } from "../ida/install.ts";
import { ownedIda } from "../ida/processes.ts";
import { idaSelfTest } from "../ida/selftest.ts";
import { formatBytes, IDA_DIR_NAME, removeStore, storeSummary } from "../ida/store.ts";
import { IDA_TOOL_NAMES, isForeignIdaTool } from "../ida/tool.ts";
import { type BrowserAvailability, browserAvailability, loginBrowserAvailability } from "../browser/install.ts";
import { LOGIN_NAME, type LoginCheck, loginPlacement, userLogin } from "../browser/login.ts";
import { browserSelfTest } from "../browser/selftest.ts";
import { loginsDir } from "../core/overview.ts";
import { type BashMode, sandboxedBashTool } from "../sandbox/bash.ts";
import { attributionPatched, chooseBwrapPath, type CommandSandbox, createSandbox, explainSandboxFailure, resolveUpstream, tunnelPatched, type UpstreamProxy, upstreamInspectionPatched } from "../sandbox/runtime.ts";
import { renderCheckpoint, renderOverviewText, renderRunResult, requestFile } from "../core/overview.ts";
import { nodeLabel, numberedSince, resolveRefs, seqOf } from "../core/refs.ts";
import { addFrontUsage, addPlannerUsage, deleteRun, deletionPreview, messageModel, messageUsage, rawUsage, removePaths, setSelectedModels, type Usage, workerPaths } from "../core/runs.ts";
import {
	addEvent,
	createRun,
	getLiveRun,
	getNodeRow,
	GOAL_COMPLETIONS,
	getRun,
	getRunLanguage,
	getRunSettings,
	getScope,
	intentCounts,
	holdIntent,
	isLive,
	isPaused,
	pauseDue,
	pauseFailure,
	pauseReason,
	PLANNER_ROUND_FAILED,
	SCHEDULED_PAUSE,
	scheduledPauseTakesOver,
	userPauseTakesOver,
	setPauseDue,
	listIntents,
	maxEventId,
	type NodeRow,
	ReviewError,
	type RunRow,
	clearPendingConfirmation,
	setPendingConfirmation,
	setRunAuto,
	setRunLanguage,
	setRunSession,
	setRunSettings,
	type RunSettings,
	setRunResumed,
	strandedIntents,
	truncate,
	releaseHeld,
	cancelContinuation,
	continueRun,
	latestEndedRun,
	pendingContinuation,
} from "../core/store.ts";
import { nodeBinary, serverLaunch } from "../mcp/launch.ts";
import { SERVER_VERSION } from "../mcp/server.ts";
import { collectReport } from "../report/collect.ts";
import { type Complete, consolidate, TruncatedReplyError } from "../report/consolidate.ts";
import { REPORT_MARKER, renderConsolidatedReport } from "../report/render.ts";
import { clampReportThinking } from "../report/thinking.ts";
import { type DigestComplete, type FoldParams, FoldScheduler, foldSettledWork } from "../core/digest.ts";

/** Consolidated report written by /security-review report, in the working directory. */
export const CONSOLIDATED_REPORT_FILE = "security-review.md";
/** Model replies of the last /security-review report, under the data directory. */
export const REPORT_DEBUG_FILE = "report-debug.json";
import { PLANNER_TOOLS, WORKER_TOOLS } from "../mcp/tools.ts";
import {
	attentionMessage,
	finalMessage,
	type FrontPhase,
	frontPrompt,
	kickoffMessage,
	PLANNER_SECTION_KEY,
	plannerPrompt,
	type BrowserState,
	type IdaState,
	SUMMARY_INSTRUCTIONS,
	workerNoticeMessage,
	workerPrompt,
	continueMessage,
	digestSystemPrompt,
} from "../prompts.ts";
import { footerRender, SPINNER_INTERVAL_MS, type Phase } from "../ui/footer.ts";
import { type DialogResult, type DialogSpec, SecurityDialog, YES_NO } from "../ui/dialog.ts";
import { answerAsk, type AskRule, askTitle, askView, closeAsk, createAsk, getAsk, setAskAutoAt } from "../core/asks.ts";
import { AUTO_RETRY_MINUTES, type AutoComplete, autoContext, autoJudge, type AutoOption, autoRetryable } from "./auto.ts";
import { policyApprovalSections } from "../ui/policy-view.ts";
import { wrapUpSeconds } from "../core/wrap-up.ts";
import { type ScopeGoal, scopeConfirmSections, scopeConfirmText } from "../ui/scope-view.ts";
import { SecurityPanel, type PanelTab, type WebEntry } from "../ui/panel.ts";
import { CONTROL_NOTICE_TYPE, guardContext, isWorkerNotice, WORKER_AGENT, WORKER_BROWSER_AGENT, workerAgentName } from "./context-guard.ts";
import { detectWebTools, matchesWorkerRun, plannerToolsReady, selectTools, subagentControlTarget, type ToolInfoLike } from "./policy.ts";
import { WEB_FETCH_TOOLS, WEB_TOOLS, webToolRefusal } from "../policy/web-guard.ts";
import { type AsyncCompletePayload, ASYNC_COMPLETE_EVENT, registerRuntimeAgent, SubagentsClient } from "./subagents.ts";
import { Engine, type EngineHost } from "./engine.ts";
import { DelegationRunner, PLANNER_AGENT } from "./delegation.ts";
import { type PlannerBridge, setPlannerBridge } from "./planner-bridge.ts";
import { callPlannerTool, type PlannerCallContext, plannerToolDeclarations, POLICY_RULES_HELP } from "./planner-tools.ts";
import { PlannerRounds, type RoundRunner } from "./rounds.ts";
import { addNote, answerRequest, autoKeptGoals, cancelRequest, createRequest, getRequest, HINT_MAX_CHARS, markApplied, pendingRequests, retireNote, type UserRequest } from "../core/rounds.ts";

export const MCP_SERVER_NAME = "pi-security";
export const MCP_TOOL_PREFIX = "mcp__pi_security__";
/** Every tool of the record's MCP server, as pi names them. The front session declares only those of its phase. */
export const PLANNER_TOOL_NAMES = PLANNER_TOOLS.map((t) => `${MCP_TOOL_PREFIX}${t.name}`);
/** Tools pi-security registers in the front session, besides the record's MCP tools. */
export const CONTROL_TOOLS = ["request_policy_approval", "add_hint", "retire_hint", "steer_intent", "stop_intent", "request_user_login"];
/** Declared only while the policy allows the browser (docs/DESIGN.md §26.7). */
export const BROWSER_CONTROL_TOOLS = ["request_user_login"];
const READ_TOOLS = ["run_overview", "list_runs", "get_run_overview", "search_history", "get_node", "list_facts", "list_findings", "list_components", "get_component"].map((t) => `${MCP_TOOL_PREFIX}${t}`);
/**
 * Tools the front session declares while the run is scoping (or a reopened run waits for what the
 * user's instruction adds): reading the record and prior runs, the policy dialog, and define_run.
 */
export const SCOPING_TOOLS = [...READ_TOOLS, `${MCP_TOOL_PREFIX}define_run`, "confirm_scope", "request_policy_approval"];
/** pi-security's own scope confirmation dialog; declared only while the run is scoping. */
export const CONFIRM_TOOL = "confirm_scope";
/** Question tools of other extensions: taken away while a run is live, so the user is asked through pi-security only. */
export const FOREIGN_ASK_TOOLS = ["ask_user_question"];
/**
 * Tools the front session declares while the planner's rounds run: reading the record, passing the
 * user's directions on, and correcting or stopping a worker. Planning tools belong to the rounds.
 */
export const ATTENDING_TOOLS = [...READ_TOOLS, `${MCP_TOOL_PREFIX}get_worker_report`, ...CONTROL_TOOLS];
/** Answers to "Open the login window?" when the window's connections can be told apart. */
const LOGIN_CHOICES = ["Yes, and let other hosts through for this login", "Yes, with the policy's rules only", "No"] as const;

/** A policy rule as the web UI's question window draws it. */
function askRule(r: PolicyRule, change?: "added" | "removed"): AskRule {
	return {
		effect: r.effect,
		action: r.action,
		host: r.host ?? null,
		cidr: r.cidr ?? null,
		ports: r.ports ?? null,
		methods: r.methods ?? null,
		paths: r.paths ?? null,
		note: r.note ?? null,
		...(r.disabled ? { off: true } : {}),
		...(change ? { change } : {}),
	};
}

/** The rules a new version adds and removes; empty when only advisories changed. */
function ruleChanges(previous: Policy, next: Policy): AskRule[] {
	const key = (r: PolicyRule) => ruleLine({ ...r, id: "", disabled: false });
	const before = new Set(previous.rules.map(key));
	const after = new Set(next.rules.map(key));
	return [...next.rules.filter((r) => !before.has(key(r))).map((r) => askRule(r, "added")), ...previous.rules.filter((r) => !after.has(key(r))).map((r) => askRule(r, "removed"))];
}

/** Shown (in English) when the sandbox cannot be used; the user decides whether to continue without it. */
export function sandboxWarning(reason: string): string {
	return [
		`Sandbox unavailable: ${reason}`,
		"",
		"Bash commands run by this security review (this session and the workers) will NOT be restricted by the approved policy. Its network rules will reach those commands only as instructions to the model.",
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
/** How often an open question is checked for an answer from the web UI. */
const ASK_POLL_MS = 250;
/** Auto mode: how often the reviewer is asked about one question before it is left to the user. */
const AUTO_REVIEW_TRIES = 3;
/** Auto mode: how often the planner is started again when it leaves goals open with nothing in progress. */
const AUTO_STALL_TRIES = 2;
/** Auto mode: how often the reviewer keeps a goal before a further request to abandon it needs new facts. */
const AUTO_KEEP_TRIES = 2;
const AUTO_TRIES_FORGOTTEN_MS = 30 * 60_000;
const STATUS_KEY = "pi-security";
/** Review records live in a hidden directory so they stay out of the target's tree and out of default searches. */
export const DATA_DIR_NAME = ".pi-security";
/** Location used by earlier development builds; only detected to point users at the new one. */
const LEGACY_DATA_DIR_NAME = "pi-security";
import { restoreEscapes } from "../core/input.ts";
import { withThinkingFrame } from "../ui/style.ts";
import { currentWebServer, keepFor, onSessionShutdown, startWeb, stopWeb } from "../web/host.ts";
import { accessLinks, LINK_NOTE, linksText, readWebRecord } from "../web/instance.ts";
import { detectLanguageName } from "../core/language.ts";
import { builtInLabels, type CompleteFn, ensureLabels, labelPack } from "../report/label-pack.ts";

const FINAL_TYPE = "pi-security:final";
const NOTICE_TYPE = "pi-security:notice";
/** The run needs the user: told to the front session. */
const ATTENTION_TYPE = "pi-security:attention";
/** The front session's first message in a run reopened with /security-review continue (docs/DESIGN.md §32). */
const CONTINUE_TYPE = "pi-security:continue";

export class SecurityReviewController {
	/** Worker pump, worker completion, pause, refusals, and the end of a run (src/orchestrator/engine.ts). */
	readonly engine: Engine;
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
	private readonly browserLogin: typeof userLogin | undefined;
	private agentError: string | undefined;
	private unsubs: Array<() => void> = [];
	private poller: ReturnType<typeof setInterval> | undefined;
	private footerClear: ReturnType<typeof setTimeout> | undefined;
	/** Animates the footer's spinner while the shown run is live; renders from the last database read. */
	private spinner: ReturnType<typeof setInterval> | undefined;
	private spinnerFrame = 0;
	private footerFrame: ((frame: number) => string) | undefined;
	private lastCursor = -1;
	private plannerBusy = false;
	/** The run whose activity this agent turn belongs to: kept until the turn ends, so the reply that closes a run is recorded too. */
	private activityRun: number | undefined;
	/** The front session's tool calls and messages, and what the user typed (docs/DESIGN.md §30). */
	private readonly activity = new ActivityRecorder({
		db: () => this.db,
		runId: () => {
			if (this.plannerMode()) this.activityRun = this.runId;
			return this.activityRun;
		},
		actor: "front",
		level: () => this.config.activityLog,
	});
	/** Languages whose report texts are being translated right now. */
	private labelJobs = new Set<string>();
	/** The worker notice that started the current agent run; before_agent_start already answered it. */
	private startingNotice: unknown;
	private askOpen = new Set<string>();
	/** Notes the context guard added to misnamed tool calls, kept so those results never change again. */
	private readonly toolNotes = new Map<string, string>();
	/** The planner's rounds (src/orchestrator/rounds.ts). */
	readonly rounds: PlannerRounds;
	/** Starts a round's agent run: pi-subagents' delegation, or what a test puts in its place. */
	private runner: RoundRunner;
	private readonly delegation: DelegationRunner;
	/** The tool calls and replies of planner rounds (docs/DESIGN.md §30). */
	private readonly roundActivity = new ActivityRecorder({ db: () => this.db, runId: () => (this.rounds.busy() ? this.runId : undefined), actor: "planner", level: () => this.config.activityLog });
	/** Requests of the planner that wait to be shown to the user, one dialog at a time. */
	private requestChain: Promise<void> = Promise.resolve();
	/** Run chosen in the control panel's Runs tab; /security-review continue reopens it (docs/DESIGN.md §32). */
	private chosenRunId: number | undefined;
	/** Phase whose instructions the front session's current agent run started with. */
	private promptPhase: FrontPhase | undefined;
	private adopted = false;
	// ── auto mode (docs/DESIGN.md §36) ──
	/** /security-review auto on|off while no run is live: what the next run of this session starts with. */
	private autoNext: boolean | undefined;
	/** A login went unanswered in auto mode: nobody is there, until the user shows up again. */
	private userAway = false;
	/** What the user last said to the front session, for questions that come from carrying it out. */
	private lastUserText: string | undefined;
	private autoTimer: ReturnType<typeof setTimeout> | undefined;
	/** The scheduled pause is stopping the workers: the next tick does not start it again. */
	private scheduledPausing = false;
	/** Automatic tries to go on after a failure, and when the last one was (they count anew after a quiet half hour). */
	private autoTries = 0;
	private autoTriedAt = 0;
	private readonly autoJudgeFn: AutoComplete | undefined;
	private readonly digestComplete: DigestComplete | undefined;
	private readonly digestParams: Partial<FoldParams> | undefined;
	/** One fold of settled work at a time per run, after the planner's rounds (src/core/digest.ts). */
	private readonly folds: FoldScheduler;
	/** Tests: how long a question waits before auto mode answers it, instead of autoModeWaitSeconds. */
	autoWaitMs: number | undefined;
	/** Run and models last recorded by syncModels. */
	private modelsKey = "";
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
			/** Tests: what runs a planner round instead of pi-subagents' delegation. */
			runner?: RoundRunner;
			/** Tests: auto mode's reviewer, instead of a model call. */
			autoJudge?: AutoComplete;
			/** Tests: what writes a digest's body, instead of the planner's model, and the fold's thresholds. */
			digestComplete?: DigestComplete;
			digestParams?: Partial<FoldParams>;
		} = {},
	) {
		this.pi = pi;
		this.engine = new Engine(this.engineHost(), new SubagentsClient(pi));
		this.delegation = new DelegationRunner(pi, {
			cwd: () => this.cwd,
			definition: () => this.plannerAgentDefinition(),
			model: () => this.config.plannerModel,
			thinking: () => this.config.plannerThinking ?? this.sessionThinking(),
		});
		this.runner = opts.runner ?? this.delegation;
		this.autoJudgeFn = opts.autoJudge;
		this.digestComplete = opts.digestComplete;
		this.digestParams = opts.digestParams;
		this.folds = new FoldScheduler((runId) => this.foldSettled(runId), {
			...(opts.digestParams?.cooldownMs !== undefined ? { cooldownMs: opts.digestParams.cooldownMs } : {}),
			onError: (runId, error) => {
				try {
					if (this.db) addEvent(this.db, runId, "digest_failed", "system", `settled work was not folded: ${truncate((error as Error)?.message ?? String(error), 200)}`);
				} catch {
					// the event is informational
				}
			},
		});
		this.rounds = new PlannerRounds({
			db: () => this.db,
			runId: () => this.runId,
			config: () => this.config,
			engine: () => this.engine,
			runner: () => this.runner,
			refresh: (force) => this.refresh(force),
			attention: (runId, open, reason, detail) => {
				if (!this.autoGoOn(runId, reason, detail)) this.tellAttention(runId, open, reason === "rounds_failed" ? (detail ?? "unknown error") : undefined);
			},
			notify: (text, level) => this.ctx?.ui.notify(text, level),
			auto: () => this.autoOn(),
			fold: (runId) => void this.folds.kick(runId),
		});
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

	// ── engine ────────────────────────────────────────────────────

	private engineHost(): EngineHost {
		return {
			db: () => this.db,
			runId: () => this.runId,
			sessionId: () => this.sessionId,
			active: () => this.plannerMode(),
			plannerBusy: () => this.rounds.busy(),
			config: () => this.config,
			cwd: () => this.cwd,
			runDir: (runId) => this.runDir(runId),
			idaRoot: () => this.idaRoot,
			workerLaunch: (run, intent, artifactDir) => this.workerLaunch(run, intent, artifactDir),
			changed: (change) => this.rounds.trigger(change),
			pausing: () => this.rounds.stop(false),
			ending: (final) => (final ? this.rounds.finished() : this.rounds.stop(true)),
			abortFront: () => {
				const ctx = this.ctx;
				if (ctx && !ctx.isIdle()) ctx.abort();
			},
			refresh: (force) => this.refresh(force),
			notify: (text, level) => this.ctx?.ui.notify(text, level),
			failurePause: (reason) => this.autoResumeLater(reason),
			finished: (r) => {
				this.autoStop();
				// Nobody answers the planner's open questions any more.
				if (this.db) for (const req of pendingRequests(this.db, r.runId)) cancelRequest(this.db, req.id, `the run is ${r.status}`);
				// The MCP server stays registered; the front session's next agent run no longer declares its tools.
				this.exitMode();
				if (r.discard) return;
				if (r.final)
					this.pi.sendMessage(
						{ customType: FINAL_TYPE, content: finalMessage(r.runId, r.status, r.reportPath, this.db ? renderRunResult(this.db, r.runId) : ""), display: true, details: { runId: r.runId } },
						{ triggerTurn: true, deliverAs: "followUp" },
					);
				this.ctx?.ui.notify(`pi-security: run #${r.runId} ${r.status}. Report: ${r.reportPath}`, "info");
			},
		};
	}

	/** The worker agent and binding for an intent: the browser and IDA when the policy allows them and they are installed. */
	private workerLaunch(run: RunRow, intent: NodeRow, artifactDir: string): { agent: string; extensionBindings: Record<string, unknown>; fingerprint: string } {
		const db = this.db!;
		const binding: WorkerBinding = {
			runId: run.id,
			intentId: intent.id,
			db: this.dbPath,
			cwd: this.cwd,
			artifactDir,
			bashTimeoutSeconds: this.config.workerBashTimeoutSeconds,
			timeoutSeconds: this.config.workerTimeoutMinutes * 60,
			wrapUpSeconds: wrapUpSeconds(this.config.workerTimeoutMinutes, this.config.workerWrapUpMinutes),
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
		const agent = workerAgentName({ browser, ida });
		// What a worker of this run is launched with, whatever its intent: a paused worker launched otherwise
		// is not revived on resume, so that settings changed meanwhile apply to it.
		const { intentId: _intent, artifactDir: _dir, ...shared } = binding;
		const fingerprint = createHash("sha256")
			.update(
				JSON.stringify({
					agent,
					model: this.config.workerModel ?? null,
					thinking: this.config.workerThinking ?? null,
					extensions: this.config.workerExtensions,
					timeoutMinutes: this.config.workerTimeoutMinutes,
					binding: shared,
				}),
			)
			.digest("hex")
			.slice(0, 16);
		return { agent, extensionBindings: { [BINDING_NAMESPACE]: binding }, fingerprint };
	}

	// ── installation ──────────────────────────────────────────────

	install(): void {
		const pi = this.pi;
		pi.registerCommand("security-review", {
			description: "Start an authorized security review run (or: pause [in <time> | at <hh:mm> | cancel] | resume [message] | stop | auto on|off | report | runs | web)",
			getArgumentCompletions: (prefix: string) => {
				const items = ["pause", "pause in ", "pause at ", "pause cancel", "resume", "continue", "stop", "auto on", "auto off", "report", "runs", "web", "web open", "web stop"].filter((s) => s.startsWith(prefix)).map((s) => ({ value: s, label: s }));
				return items.length ? items : null;
			},
			handler: async (args, ctx) => this.onCommand(args, ctx),
		});

		pi.registerTool({
			name: CONFIRM_TOOL,
			label: "Confirm scope",
			description:
				"Show the drafted scope and goals to the user for confirmation. The user first answers questions (open ambiguities), then confirms or rejects the draft with those answers. Returns confirmed true with the answers (apply them in define_run), or confirmed false with the user's feedback (revise and call again).",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: {
					draft: {
						type: "string",
						minLength: 20,
						description: "Targets, modes, in and out of scope, and assumptions, as plain text",
					},
					goals: {
						type: "array",
						maxItems: 8,
						description: "The goals as define_run records them; required in a first scope",
						items: {
							type: "object",
							properties: {
								text: { type: "string", minLength: 3 },
								success_criteria: { type: "string", minLength: 3 },
								completion: { type: "string", enum: [...GOAL_COMPLETIONS], description: "exhaustive when every instance is to be found" },
							},
							required: ["text", "success_criteria", "completion"],
							additionalProperties: false,
						},
					},
					questions: {
						type: "array",
						maxItems: 3,
						description: "Open ambiguities only the user can resolve",
						items: {
							type: "object",
							properties: {
								question: { type: "string", minLength: 5 },
								options: {
									type: "array",
									minItems: 2,
									maxItems: 4,
									items: {
										type: "object",
										properties: { label: { type: "string", minLength: 1 }, description: { type: "string" } },
										required: ["label"],
										additionalProperties: false,
									},
								},
							},
							required: ["question", "options"],
							additionalProperties: false,
						},
					},
				},
				required: ["draft"],
				additionalProperties: false,
			} as never,
			execute: async (id, input: any, _signal, _onUpdate, ctx) => {
				const params = restoreEscapes(input);
				const result = await this.confirmScope(id, params, ctx as ExtensionContext);
				return { content: [{ type: "text", text: JSON.stringify(result, null, 1) }], details: result };
			},
		});

		pi.registerTool({
			name: "add_hint",
			label: "Add hint",
			description: `Record a direction of the user for the planner of the live security review run (what to focus on, what to leave out, priorities, how to read the request). The planner reads every active hint at the start of each round and follows it; it cannot withdraw one. Write it in the user's words, complete enough to be understood without this conversation (at most ${HINT_MAX_CHARS} characters).`,
			defaultActive: false,
			parameters: { type: "object", properties: { text: { type: "string", minLength: 3 } }, required: ["text"], additionalProperties: false } as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.addHint(String(params?.text ?? ""));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "retire_hint",
			label: "Retire hint",
			description:
				"Withdraw a direction the user gave earlier (a hint of add_hint), when the user says it no longer applies or replaces it. Only the user decides this: do not withdraw a hint on your own judgment. For a changed direction, withdraw the old hint and record the new one with add_hint. run_overview lists the active hints with their numbers.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { hint_id: { type: "integer" }, reason: { type: "string", minLength: 3, description: "What the user said, in a few words" } },
				required: ["hint_id", "reason"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.retireHint(Number(params?.hint_id), String(params?.reason ?? ""));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "stop_intent",
			label: "Stop intent",
			description:
				"On the user's word, cancel a queued intent or stop the worker of a running intent in the live security review run, with the reason. Results the worker already recorded are kept, and the planner is told.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_id: { type: "integer" }, reason: { type: "string", minLength: 3 } },
				required: ["intent_id", "reason"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.shownIntent(await this.engine.stopIntent(this.intentRef(params.intent_id), String(params.reason)));
				this.rounds.trigger({ notice: `The user stopped intent #${result.intent_id}: ${truncate(String(params.reason), 300)}. Do not dispatch the same work again unless the user asks.` });
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "steer_intent",
			label: "Steer intent",
			description:
				"On the user's word, send a message to the worker of a running intent in the live security review run, for example to narrow its next step or to ask it to record what it has and complete. The worker reads the message after its current tool call finishes; a running command is not interrupted.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: { intent_id: { type: "integer" }, message: { type: "string", minLength: 3 } },
				required: ["intent_id", "message"],
				additionalProperties: false,
			} as never,
			execute: async (_id, input: any) => {
				const params = restoreEscapes(input);
				const result = this.shownIntent(await this.engine.steerIntent(this.intentRef(params.intent_id), String(params.message), "user"));
				return { content: [{ type: "text", text: JSON.stringify(result) }], details: result };
			},
		});

		pi.registerTool({
			name: "request_policy_approval",
			label: "Request policy approval",
			description: `Show a network policy (rules of engagement) for the live security review run to the user and ask for approval. It is the only way to allow network access for review commands. Each approval creates a new version that is enforced at once on every bash command of this session and the workers. Returns approved true with the version, or approved false with the user's feedback.\n${POLICY_RULES_HELP}`,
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
				"Ask the user to log in to the target in a browser window when only a person can (MFA, CAPTCHA, single sign-on). Its traffic follows the approved rules (on macOS the window itself runs outside the OS sandbox and is held to them by the sandbox proxy), and you cannot drive it. When the user is done, pi-security saves the cookies and storage under name; workers see the saved login in get_assignment (user_logins) and load it with state-load. Needs an approved browser.use rule. The user may let the window also reach hosts no rule covers (an identity provider, CDNs) for this login only; those hosts come back as observed_hosts, and workers still cannot reach them until you request them once with request_policy_approval. Returns what was saved (cookie domains and counts, never values), logged_in, observed_hosts and refused hosts.",
			defaultActive: false,
			parameters: {
				type: "object",
				properties: {
					name: { type: "string", description: "Name for the saved login, e.g. alice or admin (letters, digits, - and _)" },
					url: { type: "string", description: "Page where the login starts" },
					reason: { type: "string", minLength: 3, description: "What the login is for, shown to the user" },
					check_url: { type: "string", description: "A page only a logged-in user can open (inbox, account settings); the window opens it before saving. Without it a session that is not logged in is saved unnoticed" },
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

		for (const type of [ATTENTION_TYPE, FINAL_TYPE, NOTICE_TYPE, CONTINUE_TYPE]) {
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
			this.roundActivity.close();
			this.onShutdown();
			await onSessionShutdown((event as { reason?: string } | undefined)?.reason);
		});
		pi.on("before_agent_start", async (event, ctx) => {
			const front = this.plannerMode();
			// Prompt section and tool selection are applied on every run, including runs that end up aborted,
			// so the declared prompt never flips between runs (which would also break the provider cache).
			if (front && !this.plannerReady()) await this.waitForPlannerTools(PLANNER_TOOLS_TIMEOUT_MS);
			this.applyPromptState(event.systemPromptOptions, front);
			// pi-subagents' notices about security workers start no turn here: the planner's rounds are told
			// what the workers did, from the record (docs/DESIGN.md §22).
			if (event.messageType === "custom" && isWorkerNotice(event.message as any, this.engine.workerRunIds())) {
				this.absorbNotice(event.message);
				this.startingNotice = event.message;
				ctx.abort();
			}
			return undefined;
		});
		pi.on("tool_call", async (event) => {
			const front = this.plannerMode();
			// The record's planning tools belong to the planner's rounds. The front session declares only the
			// tools of its phase, and a call to another one is refused here whatever the model was shown.
			if (front && event.toolName.startsWith(MCP_TOOL_PREFIX) && this.declaredTools && !this.declaredTools.has(event.toolName))
				return {
					block: true,
					reason: `pi-security: ${event.toolName} is not a tool of this session ${this.promptPhase === "attending" ? "while the planner runs the review: record the user's direction with add_hint, and the planner acts on it" : "in this phase"}.`,
				};
			// This session's web tools also run outside the sandbox: the same refusals as for workers.
			if (front && this.db && this.runId && [...WEB_TOOLS, ...WEB_FETCH_TOOLS].includes(event.toolName as never)) {
				const reason = await webToolRefusal(event.toolName, event.input, { policy: getPolicy(this.db, this.runId)?.policy, scope: getScope(this.db, this.runId) });
				if (reason) return { block: true, reason };
			}
			// IDA set up outside pi-security runs outside the sandbox and outside ida.use (docs/DESIGN.md §34.7).
			if (front && isForeignIdaTool(event.toolName))
				return {
					block: true,
					reason: `pi-security: during a security review run, binaries are analyzed by workers, not by you: IDA would run outside the sandbox and the approved rules. ${this.idaReady().ok ? "Have the user approve an allow ida.use rule; the planner then dispatches an intent that names the binary, and its worker gets the ida_* tools." : `IDA is not available to workers here (${(this.idaReady() as { reason: string }).reason}).`}`,
				};
			if (front) {
				const path = toolWritePath(event.toolName, event.input);
				const reason = path ? this.planner().checkRecordWrite(path) : undefined;
				if (reason) return { block: true, reason: `pi-security: ${reason}. Use the pi-security tools to change the review record.` };
			}
			if (event.toolName !== "subagent") return;
			const input = event.input ?? {};
			const text = JSON.stringify(input);
			if (front && (text.includes(WORKER_AGENT) || text.includes(PLANNER_AGENT)) && !subagentControlTarget(input))
				return { block: true, reason: "pi-security starts its planner and workers itself: the planner's rounds dispatch intents, with the concurrency limit and each worker bound to its intent. Record what the user wants with add_hint." };
			const control = subagentControlTarget(input);
			if (control && matchesWorkerRun(control.id, this.engine.workerRunIds()))
				return {
					block: true,
					reason: `Run ${control.id} is a pi-security worker. Control it through pi-security so the review record stays consistent: steer_intent to message a running worker, stop_intent to stop one. subagent status is still allowed.`,
				};
			return undefined;
		});
		pi.on("tool_execution_start", async (event) => this.activity.toolStart(event.toolCallId, event.toolName, event.args));
		pi.on("tool_execution_end", async (event) => {
			this.activity.toolEnd(event.toolCallId, event.toolName, event.result, event.isError, event.durationMs);
			if (!this.plannerMode() || event.isError) return;
			if (event.toolName.startsWith(MCP_TOOL_PREFIX)) this.refresh(true);
			if (event.toolName !== `${MCP_TOOL_PREFIX}define_run`) return;
			void this.prepareLabels();
			// The scope is confirmed and recorded: the planner's first round starts. The front session's
			// instructions change to "attending" with its next agent run.
			if (this.run()?.status === "active") this.rounds.onDefined();
		});
		pi.on("message_end", async (event) => this.replaceNotice((event as { message?: unknown }).message) as never);
		pi.on("message_end", async (event) => {
			this.heardUser((event as { message?: unknown }).message);
			this.activity.message((event as { message?: unknown }).message);
			// The front session's tokens and cost, per reply, while a run is live in this session (docs/DESIGN.md §19.2).
			const usage = messageUsage((event as { message?: unknown }).message);
			if (usage && this.db && this.runId && this.plannerMode()) {
				try {
					addFrontUsage(this.db, this.runId, usage, messageModel((event as { message?: unknown }).message));
				} catch {
					// usage is informational; never disturb the session
				}
			}
		});
		pi.on("model_select", async (event) => this.syncModels((event as { model?: { provider?: string; id?: string } }).model));
		pi.on("agent_start", async () => {
			this.plannerBusy = true;
			this.refresh(true);
		});
		pi.on("agent_settled", async () => {
			this.plannerBusy = false;
			this.activityRun = undefined;
			this.startingNotice = undefined;
			this.refresh(true);
		});
		// context_with_system, not context: pi gives context handlers the conversation without its system
		// messages, and when one returns a changed list it puts a single merged system message in front
		// instead of the original ones. The request then begins differently from the previous one and
		// nothing is read from the provider cache (docs/DESIGN.md §8.4). Here the system messages pass
		// through untouched, in place.
		pi.on("context_with_system" as never, (async (event: { messages: unknown[] }) => {
			const messages = guardContext(event.messages as any[], {
				hideWorkerNotifications: this.config.hideWorkerNotifications,
				workerRunIds: this.engine.workerRunIds(),
				...(this.declaredTools ? { declaredTools: this.declaredTools } : {}),
				toolNotes: this.toolNotes,
			});
			return messages ? { messages: messages as any } : undefined;
		}) as never);
		pi.on("session_before_compact", async (event, ctx) => this.onBeforeCompact(event, ctx));
	}

	// ── session lifecycle ─────────────────────────────────────────

	private async onSessionStart(ctx: ExtensionContext): Promise<void> {
		this.ctx = ctx;
		this.cwd = ctx.cwd;
		this.sessionId = ctx.sessionManager.getSessionId();
		this.reloadConfig(ctx);
		if (existsSync(join(ctx.cwd, LEGACY_DATA_DIR_NAME, "security.db")) && !existsSync(this.dbPath))
			ctx.ui.notify(
				`pi-security: review records now live in ${DATA_DIR_NAME}/. Earlier records in ${LEGACY_DATA_DIR_NAME}/ are not used; move them with: mv ${LEGACY_DATA_DIR_NAME} ${DATA_DIR_NAME}`,
				"warning",
			);

		// A web UI kept across a session replacement serves this directory only (docs/web-ui/ARCHITECTURE.md §3.4).
		await keepFor(ctx.cwd);
		// Planner rounds run as agents inside this process and reach this session through the bridge.
		setPlannerBridge(this.bridge());
		this.registerWorkerAgent();
		this.unsubs.push(this.pi.events.on(ASYNC_COMPLETE_EVENT, (payload) => void this.engine.onWorkerComplete(payload as AsyncCompletePayload)));
		this.unsubs.push(this.pi.events.on(CONTROL_EVENT, (payload) => this.engine.onControlEvent(payload)));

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
		if (!live || isPaused(live) || (live.pi_session_id === this.sessionId && intentCounts(this.db!, live.id).running === 0)) void this.engine.reapIda(live?.id, "by an earlier pi session");
		if (!live) return;
		if (isPaused(live)) {
			// Nothing runs while paused; the footer says so and resume picks it up (docs/DESIGN.md §31).
			this.runId = live.id;
			this.refresh(true);
			ctx.ui.notify(`pi-security: run #${live.id} is paused. /security-review resume [message] continues it.`, "info");
		} else if (live.pi_session_id === this.sessionId) {
			await this.enterMode(live);
			await this.engine.reconcileWorkers();
			// The time of a scheduled pause passed while pi was not running: the run pauses now, before anything starts.
			if (pauseDue(live)) await this.checkScheduledPause();
			// The run went on without this session for a while: a round reads where it stands.
			else if (live.status !== "scoping") this.rounds.trigger({ notice: "pi was started again while the run was in progress. Read the run state: intents may have ended meanwhile.", force: true });
		} else {
			ctx.ui.notify(`pi-security: run #${live.id} is ${live.status} in another session. Use /security-review resume to continue it here.`, "info");
		}
	}

	/** Read pi-security.json again (session start, resume). Returns the settings used until now. */
	private reloadConfig(ctx: Pick<ExtensionContext, "cwd" | "isProjectTrusted" | "ui"> | undefined = this.ctx): PiSecurityConfig {
		const previous = this.config;
		const projectDir = ctx?.isProjectTrusted() ? join(ctx.cwd, CONFIG_DIR_NAME) : undefined;
		const loaded = loadConfig(getAgentDir(), projectDir);
		this.config = loaded.config;
		for (const w of loaded.warnings) ctx?.ui.notify(w, "warning");
		return previous;
	}

	/** The settings a run takes from pi-security.json and keeps as its own (see RunSettings). */
	private runSettings(): RunSettings {
		return { autoMode: this.config.autoMode, sandbox: this.config.sandbox, outputLanguage: this.config.outputLanguage };
	}

	/**
	 * Resume or continue a run with pi-security.json read again (docs/DESIGN.md §31), so that what the user
	 * changed while the run was paused applies: worker settings to every worker started from now on
	 * (a paused worker launched with other settings is replaced, not revived), and the run's own settings
	 * (autoMode, sandbox, outputLanguage) when the file changed them since the run last took them. What the
	 * user switched for the run alone (/security-review auto on|off) stays while the file does not change.
	 * Returns what changed for the run, for the planner. Throws, leaving the run as it was, when the file
	 * turns the sandbox on and it cannot start.
	 */
	private async applySettings(db: Db, run: RunRow, ui: Pick<ExtensionContext, "ui">["ui"]): Promise<string[]> {
		const previous = this.reloadConfig();
		const config = this.config;
		// Worker agents carry workerModel, workerThinking, workerTimeoutMinutes, workerExtensions.
		this.registerWorkerAgent();
		// The sandbox was started with the proxy, bubblewrap and CA settings: it starts again with the new ones
		// (enterMode), while none of this run's workers can be using it.
		const sandboxInputs = (c: PiSecurityConfig) => JSON.stringify([c.upstreamProxy ?? null, c.sandboxBwrapPath ?? null, c.targetCaCerts]);
		if (this.sandboxStarted && sandboxInputs(previous) !== sandboxInputs(config) && intentCounts(db, run.id).running === 0) {
			await this.sandbox?.stop();
			this.sandboxStarted = false;
		}
		const later = [previous.panelShortcut !== config.panelShortcut ? "panelShortcut" : "", previous.webPort !== config.webPort && currentWebServer(this.cwd) ? "webPort" : ""].filter(Boolean);
		if (later.length) ui.notify(`pi-security: ${later.join(" and ")} take${later.length === 1 ? "s" : ""} effect after /reload.`, "info");

		const enforcement = getEnforcement(db, run.id);
		const language = getRunLanguage(db, run.id);
		// A run made before runs kept their settings: what its record shows.
		const taken = getRunSettings(db, run.id) ?? {
			autoMode: !!run.auto_mode,
			sandbox: !(enforcement?.sandbox === "disabled" && enforcement.reason === SANDBOX_SETTING_OFF),
			outputLanguage: language?.fixed ? language.name : "auto",
		};
		const changes: string[] = [];
		if (config.sandbox !== taken.sandbox) {
			const disabled = enforcement?.sandbox === "disabled";
			if (!config.sandbox && !disabled) {
				setEnforcement(db, run.id, { sandbox: "disabled", reason: SANDBOX_SETTING_OFF, ...(enforcement?.upstream ? { upstream: enforcement.upstream } : {}) });
				ui.notify(
					`pi-security: run #${run.id} now runs WITHOUT the sandbox ("sandbox": false in pi-security.json). Bash commands of the planner and workers are not restricted by the approved policy; its rules reach them only as instructions to the model.`,
					"warning",
				);
				changes.push("the sandbox is now OFF (\"sandbox\": false): bash commands and the browser are not restricted by the approved rules, so keep to them yourself");
			} else if (config.sandbox && disabled) {
				let failure = await this.ensureSandbox();
				if (!failure) failure = await this.sandbox!.selfTest();
				const policy = getPolicy(db, run.id)?.policy;
				if (!failure && policy && browserAllowed(policy) && this.browserReady().ok) failure = await this.browserTest(this.sandbox, needsInspection(policy));
				if (failure)
					throw new Error(
						`run #${run.id} was not resumed: pi-security.json turns the sandbox on, but it cannot start (${failure}). ${sandboxHelp(failure)} Or set "sandbox": false again.`,
					);
				this.sandboxFailure = undefined;
				setEnforcement(db, run.id, { sandbox: "enforced", ...(this.upstreamDescription ? { upstream: this.upstreamDescription } : {}) });
				ui.notify(`pi-security: run #${run.id} now runs in the sandbox ("sandbox": true in pi-security.json).`, "info");
				changes.push("the sandbox is now ON: bash commands and the browser are restricted by the approved rules");
			}
		}
		if (config.autoMode !== taken.autoMode && setRunAuto(db, run.id, config.autoMode)) {
			this.userAway = false;
			this.autoTries = 0;
			if (config.autoMode) this.warnAutoModel({ ui }, run.id);
			else this.autoStop();
			ui.notify(`pi-security: auto mode is now ${config.autoMode ? "on" : "off"} for run #${run.id} ("autoMode": ${config.autoMode} in pi-security.json).`, "info");
			changes.push(config.autoMode ? "auto mode is now on: the user may be away" : "auto mode is now off: the user answers requests themselves");
		}
		if (config.outputLanguage !== taken.outputLanguage) {
			const next = config.outputLanguage === "auto" ? (language ? { name: language.name, fixed: false } : undefined) : { name: config.outputLanguage, fixed: true };
			if (next) {
				setRunLanguage(db, run.id, next);
				if (next.name !== language?.name) changes.push(`records and reports are written in ${next.name} from now on`);
			}
		}
		setRunSettings(db, run.id, this.runSettings());
		return changes;
	}

	private onShutdown(): void {
		void this.sandbox?.stop();
		this.sandbox = undefined;
		this.sandboxStarted = false;
		this.bashRegistered = false;
		if (this.poller) clearInterval(this.poller);
		if (this.footerClear) clearTimeout(this.footerClear);
		this.poller = this.footerClear = undefined;
		this.stopSpinner();
		this.rounds.shutdown();
		this.autoStop();
		this.delegation.dispose();
		setPlannerBridge(undefined);
		for (const u of this.unsubs.splice(0)) u();
		this.agentRegistration?.dispose();
		this.agentRegistration = undefined;
		this.browserAgentRegistration?.dispose();
		this.browserAgentRegistration = undefined;
		for (const r of this.idaAgentRegistrations.values()) r.dispose();
		this.idaAgentRegistrations.clear();
		this.engine.shutdown();
		this.panelOpen?.();
		try {
			this.db?.close();
		} catch {
			// ignore
		}
		this.db = undefined;
		this.runId = undefined;
		this.mcpRegistered = false;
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
				join(fileURLToPath(new URL("..", import.meta.url)), "child", "worker-ext.ts"),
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
		this.engine.enter(run, blockCursor(this.db!, run.id).maxId);
		this.rounds.enter(run);
		this.ensureRequestFile(run);
		if (this.footerClear) clearTimeout(this.footerClear);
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
		this.syncModels();
		this.refresh(true);
		// Requests of the planner an earlier pi session did not get to show.
		for (const req of pendingRequests(this.db!, run.id)) if (req.asked_by === "planner") this.announceRequest(req);
		// A run in this session starts the web UI too (docs/web-ui/ARCHITECTURE.md §3.2).
		await this.openWeb("run");
	}

	/**
	 * The web UI of this directory for the control panel: its addresses, whether this session's server
	 * or another pi session's serves it.
	 */
	private webEntry(): WebEntry | undefined {
		const own = currentWebServer(this.cwd);
		if (own) {
			const links = own.accessLinks();
			return { url: links.local, network: links.network };
		}
		const record = readWebRecord(this.cwd);
		if (!record || record.pid === process.pid) return undefined;
		try {
			process.kill(record.pid, 0);
		} catch {
			return undefined; // a record left behind by a pi that ended without removing it
		}
		const links = accessLinks(record.port);
		return { url: links.local, network: links.network, pid: record.pid };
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
	 * the user its addresses. Runs are not needed: the page reads the records already here.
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
		const links = result.kind === "elsewhere" ? accessLinks(result.port) : result.server.accessLinks();
		if (result.kind === "elsewhere" && how === "run") return;
		const who = result.kind === "elsewhere" ? ` (served by another pi session, pid ${result.pid})` : result.kind === "started" ? " started" : "";
		ui?.notify(`pi-security web UI${who}:\n${linksText(links)}\n${LINK_NOTE}`, "info");
		if (how === "open") openInBrowser(links.local);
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

	/** The front session's request_policy_approval: check the draft, ask the user, and store what was approved. */
	async requestPolicyApproval(params: { rules?: unknown; advisories?: unknown; reason?: unknown }, ctx: ExtensionContext): Promise<Record<string, unknown>> {
		if (!ctx?.hasUI) throw new ReviewError("policy approval needs an interactive session");
		const result = await this.decidePolicy(await this.preparePolicy(params), ctx, "front");
		const run = this.run();
		if (result.approved === true && run && run.status !== "scoping")
			this.rounds.trigger({
				notice: `${result.answered_by ? "Auto mode's reviewer approved, in the user's place," : "The user approved"} policy v${result.version} (requested through the user's session). It is in force for every worker; tell running workers with steer_intent if it matters to their work.`,
			});
		return result;
	}

	/** Check a policy draft against the run and this machine, and render what the user is to decide on. Throws when the draft cannot be approved. */
	private async preparePolicy(params: { rules?: unknown; advisories?: unknown; reason?: unknown }) {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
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
		return { db, run, reason, policy, previous, version, body, proxyNote, browserNote, idaNote, tunnelNotes };
	}

	/** Show a prepared policy to the user and store it when approved. */
	private async decidePolicy(prepared: Awaited<ReturnType<SecurityReviewController["preparePolicy"]>>, ctx: ExtensionContext, askedBy: "planner" | "front"): Promise<Record<string, unknown>> {
		const { db, run, reason, policy, previous, version, body, proxyNote, browserNote, idaNote, tunnelNotes } = prepared;
		const question = "Approve this policy? It takes effect immediately for this session and every worker of this run.";
		const key = `policy-${version}`;
		this.askOpen.add(key);
		this.refresh(true);
		let approved = false;
		let feedback = "";
		let via: "pi" | "web" | "auto" = "pi";
		let autoReason = "";
		const changes = previous ? ruleChanges(previous.policy, policy) : [];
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
				auto: { review: "rules", askedBy },
				web: {
					who: "Rules of engagement",
					title: `Approve policy version ${version}?`,
					lead: reason,
					text: "",
					// A new version shows what changes; the whole policy is one click away.
					...(changes.length ? { rules: changes, allRules: policy.rules.map((r) => askRule(r)) } : { rules: policy.rules.map((r) => askRule(r)) }),
					advisories: policy.advisories.filter((a) => !policy.advisories_off.includes(a)),
					warnings: [proxyNote, browserNote, idaNote, ...tunnelNotes].filter((n): n is string => !!n).map((n) => n.replace(/^(Warning|Note): /, "")),
					note: "An approved policy takes effect at once for this session and every worker of this run.",
					labels: ["Approve", "Reject"],
				},
			});
			approved = answer.choice === 0;
			feedback = answer.feedback ?? "";
			via = answer.via ?? "pi";
			autoReason = via === "auto" ? (answer.reason ?? "") : "";
		} finally {
			this.askOpen.delete(key);
		}
		// Answered by auto mode's reviewer: said to the one who asked, with its reason.
		const byAuto = via === "auto" ? { answered_by: "auto mode's reviewer, in the place of the user, who did not answer", ...(autoReason ? { reason: autoReason } : {}) } : {};
		if (!approved) {
			addEvent(db, run.id, "policy_rejected", "user", `policy draft v${version} rejected${feedback ? `: ${truncate(feedback, 200)}` : ""}`);
			this.refresh(true);
			return {
				approved: false,
				feedback: feedback || "(no feedback given)",
				...byAuto,
				in_force: previous ? `version ${previous.version}` : "none (all connections are refused)",
				next:
					via === "auto"
						? "Nothing changed. Request the rules again without what the feedback names; do not request the same rules again."
						: "Nothing changed. Revise the rules with the user's feedback and call request_policy_approval again, or ask the user what they want.",
			};
		}
		// The run ended while the dialog was open: there is nothing left to enforce the policy on.
		if (!isLive(getRun(db, run.id))) return { approved: false, feedback: "the run has ended", in_force: "none", next: "Nothing changed." };
		const saved = savePolicy(db, run.id, policy, reason, { method: via === "web" ? "web" : via === "auto" ? "auto" : "ui.confirm", at: nowIso(), digest: createHash("sha256").update(`${body}\n\n${question}`).digest("hex") });
		// Which IDA and ida-mcp the workers use, for the record (docs/DESIGN.md §34.3).
		if (idaNote) addEvent(db, run.id, "ida_allowed", "system", idaNote.replace(/^Note: /, ""));
		this.refresh(true);
		return {
			approved: true,
			version: saved,
			...byAuto,
			policy: renderPolicy(policy),
			...(tunnelNotes.length ? { warnings: tunnelNotes.map((n) => n.replace(/^Warning: /, "")) } : {}),
			next:
				run.status === "scoping"
					? "Call define_run once the scope and goals are confirmed. Bash commands now follow this policy."
					: "The new policy is in force for every worker, and the planner is told in its next round.",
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
	async requestUserLogin(params: { name?: unknown; url?: unknown; reason?: unknown; check_url?: unknown }, ctx: ExtensionContext): Promise<Record<string, unknown>> {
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
		const checkUrl = String(params?.check_url ?? "").trim();
		if (checkUrl && !/^https?:\/\//i.test(checkUrl)) throw new ReviewError("check_url must start with http:// or https://");
		const available = this.browserLogin ? { ok: true as const } : loginBrowserAvailability(this.config.browserLoginChannel);
		if (!available.ok) throw new ReviewError(`the login browser is not available: ${available.reason}`);
		const disabled = getEnforcement(db, run.id)?.sandbox === "disabled";
		if (!disabled && (!this.sandboxStarted || !this.sandbox)) throw new ReviewError(`the sandbox is not running (${this.sandboxFailure ?? "not started"})`);
		const placement = loginPlacement(this.config.browserLoginChannel, !disabled);
		if (placement.where === "refused") throw new ReviewError(`the login browser cannot be opened: ${placement.reason}. Tell the user.`);
		const canObserve = !disabled && attributionPatched();
		const stateFile = relative(this.cwd, join(loginsDir(this.runDir(run.id)), `${name}.json`));
		// What was asked, repeated in the dialogs shown while the window is open: the user is in the browser by
		// then and may no longer remember which account to log in with.
		const requested = [
			`Account and purpose: ${reason}`,
			`Login page: ${url}`,
			...(checkUrl ? [`Check page: ${checkUrl} (opened after Done)`] : []),
			`Saved as: ${name} (${stateFile})`,
		].join("\n");
		// Auto mode: a login went unanswered and the user has not shown up since. Nobody is asked again.
		const away = (): Record<string, unknown> => ({
			saved: false,
			away: true,
			note: `Nobody answered the login request within ${this.config.autoModeWaitSeconds} s (auto mode: the user is away). A login by the user is not possible for now.`,
		});
		if (this.userAway && this.autoOn()) {
			addEvent(db, run.id, "auto_decision", "auto", `login "${name}": not asked, the user is away`);
			return away();
		}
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
					...(checkUrl ? [`After you choose Done, the window opens ${checkUrl} to check that the session is logged in; if it is not, you can go back to the window.`] : []),
					`When you have logged in, choose Done here. pi-security saves the cookies and storage to ${stateFile} for the workers and closes the window.`,
				].join("\n"),
				question: "Open the login window?",
				choices: canObserve ? [...LOGIN_CHOICES] : YES_NO,
				cancel: canObserve ? 2 : 1,
				// Only the user can log in: when they do not answer, the login is not possible for now.
				auto: { answer: { choice: canObserve ? 2 : 1, reason: "Nobody was there to log in." } },
				web: {
					who: "Login",
					title: `Open a login window for "${name}"?`,
					lead: reason,
					text: "",
					facts: [["Login page", url], ...(checkUrl ? ([["Checked with", checkUrl]] as Array<[string, string]>) : []), ["Saved as", stateFile]],
					note: `The window opens on the machine pi runs on, and only you control it. ${
						disabled ? "This run has no sandbox: its connections are not restricted." : `Its connections follow policy v${pv!.version}.`
					} Choose Done here when you have logged in.`,
					...(canObserve
						? {
								labels: ["Open, and let other hosts through", "Open with the policy's rules only", "Do not open"],
								descriptions: [
									"Hosts no rule covers (an identity provider, CDNs) are let through for this window only and recorded. Afterwards you are asked once which of them workers may reach.",
									"Such hosts are refused; the login may not complete.",
									"",
								],
								quiet: [2],
							}
						: { labels: ["Open the window", "Do not open"] }),
				},
			});
			const observe = canObserve && consent.choice === 0;
			if (consent.via === "auto") {
				this.userAway = true;
				return away();
			}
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
				...(checkUrl
					? {
							checkUrl,
							onCheckFailed: async (check: LoginCheck) =>
								(["retry", "save", "cancel"] as const)[
									(
										await this.ask(ctx, {
											title: `pi-security: "${name}" does not look logged in`,
											body: [
												`The page only a logged-in user can open (${check.url}) ${check.final_url ? `ended at ${check.final_url}${check.title ? ` ("${check.title}")` : ""}` : "could not be read (was the window closed?)"}.`,
												"A state saved now would most likely be a session that is not logged in, and workers could not use it.",
												"",
												requested,
											].join("\n"),
											question: "What now?",
											choices: ["Back to the window (log in, then choose Done again)", "Save anyway", "Cancel the login"],
											vertical: true,
											cancel: 2,
											web: {
												who: "Login",
												title: `"${name}" does not look logged in`,
												lead: "A state saved now would most likely be a session that is not logged in, and workers could not use it.",
												text: "",
												facts: [
													["Check page", check.url],
													["Ended at", check.final_url ? `${check.final_url}${check.title ? ` ("${check.title}")` : ""}` : "could not be read (was the window closed?)"],
												],
												labels: ["Back to the window", "Save anyway", "Cancel"],
											},
										})
									).choice ?? 2
								]!,
						}
					: {}),
				node: nodeBinary(),
				waitForUser: async () => {
					const answer = await this.ask(ctx, {
						title: `pi-security: log in as "${name}"`,
						body: `${requested}\n\nLog in in the browser window that opened. Choose Done when the logged-in page is shown, or Cancel to close the window without saving. When the login failed (for example the site answered 429 Too Many Requests), choose "Report a problem" to close the window without saving and tell the planner what happened. The window closes on its own after ${this.config.browserLoginTimeoutMinutes} min.`,
						choices: ["Done", "Cancel", "Report a problem"],
						cancel: 1,
						feedback: { choice: 2, prompt: "What happened? (passed to the planner)", required: true },
						web: {
							who: "Login",
							title: `Log in as "${name}" in the browser window`,
							lead: "Choose Done when the logged-in page is shown. The cookies and storage are then saved for the workers.",
							text: "",
							facts: [["Account", reason], ["Login page", url]],
							note: `When the login failed, report the problem: the window closes without saving and the planner is told. The window closes on its own after ${this.config.browserLoginTimeoutMinutes} min.`,
							labels: ["Done", "Cancel", "Report a problem…"],
						},
					});
					if (answer.choice === 0) return true;
					return answer.choice === 2 && answer.feedback ? { message: answer.feedback } : false;
				},
			});
			const cookies = result.cookies.map((c) => `${c.domain} (${c.count})`).join(", ") || "none";
			const target = (o: { host: string; port?: number }) => `${o.host}${o.port !== undefined ? `:${o.port}` : ""}`;
			const check = result.check;
			// Right after the name: an event's summary is cut at 300 characters, and the run state reads the check from it.
			const checkText = check ? (check.passed ? ", logged-in check passed" : `, logged-in check FAILED (ended at ${check.final_url || "an unreadable page"})`) : "";
			const observedText = observe
				? `; hosts outside the policy were let through for this window only (the user's choice): ${result.observed.length ? result.observed.map(target).join(", ") : "none reached"}`
				: "";
			addEvent(
				db,
				run.id,
				result.saved ? "user_login" : "user_login_failed",
				"user",
				result.saved
					? `login "${name}" at ${url} saved${checkText}: cookies ${cookies}, ${result.origins} origin(s) with storage${result.refused.length ? `; refused: ${result.refused.length}` : ""}; the window ran ${disabled ? "without a sandbox" : result.placement === "sandbox" ? "inside the OS sandbox" : "outside the OS sandbox, with the rules applied through its proxy setting"}${observedText}`
					: `login "${name}" not saved: ${result.note ?? ""}${checkText.replace(/^, /, "; ")}${observedText}`,
			);
			this.refresh(true);
			return {
				saved: result.saved,
				...(check ? { logged_in: check.passed, check } : result.saved ? { logged_in: "not checked (no check_url)" } : {}),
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
					!result.saved
						? "Nothing was saved. Ask the user how to continue."
						: check && !check.passed
							? "The state was saved at the user's choice, but the logged-in check FAILED: it is most likely not a logged-in session. Do not rely on it; tell the user, and ask for the login again when they are ready."
							: check
								? "Workers see this login in get_assignment (user_logins). Mention it in the intents that need it."
								: "Workers see this login in get_assignment (user_logins). It was not checked: no check_url was given, so whether the session is logged in is unknown until a worker loads it.",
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
		if (run.status !== "scoping")
			this.rounds.trigger({ notice: `The user changed the rules of engagement in the control panel (now policy v${version}): ${lines.join("; ")}. The change is already in force for every worker. Tell running workers with steer_intent if it matters to their work.` });
		this.refresh(true);
		return { version };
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
		this.refresh(true);
		// A run chosen in the control panel stays in the footer: it is what /security-review continue reopens.
		if (this.chosenRunId === undefined) this.footerClear = setTimeout(() => this.clearFooter(), 30_000);
	}

	/**
	 * The language the front session's prompt names. With outputLanguage "auto" the scoping phase names
	 * none: the session follows the user and declares the language in define_run.
	 */
	private plannerLanguage(phase: FrontPhase): string | undefined {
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

	/** The front session's prompt section and tool selection for one agent run (see before_agent_start). */
	private applyPromptState(opts: { sections: Record<string, string | undefined>; selectedTools: string[] }, planner: boolean): void {
		const phase = planner ? this.plannerPhase() : undefined;
		this.promptPhase = phase;
		if (phase)
			opts.sections[PLANNER_SECTION_KEY] = frontPrompt(this.plannerLanguage(phase), phase, this.browserState(), !!this.webTools?.tools.length, this.detectedLanguage(), this.idaState());
		else if (opts.sections[PLANNER_SECTION_KEY] !== undefined) delete opts.sections[PLANNER_SECTION_KEY];
		const ownTools = [...PLANNER_TOOL_NAMES, ...CONTROL_TOOLS, CONFIRM_TOOL];
		// request_user_login only while the policy allows the browser.
		const db = this.db;
		const run = this.run();
		const browser = !!db && !!run && browserAllowed(getPolicy(db, run.id)?.policy);
		const attending = browser ? ATTENDING_TOOLS : ATTENDING_TOOLS.filter((t) => !BROWSER_CONTROL_TOOLS.includes(t));
		const { selected, removed } = selectTools({
			selected: opts.selectedTools,
			planner,
			tools: this.pi.getAllTools() as never,
			ownTools,
			phaseTools: phase === "attending" ? attending : SCOPING_TOOLS,
			ownPrefix: MCP_TOOL_PREFIX,
			extraPlannerTools: [],
			// IDA tools of other extensions or MCP servers are taken away while the run is live (docs/DESIGN.md §34.7),
			// and so are question tools of other extensions: the user is asked through pi-security's own dialogs.
			plannerDenied: ["edit", "write", ...FOREIGN_ASK_TOOLS, ...this.pi.getAllTools().map((t) => t.name).filter(isForeignIdaTool)],
			removed: this.removedTools,
		});
		opts.selectedTools = selected;
		this.removedTools = removed;
		this.declaredTools = planner ? new Set(selected) : undefined;
	}

	/** The front session's phase in the live run: scoping until define_run records the confirmed scope, then attending. */
	private plannerPhase(): FrontPhase {
		const run = this.run();
		if (run?.status !== "scoping") return "attending";
		// A reopened run that was scoped before only adds to its scope and goals (docs/DESIGN.md §32).
		return run.scope_confirmed_at && this.db && pendingContinuation(this.db, run.id) ? "continuing" : "scoping";
	}

	private async onCommand(args: string, ctx: ExtensionCommandContext): Promise<void> {
		this.ctx = ctx;
		const text = args.trim();
		if (!text) {
			ctx.ui.notify("Usage: /security-review <request> | pause [in <time> | at <hh:mm> | cancel] | resume [message] | continue <message> | stop | auto [on | off] | report | runs | web [open | stop]", "info");
			return;
		}
		try {
			if (text === "stop") return await this.stopRun(ctx);
			if (text === "pause") return await this.pauseRun(ctx);
			if (text.startsWith("pause ")) return this.schedulePause(ctx, text.slice("pause".length).trim());
			if (text === "auto" || /^auto\s+(on|off)$/.test(text)) return this.autoCommand(ctx, text === "auto" ? undefined : text.endsWith("on"));
			if (text.startsWith("auto ")) throw new Error("use /security-review auto on, /security-review auto off, or /security-review auto to see which it is");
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
					web: { title: `Overwrite ${CONSOLIDATED_REPORT_FILE}?`, lead: `${target} exists and was not written by pi-security. The consolidated report would replace it.`, text: "", labels: ["Overwrite", "Keep the file"], danger: [0] },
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

	/** What a run needs before the planner starts: the user, pi-subagents, and the worker agent. */
	private async checkPrerequisites(ctx: ExtensionCommandContext): Promise<void> {
		if (!ctx.hasUI) throw new Error("/security-review needs an interactive session (scope confirmation requires the user)");
		if (!(await this.engine.subagents.available())) throw new Error("pi-subagents is not available. Install it with: pi install npm:pi-subagents");
		if (!this.agentRegistration) this.registerWorkerAgent();
		if (!this.agentRegistration) throw new Error(`cannot register the security-worker agent: ${this.agentError}`);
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
		await this.applySettings(db, target, ctx.ui);
		const { status } = continueRun(db, target.id, { message, sessionId: this.sessionId });
		const run = getRun(db, target.id)!;
		await this.enterMode(run);
		await ctx.waitForIdle();
		ctx.ui.notify(
			`pi-security: run #${run.id} (${target.status}) continued in this session.${
				status === "scoping" && target.scope_confirmed_at
					? " What your message adds is drafted and shown to you for confirmation; /security-review stop before then leaves the run as it was."
					: ""
			}`,
			"info",
		);
		const content = this.numberingNote(run.id) + continueMessage({ runId: run.id, previous: target.status, withMessage: !!message, scoped: !!target.scope_confirmed_at, overview: renderOverviewText(db, run.id) });
		// A stopped run continued without an instruction goes straight back to work: the planner's next round starts.
		if (status === "active")
			this.rounds.trigger({ notice: "The user continued this run after it was stopped. Intents the stop cancelled are not restarted: dispatch again what is still needed.", force: true });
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
				web: {
					title: "Continue without the sandbox?",
					lead: `The sandbox is unavailable: ${failure}. Bash commands of this review (this session's and the workers') will not be restricted by the approved policy; its rules reach them only as instructions to the model.`,
					text: "",
					note: `To enable it: ${sandboxHelp(failure)}`,
					labels: ["Continue without it", "Do not start"],
					danger: [0],
				},
			});
			if (answer.choice !== 0) throw new Error(`run not started: the sandbox is unavailable (${failure}). ${sandboxHelp(failure)}`);
		}
		this.sandboxFailure = undefined;
		// The run's language (docs/DESIGN.md §25): the setting, or with "auto" what the request is written in until define_run names it.
		const fixed = this.config.outputLanguage !== "auto";
		const run = createRun(db, { request, sessionId: this.sessionId, language: { name: fixed ? this.config.outputLanguage : detectLanguageName(request), fixed }, auto: this.autoNext ?? this.config.autoMode });
		this.chosenRunId = undefined;
		setRunSettings(db, run.id, this.runSettings());
		setEnforcement(db, run.id, {
			sandbox: failure ? "disabled" : "enforced",
			...(failure ? { reason: failure } : {}),
			...(this.upstreamDescription ? { upstream: this.upstreamDescription } : {}),
		});
		mkdirSync(join(this.runDir(run.id), "intents"), { recursive: true });
		if (run.auto_mode) this.warnAutoModel(ctx, run.id);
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
		const choice =
			options[
				(
					await this.ask(ctx, {
						title: `Stop security review run #${live.id}?`,
						body: "",
						choices: options,
						vertical: true,
						cancel: 2,
						web: {
							title: `Stop run ${live.id}?`,
							lead: "Its workers are stopped at once. A kept run gets a partial report and can be continued later; a deleted run is removed with its records.",
							labels: ["Stop and keep", "Stop and delete", "Keep running"],
							danger: [1],
						},
					})
				).choice ?? 2
			];
		if (choice !== keep && choice !== discard) return;
		if (choice === discard) {
			const answer = await this.ask(ctx, {
				title: `Delete run #${live.id}?`,
				body: this.deletionMessage(live.id),
				question: "Delete this run?",
				choices: YES_NO,
				initial: 1,
				cancel: 1,
				web: { title: `Delete run ${live.id}?`, lead: this.deletionMessage(live.id), text: "", labels: ["Delete", "Keep the run"], danger: [0] },
			});
			if (answer.choice !== 0) return;
		}
		if (this.runId !== live.id) {
			this.runId = live.id;
		}
		// Stop means now: no further round starts, and the round and the turn in progress are stopped
		// instead of being left to finish. finishRun stops every worker at once.
		this.engine.finishing = true;
		this.rounds.stop(true);
		if (!ctx.isIdle()) ctx.abort();
		if (choice === keep) {
			await this.engine.finishRun("aborted", "stopped by user", false);
			return;
		}
		await this.engine.finishRun("aborted", "stopped and deleted by user", false, { discard: true });
		ctx.ui.notify(this.removeRun(live.id), "info");
	}

	/**
	 * Stop a reopened run before the user confirmed what the instruction adds: it goes back to how it
	 * ended, report included (docs/DESIGN.md §32).
	 */
	private async cancelContinuing(ctx: ExtensionCommandContext, runId: number, previous: string): Promise<void> {
		const back = `Cancel the continuation (run #${runId} stays ${previous})`;
		const options = [back, "Keep going"];
		const choice = options[(await this.ask(ctx, {
					title: `Stop security review run #${runId}?`,
					body: "",
					choices: options,
					vertical: true,
					cancel: 1,
					web: { title: `Cancel the continuation of run ${runId}?`, lead: `The run goes back to ${previous}, as it was before /security-review continue. Its report is unchanged.`, labels: ["Cancel the continuation", "Keep going"] },
				})).choice ?? 1];
		if (choice !== back) return;
		this.runId = runId;
		this.engine.finishing = true;
		this.rounds.stop(true);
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

	/**
	 * Ask in pi and, through the open_asks table, in the web UI's window (src/core/asks.ts). The answer
	 * that comes first is the answer; the dialog in pi closes when the page answered.
	 */
	private async ask(ctx: any, asked: DialogSpec): Promise<DialogResult> {
		const db = this.db;
		const wait = this.autoWaitMs ?? this.config.autoModeWaitSeconds * 1000;
		// Auto mode: the question says when it is answered without the user (docs/DESIGN.md §36).
		let autoAt = asked.auto && this.autoOn() ? Date.now() + wait : undefined;
		const spec: DialogSpec = autoAt !== undefined ? { ...asked, autoNote: `Auto mode: answered automatically when nobody answers within ${Math.round(wait / 1000)} s.` } : asked;
		let id: number | undefined;
		try {
			if (db) id = createAsk(db, { ...askView(spec, this.runId), ...(autoAt !== undefined ? { auto_at: new Date(autoAt).toISOString() } : {}) });
		} catch {
			// the question is still asked in pi
		}
		let dismiss: ((result: DialogResult) => void) | undefined;
		const local = this.askInPi(ctx, spec, (d) => (dismiss = d)).then((result) => ({ result, via: "pi" as const }));
		if (!db || id === undefined) return (await local).result;
		const ask = id;
		const fromWeb = (): DialogResult | undefined => {
			const a = getAsk(db, ask);
			if (a?.state !== "answered" || a.via !== "web" || !a.answer || a.answer.choice === null) return undefined;
			return { choice: a.answer.choice, ...(a.answer.feedback !== undefined ? { feedback: a.answer.feedback } : {}), via: "web" };
		};
		let timer: ReturnType<typeof setInterval> | undefined;
		let deciding = false;
		let autoFailed = 0;
		const remote = new Promise<{ result: DialogResult; via: "web" | "auto" }>((resolve) => {
			timer = setInterval(() => {
				try {
					const result = fromWeb();
					if (result) return resolve({ result, via: "web" });
					if (!asked.auto || deciding) return;
					// Auto mode may be switched during the question: the wait starts when it is switched on.
					const on = this.autoOn() && autoFailed < AUTO_REVIEW_TRIES;
					if (on && autoAt === undefined) setAskAutoAt(db, ask, new Date((autoAt = Date.now() + wait)).toISOString());
					else if (!on && autoAt !== undefined) setAskAutoAt(db, ask, (autoAt = undefined));
					if (autoAt === undefined || Date.now() < autoAt) return;
					deciding = true;
					void this.autoAnswer(spec)
						.catch(() => undefined)
						.then((answer) => {
							deciding = false;
							if (answer && this.autoOn()) return resolve({ result: { ...answer, via: "auto" }, via: "auto" });
							// No verdict: the question stays open, and the reviewer is tried again after another wait.
							autoFailed++;
							autoAt = undefined;
							try {
								setAskAutoAt(db, ask, undefined);
							} catch {
								// the database was closed with the session
							}
						});
				} catch {
					// database busy or closed: the dialog in pi still answers
				}
			}, Math.min(ASK_POLL_MS, Math.max(10, wait / 4)));
			timer.unref?.();
		});
		try {
			const first = await Promise.race([local, remote]);
			if (first.via === "web") {
				this.userAway = false;
				dismiss?.(first.result);
				return first.result;
			}
			if (first.via === "auto") {
				const r = first.result;
				// The user answered in the same moment: their answer stands.
				if (!answerAsk(db, ask, { choice: r.choice ?? null, ...(r.feedback !== undefined ? { feedback: r.feedback } : {}), ...(r.reason ? { reason: r.reason } : {}) }, "auto")) {
					dismiss?.(fromWeb() ?? r);
					return fromWeb() ?? (await local).result;
				}
				dismiss?.(r);
				const label = r.choice !== undefined ? (spec.web?.labels?.[r.choice] ?? spec.choices[r.choice]) : "no answer";
				if (this.runId) addEvent(db, this.runId, "auto_decision", "auto", truncate(`${spec.web?.title ?? spec.question ?? spec.title}: ${label}${r.reason ? `. ${r.reason}` : ""}`, 900));
				this.ctx?.ui.notify(`pi-security auto mode answered "${truncate(spec.web?.title ?? spec.title, 100)}": ${label}.${r.reason ? ` ${truncate(r.reason, 300)}` : ""}`, "info");
				return r;
			}
			this.userAway = false;
			// Answered in pi; when the page answered in the same moment, its answer was recorded first and stands.
			if (!answerAsk(db, ask, { choice: first.result.choice ?? null, ...(first.result.feedback !== undefined ? { feedback: first.result.feedback } : {}) }, "pi")) return fromWeb() ?? first.result;
			return { ...first.result, via: "pi" };
		} finally {
			if (timer) clearInterval(timer);
			try {
				closeAsk(db, ask);
			} catch {
				// the database was closed with the session
			}
		}
	}

	// ── auto mode (docs/DESIGN.md §36) ────────────────────────────

	/**
	 * Auto mode answers for the user: it is on for the live run, and the scope and the first rules are
	 * confirmed (a continued run that waits for what its instruction adds counts too).
	 */
	private autoOn(): boolean {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || !run.auto_mode) return false;
		return run.status !== "scoping" || (!!run.scope_confirmed_at && !!pendingContinuation(db, run.id));
	}

	/** The answer auto mode gives to a question nobody answered: a fixed one, or the reviewer's. Undefined: none. */
	private async autoAnswer(spec: DialogSpec): Promise<DialogResult | undefined> {
		const auto = spec.auto;
		const db = this.db;
		const run = this.run();
		if (!auto || !db || !run) return undefined;
		if ("answer" in auto) return auto.answer;
		const complete = this.autoJudgeFn ?? this.autoModelCall();
		if (!complete) return undefined;
		const fb = spec.feedback;
		const options: AutoOption[] = spec.choices.map((c, i) => ({
			label: spec.web?.labels?.[i] ?? c,
			...(spec.web?.descriptions?.[i] ? { description: spec.web.descriptions[i] } : {}),
			...(fb?.choice === i ? { typed: fb.required ? ("required" as const) : ("optional" as const) } : {}),
		}));
		const verdict = await autoJudge(complete, autoContext(db, run.id, auto.askedBy === "front" ? this.lastUserText : undefined), {
			kind: auto.review,
			askedBy: auto.askedBy,
			body: spec.body || spec.web?.text || "",
			...(spec.question ? { question: spec.question } : {}),
			options,
		});
		if (!verdict) return undefined;
		const typed = fb?.choice === verdict.choice;
		return { choice: verdict.choice, ...(typed ? { feedback: verdict.note } : {}), reason: typed || !verdict.note ? verdict.reason : `${verdict.reason} ${verdict.note}` };
	}

	/**
	 * Fold a run's older settled work into digests (src/core/digest.ts), with the planner's model writing
	 * their bodies. Never while the run is paused or ending; a failed model call leaves a list of the records.
	 */
	private async foldSettled(runId: number): Promise<boolean> {
		const db = this.db;
		const run = db ? getRun(db, runId) : undefined;
		if (!db || !run || !isLive(run) || isPaused(run) || this.engine.finishing) return false;
		const language = getRunLanguage(db, runId)?.name;
		const complete = this.digestComplete ?? this.plannerModelCall();
		const result = await foldSettledWork(db, runId, {
			...(complete ? { complete, system: digestSystemPrompt(language) } : {}),
			...(language ? { language } : {}),
			usage: (usage, model) => {
				try {
					addPlannerUsage(db, runId, usage as Usage, model);
				} catch {
					// usage is informational
				}
			},
			...(this.digestParams ? { params: this.digestParams } : {}),
		});
		if (result.digests.length) this.refresh(true);
		return result.digests.length > 0 || result.fallback > 0;
	}

	/** One call of the planner's model (plannerModel, else the session's), for a digest's body. */
	private plannerModelCall(): DigestComplete | undefined {
		const ctx = this.ctx;
		if (!ctx) return undefined;
		const wanted = this.config.plannerModel;
		const [provider, ...rest] = (wanted ?? "").split("/");
		const model = wanted ? ctx.modelRegistry.find(provider!, rest.join("/")) : ctx.model;
		if (!model) return undefined;
		// A summary: the planner's thinking level when one is set, kept low otherwise.
		const thinking = clampReportThinking(model as never, (this.config.plannerThinking as never) ?? "low");
		return async (system, user) => {
			const reply = await ctx.modelRegistry
				.streamSimple(
					model,
					{ systemPrompt: system, messages: [{ role: "user", content: [{ type: "text", text: user }], timestamp: Date.now() }] } as never,
					(thinking !== "off" ? { reasoning: thinking } : {}) as never,
				)
				.result();
			const r = reply as { content?: Array<{ type: string; text?: string }>; stopReason?: string; errorMessage?: string };
			if (r.stopReason === "error" || r.stopReason === "aborted") throw new Error(r.errorMessage || `model call ${r.stopReason}`);
			return { text: (r.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n"), usage: messageUsage(reply), model: messageModel(reply) };
		};
	}

	/** The reviewer's model: autoModeModel when it is known, else the session's. */
	private autoModelCall(): AutoComplete | undefined {
		const ctx = this.ctx;
		const model = this.autoModel().model;
		if (!ctx || !model) return undefined;
		// The level is set explicitly: without one, adapters apply their own default (high effort for current Claude models).
		const thinking = clampReportThinking(model as never, this.config.autoModeThinking);
		return async (system, user) => {
			const reply = (await ctx.modelRegistry
				.streamSimple(
					model,
					{ systemPrompt: system, messages: [{ role: "user", content: [{ type: "text", text: user }], timestamp: Date.now() }] } as never,
					(thinking !== "off" ? { reasoning: thinking } : {}) as never,
				)
				.result()) as { content?: Array<{ type: string; text?: string }>; stopReason?: string; errorMessage?: string };
			// The reviewer answers in the user's place: its calls are counted with the front session's, failed ones too.
			const run = this.run();
			if (run) this.addFrontCall(run.id, reply);
			if (reply.stopReason === "error" || reply.stopReason === "aborted") throw new Error(reply.errorMessage || `model call ${reply.stopReason}`);
			return (reply.content ?? []).filter((c) => c.type === "text").map((c) => c.text ?? "").join("\n");
		};
	}

	/** Count a model call made in the front session's place (addFrontUsage). Its model is not recorded: the session's own stays shown. */
	private addFrontCall(runId: number, reply: unknown): void {
		try {
			const usage = rawUsage((reply as { usage?: unknown } | undefined)?.usage, 1);
			if (usage && this.db) addFrontUsage(this.db, runId, usage);
		} catch {
			// usage is informational; never disturb the session
		}
	}

	/**
	 * The reviewer's model: autoModeModel when pi knows it, else the session's. missing: autoModeModel is
	 * set and pi does not know it, so the session's model answers instead.
	 */
	private autoModel(): { model: ExtensionContext["model"]; missing?: string } {
		const ctx = this.ctx;
		if (!ctx) return { model: undefined };
		const wanted = this.config.autoModeModel;
		if (!wanted) return { model: ctx.model };
		const [provider, ...rest] = wanted.split("/");
		const found = ctx.modelRegistry.find(provider!, rest.join("/"));
		return found ? { model: found } : { model: ctx.model, missing: wanted };
	}

	/** Said when auto mode starts for a run: autoModeModel is not known to pi, and which model answers instead. */
	private warnAutoModel(ctx: Pick<ExtensionContext, "ui">, runId?: number): void {
		const { model, missing } = this.autoModel();
		if (!missing) return;
		const instead = model ? `${(model as { provider?: string }).provider}/${(model as { id?: string }).id}` : undefined;
		ctx.ui.notify(
			`pi-security: autoModeModel ${missing} was not found among pi's models; auto mode's reviewer ${runId ? `for run #${runId}` : "of the next run"} uses ${
				instead ? `the session's model (${instead}) instead` : "no model, so questions wait for you"
			}. Check the name with /model, or remove autoModeModel from pi-security.json.`,
			"warning",
		);
	}

	/** The user said something to the front session: they are there, and what they said is their latest instruction. */
	private heardUser(message: unknown): void {
		const m = messageText(message);
		if (m?.role !== "user" || !m.text.trim() || m.text.includes("[pi-security]")) return;
		this.lastUserText = m.text.trim();
		this.userAway = false;
		this.autoTries = 0;
	}

	/** /security-review auto [on|off]: switch auto mode for the live run (or, without one, for the next), or say which it is. */
	private autoCommand(ctx: ExtensionCommandContext, on: boolean | undefined): void {
		const db = existsSync(this.dbPath) ? this.ensureDb() : undefined;
		const live = db ? getLiveRun(db) : undefined;
		const wait = this.config.autoModeWaitSeconds;
		if (on === undefined) {
			const state = live ? !!live.auto_mode : (this.autoNext ?? this.config.autoMode);
			ctx.ui.notify(
				`pi-security: auto mode is ${state ? "on" : "off"}${live ? ` for run #${live.id}` : " for the next run"}.${
					state ? ` After the scope and the first rules are confirmed, a question nobody answers within ${wait} s is answered by a reviewer that goes by what you wrote.` : ""
				} /security-review auto ${state ? "off" : "on"} switches it.`,
				"info",
			);
			return;
		}
		this.userAway = false;
		this.autoTries = 0;
		if (!db || !live) {
			this.autoNext = on;
			ctx.ui.notify(`pi-security: auto mode is ${on ? "on" : "off"} for the next run of this session.`, "info");
			if (on) this.warnAutoModel(ctx);
			return;
		}
		const changed = setRunAuto(db, live.id, on);
		if (!on) this.autoStop();
		this.refresh(true);
		if (on) this.warnAutoModel(ctx, live.id);
		ctx.ui.notify(
			`pi-security: auto mode ${changed ? "is now" : "was already"} ${on ? "on" : "off"} for run #${live.id}.${
				on
					? ` Questions nobody answers within ${wait} s are answered by a reviewer that goes by what you wrote; a login nobody answers counts as not possible.${live.status === "scoping" && !live.scope_confirmed_at ? " The scope and the first rules still wait for you." : ""}`
					: " Open questions wait for you again."
			}`,
			"info",
		);
		if (!changed || this.runId !== live.id) return;
		if (live.status !== "scoping") this.rounds.trigger({ notice: on ? "The user switched auto mode on: they may be away from now on." : "The user switched auto mode off: they answer requests themselves again. A login may be asked for again." });
		// Paused by a model API failure before it was switched on: auto mode goes on from there.
		const pause = on ? pauseReason(db, live.id) : undefined;
		if (pause?.failure) this.autoResumeLater(pause.reason);
	}

	private autoStop(): void {
		if (this.autoTimer) clearTimeout(this.autoTimer);
		this.autoTimer = undefined;
	}

	/** How long until auto mode's next try to go on, or undefined when it has given up. Tries count anew after a quiet half hour. */
	private autoDelay(reason: string): number | undefined {
		if (Date.now() - this.autoTriedAt > AUTO_TRIES_FORGOTTEN_MS) this.autoTries = 0;
		if (!autoRetryable(reason) || this.autoTries >= AUTO_RETRY_MINUTES.length) return undefined;
		return AUTO_RETRY_MINUTES[this.autoTries]! * (this.autoWaitMs !== undefined ? this.autoWaitMs : 60_000);
	}

	/** The run paused because the model API failed: in auto mode it is resumed after a wait that grows with every try. */
	private autoResumeLater(reason: string): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !run.auto_mode || run.status === "scoping") return;
		const delay = this.autoDelay(reason);
		if (delay === undefined) {
			this.ctx?.ui.notify(`pi-security auto mode: run #${run.id} stays paused (${autoRetryable(reason) ? `${AUTO_RETRY_MINUTES.length} tries to go on failed` : "trying again does not cure this failure"}). /security-review resume continues it.`, "warning");
			return;
		}
		this.autoStop();
		this.ctx?.ui.notify(`pi-security auto mode: run #${run.id} is resumed in ${Math.round(delay / 60_000) || "under 1"} min (try ${this.autoTries + 1} of ${AUTO_RETRY_MINUTES.length}).`, "info");
		this.autoTimer = setTimeout(() => {
			this.autoTimer = undefined;
			const now = this.run();
			const ctx = this.ctx;
			if (!ctx || !now || now.id !== run.id || !now.auto_mode || !isPaused(now) || !pauseReason(db, now.id)?.failure || now.pi_session_id !== this.sessionId) return;
			this.autoTries++;
			this.autoTriedAt = Date.now();
			void this.resumeRun({ waitForIdle: async () => {}, ui: ctx.ui } as never, "", "auto").catch((error) => ctx.ui.notify(`pi-security auto mode: run #${run.id} could not be resumed: ${(error as Error).message}`, "error"));
		}, delay);
		this.autoTimer.unref?.();
	}

	/**
	 * The run would wait for the user (nothing in progress while goals are open, or its rounds failed). In
	 * auto mode the planner is started again instead, a bounded number of times. True when it was.
	 */
	private autoGoOn(runId: number, reason: "stalled" | "rounds_failed", detail?: string): boolean {
		const run = this.run();
		if (!run || run.id !== runId || !this.autoOn()) return false;
		if (reason === "stalled") {
			if (Date.now() - this.autoTriedAt > AUTO_TRIES_FORGOTTEN_MS) this.autoTries = 0;
			if (this.autoTries >= AUTO_STALL_TRIES) return false;
			this.autoTries++;
			this.autoTriedAt = Date.now();
			this.rounds.trigger({
				force: true,
				notice:
					"Auto mode: goals are open, nothing is in progress, and the user is away. Do not leave it so. Dispatch work toward the open goals from a side not tried yet (another entry point, another tool, the source instead of the running target or the reverse, a way around what blocks it). Only when the recorded facts show a goal is technically out of reach, ask with request_user_decision whether to abandon it; the reviewer answers in the user's place.",
			});
			return true;
		}
		const delay = this.autoDelay(detail ?? "");
		if (delay === undefined) return false;
		this.autoStop();
		this.autoTries++;
		this.autoTriedAt = Date.now();
		this.ctx?.ui.notify(`pi-security auto mode: the planner of run #${runId} is started again in ${Math.round(delay / 60_000) || "under 1"} min.`, "info");
		this.autoTimer = setTimeout(() => {
			this.autoTimer = undefined;
			if (this.autoOn()) this.rounds.trigger({ force: true });
		}, delay);
		this.autoTimer.unref?.();
		return true;
	}

	/** The question in pi: pi-security's own dialog in the terminal UI, else pi's confirm, select, and input. */
	private async askInPi(ctx: any, spec: DialogSpec, onDismiss: (dismiss: (result: DialogResult) => void) => void): Promise<DialogResult> {
		if (ctx.mode === "tui" && typeof ctx.ui.custom === "function") {
			const result = await ctx.ui.custom(
				(tui: never, theme: never, _kb: unknown, done: (r: DialogResult) => void) => {
					onDismiss(done);
					return new SecurityDialog(tui, this.windowTheme(theme), spec, done);
				},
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
		return s ? `${s.binaries} binar${s.binaries === 1 ? "y" : "ies"} with their IDA databases, ${formatBytes(s.bytes)} in ${relative(this.cwd, this.idaRoot).replace(/\\/g, "/")}/ (shared by all runs)` : undefined;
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
			return { message: `pi-security: deleted ${relative(this.cwd, this.idaRoot).replace(/\\/g, "/")}/ (analysis copies, IDA databases, ida-mcp logs).` };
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
			this.clearFooter();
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
			// Paused by the model API's failure, and auto mode may be waiting to try again: from now on the
			// pause is the user's, and nothing resumes it but the user. Recorded in the database, so a timer
			// in another pi session that drives the run finds it so too.
			if (userPauseTakesOver(db, live.id)) {
				if (this.runId === live.id) this.autoStop();
				this.refresh(true);
				const why = live.auto_mode ? "auto mode no longer resumes it" : "the pause is yours now";
				ctx.ui.notify(`pi-security: run #${live.id} stays paused: ${why}. /security-review resume [message] continues it.`, "info");
				return;
			}
			ctx.ui.notify(`pi-security: run #${live.id} is already paused. /security-review resume [message] continues it.`, "info");
			return;
		}
		if (live.pi_session_id !== this.sessionId || this.runId !== live.id || !this.plannerMode())
			throw new Error(`run #${live.id} runs in another pi session; pause it there, or /security-review resume here first`);
		const { running, kept } = await this.engine.pauseLive(live.id, "user", "by the user");
		ctx.ui.notify(`pi-security: run #${live.id} paused.${this.engine.stoppedWords(running, kept)} /security-review resume [message] continues it.`, "info");
	}

	/**
	 * /security-review pause in <time> | at <hh:mm> | cancel: the run pauses by itself at that time, as
	 * with /security-review pause. One schedule per run: a new time replaces the old one. The pi session
	 * that drives the run pauses it (checkScheduledPause); the web UI sets the same schedule.
	 */
	private schedulePause(ctx: ExtensionCommandContext, arg: string): void {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (!live) throw new Error("there is no live run to pause");
		if (arg === "cancel") {
			const had = !!live.pause_due_at;
			setPauseDue(db, live.id, null, "user");
			ctx.ui.notify(had ? `pi-security: the scheduled pause of run #${live.id} is removed.` : `pi-security: run #${live.id} has no scheduled pause.`, "info");
			this.refresh(true);
			return;
		}
		const at = parsePauseTime(arg);
		setPauseDue(db, live.id, at, "user");
		const elsewhere = live.pi_session_id !== this.sessionId ? " The pi session that runs it pauses it." : "";
		ctx.ui.notify(`pi-security: run #${live.id} pauses at ${clockWords(at)}, in ${spanWords(at.getTime() - Date.now())}.${elsewhere} /security-review pause cancel removes the schedule.`, "info");
		this.refresh(true);
	}

	/**
	 * The scheduled pause of this session's run, looked at every second: when its time has come the run
	 * pauses as with /security-review pause. A run the model API's failure already paused stays paused,
	 * and auto mode no longer resumes it: the user wanted nothing to run from that time on.
	 */
	private async checkScheduledPause(): Promise<void> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !pauseDue(run) || this.scheduledPausing || run.pi_session_id !== this.sessionId) return;
		if (isPaused(run)) {
			if (!scheduledPauseTakesOver(db, run.id)) return;
			this.autoStop();
			this.ctx?.ui.notify(`pi-security: run #${run.id} stays paused, as scheduled. /security-review resume [message] continues it.`, "info");
			this.refresh(true);
			return;
		}
		if (this.engine.finishing || this.engine.pausing) return;
		this.scheduledPausing = true;
		try {
			const { running, kept } = await this.engine.pauseLive(run.id, "user", SCHEDULED_PAUSE);
			this.ctx?.ui.notify(`pi-security: run #${run.id} paused as scheduled.${this.engine.stoppedWords(running, kept)} /security-review resume [message] continues it.`, "info");
		} catch (error) {
			this.ctx?.ui.notify(`pi-security: run #${run.id} could not be paused as scheduled: ${error instanceof Error ? error.message : String(error)}`, "error");
		} finally {
			this.scheduledPausing = false;
		}
	}

	/**
	 * /security-review resume [message]: continue the live run in this session. A paused run, or one whose
	 * workers were stopped from outside, continues where it stopped: each held intent goes on in its
	 * worker's session when it can be revived, or with a new worker that reads what was recorded.
	 */
	private async resumeRun(ctx: Pick<ExtensionCommandContext, "waitForIdle" | "ui">, message = "", by: "user" | "auto" = "user"): Promise<void> {
		const db = this.ensureDb();
		const live = getLiveRun(db);
		if (!live) throw new Error("there is no paused or live run to resume. /security-review continue <message> reopens a run that has ended.");
		const changes = await this.applySettings(db, live, ctx.ui);
		// A scheduled pause whose time has passed is over: the run would pause again at once.
		if (pauseDue(live)) setPauseDue(db, live.id, null, "system");
		if (live.pi_session_id !== this.sessionId) {
			setRunSession(db, live.id, this.sessionId);
			this.adopted = true;
		}
		const wasPaused = isPaused(live);
		const failure = pauseFailure(pauseReason(db, live.id)?.reason ?? "") === PLANNER_ROUND_FAILED ? "a failed planner round" : "a model API failure";
		let held: NodeRow[];
		this.engine.resuming = true;
		try {
			if (wasPaused) setRunResumed(db, live.id, by === "auto" ? "system" : "user", by === "auto" ? `by auto mode, after ${failure}` : message ? "by the user, with a message" : "by the user");
			await this.enterMode(getRun(db, live.id)!);
			await this.engine.reconcileWorkers();
			// Workers stopped before pause existed: their intents failed only because of the stop.
			if (!wasPaused && intentCounts(db, live.id).running === 0) {
				const stranded = strandedIntents(db, live.id);
				for (const i of stranded) holdIntent(db, i.id, "restart", "its worker was stopped");
				if (stranded.length) addEvent(db, live.id, "run_status", "user", "run resumed: by the user; its stopped workers continue");
			}
			held = releaseHeld(db, live.id);
		} finally {
			this.engine.resuming = false;
		}
		await ctx.waitForIdle();
		await this.engine.pump();
		this.refresh(true);
		ctx.ui.notify(`pi-security: run #${live.id} resumed in this session.${held.length ? ` ${plural(held.length, "intent")} continue${held.length === 1 ? "s" : ""}.` : ""}`, "info");
		const run = getRun(db, live.id)!;
		if (run.status === "scoping") {
			// The scope is not confirmed yet: this session goes on with it.
			if (message) this.pi.sendUserMessage(message, { deliverAs: "followUp" });
			else
				this.pi.sendMessage(
					{ customType: NOTICE_TYPE, content: `[pi-security] Run #${run.id} was resumed in this session. Read run_overview and continue where the scoping stopped.`, display: true, details: { runId: run.id } },
					{ triggerTurn: true, deliverAs: "followUp" },
				);
			return;
		}
		// What the user says with resume is a direction for the planner, kept like every other one.
		const hint = message ? addNote(db, run.id, "hint", "user", message) : undefined;
		const lines = held.map((h) => {
			const n = getNodeRow(db, h.id)!;
			const last = (n.body.resumes as Array<{ message?: string }> | undefined)?.at(-1)?.message ?? "";
			const how = n.state !== "running" ? "waits for a free worker slot" : /^continued/.test(last) ? "continues in its worker's session" : "was started again with a new worker, which reads what was already recorded";
			return `${nodeLabel(n)} "${truncate(n.title, 80)}" ${how}`;
		});
		this.rounds.trigger({
			force: true,
			notice: `The run was ${wasPaused ? (by === "auto" ? `paused after ${failure} and auto mode resumed it` : "paused and the user resumed it") : "taken up again in another pi session"}.${
				lines.length ? ` These intents were held, not failed; they continue as they were, do not re-plan, split, or resume them: ${lines.join("; ")}.` : ""
			}${changes.length ? ` pi-security.json was changed meanwhile: ${changes.join("; ")}.` : ""}${hint ? ` The user gave a direction with it (hint #${hint}): ${truncate(message, 600)}` : ""}`,
		});
	}

	/** A pi-subagents notice reached before_agent_start: keep its attention signal (the event may have been missed). */
	private absorbNotice(message: unknown): void {
		const m = message as { customType?: string; details?: unknown } | undefined;
		if (m?.customType === CONTROL_NOTICE_TYPE) this.engine.onControlEvent(m.details);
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

	/**
	 * A pi-subagents notice about security workers that joins a turn of this session is replaced, as it
	 * enters the conversation, by one neutral line (docs/DESIGN.md §22): workers report to the planner's
	 * rounds, and pi-subagents' generic recovery hints must not reach this session's model.
	 */
	private replaceNotice(message: unknown): { message: Record<string, unknown> } | undefined {
		const m = message as Record<string, any> | undefined;
		if (!m || m.role !== "custom" || !this.config.hideWorkerNotifications || !isWorkerNotice(m, this.engine.workerRunIds())) return undefined;
		if (m === this.startingNotice) {
			this.startingNotice = undefined;
			return undefined;
		}
		this.absorbNotice(m);
		return { message: { role: "custom", timestamp: m.timestamp ?? Date.now(), customType: NOTICE_TYPE, content: workerNoticeMessage(), display: false, details: {} } };
	}

	// ── planner rounds ────────────────────────────────────────────

	/** The agent a planner round runs as. Registered anew for every round, so its instructions follow the run. */
	private plannerAgentDefinition() {
		const db = this.db;
		const run = this.run();
		const language = this.config.outputLanguage !== "auto" ? this.config.outputLanguage : db && run ? getRunLanguage(db, run.id)?.name : undefined;
		return {
			description: "Plans one round of a pi-security review run: reads the review record, dispatches intents, and judges goals. Started by pi-security only.",
			systemPrompt: plannerPrompt(language, this.config.maxWorkers, this.browserState(), !!this.webTools?.tools.length, this.idaState()),
			systemPromptMode: "replace" as const,
			tools: ["read", "grep", "find", "ls", ...plannerToolDeclarations().map((t) => t.name)],
			subagentOnlyExtensions: [join(fileURLToPath(new URL("..", import.meta.url)), "child", "planner-ext.ts")],
			defaultContext: "fresh" as const,
			defaultTimeoutMs: (this.config.plannerTimeoutMinutes + 1) * 60_000,
			inheritProjectContext: false,
			inheritGlobalContext: false,
			inheritSkills: false,
			// Without plannerModel a round uses the model of this session.
			model: this.config.plannerModel ?? "inherit",
		};
	}

	/** This session's thinking level, when a planner round can be started with it. */
	private sessionThinking(): string | undefined {
		try {
			const level = String(this.pi.getThinkingLevel());
			return (PLANNER_THINKING_LEVELS as readonly string[]).includes(level) ? level : undefined;
		} catch {
			return undefined;
		}
	}

	/** What a planner round's tools work on. */
	private plannerCallContext(): PlannerCallContext {
		return {
			db: this.db!,
			role: "planner",
			cwd: this.cwd,
			dataDir: this.baseDir,
			engine: this.engine,
			announce: (request) => this.announceRequest(request),
			draftPolicy: (params) => this.draftPolicy(params),
			draftLogin: (params) => this.draftLogin(params),
			endingSoon: () => this.rounds.endingSoon(),
			changed: async (tool) => {
				if (tool === "prove_goal" || tool === "abandon_goal") await this.engine.checkCompletion();
				this.refresh(true);
			},
		};
	}

	/** How planner rounds, which run as agents inside this process, reach this session (src/orchestrator/planner-bridge.ts). */
	private bridge(): PlannerBridge {
		return {
			tools: () => plannerToolDeclarations(),
			call: async (name, args) => {
				// Tools are served to the round in progress only: an agent run that someone else started gets nothing.
				if (!this.db || !this.rounds.current() || !this.plannerMode()) throw new Error("pi-security: no planner round is in progress; this tool was not run. Stop now.");
				return callPlannerTool(name, this.plannerCallContext(), args);
			},
			toolStart: (id, name, input) => this.roundActivity.toolStart(id, name, input),
			toolEnd: (id, name, result, isError, durationMs) => this.roundActivity.toolEnd(id, name, result, isError, durationMs),
			message: (message) => this.roundActivity.message(message),
			refuseWrite: (toolName, input) => {
				const path = toolWritePath(toolName, input);
				const reason = path ? this.planner().checkRecordWrite(path) : undefined;
				return reason ? `pi-security: ${reason}. Use the pi-security tools to change the review record.` : undefined;
			},
		};
	}

	/** The run waits for the user: said in the status line, as a notification, and to the front session's model. */
	private tellAttention(runId: number, openGoals: number, failure?: string): void {
		this.ctx?.ui.notify(
			failure
				? `pi-security: run #${runId} needs your attention: its planner rounds failed several times in a row (${truncate(failure, 300)}). No further round is tried until you give a direction; /security-review pause holds the run.`
				: `pi-security: run #${runId} needs your attention: no work is in progress and ${openGoals} goal(s) are open.`,
			failure ? "error" : "warning",
		);
		this.pi.sendMessage({ customType: ATTENTION_TYPE, content: attentionMessage(runId, openGoals, failure ? truncate(failure, 300) : undefined), display: true, details: { runId } }, { triggerTurn: true, deliverAs: "followUp" });
	}

	/** add_hint of the front session. */
	private addHint(text: string): Record<string, unknown> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run) || run.status === "scoping") throw new ReviewError("there is no active security review run in this session");
		const id = addNote(db, run.id, "hint", "user", text);
		this.rounds.trigger({ notice: `The user gave a direction (hint #${id}): ${truncate(text, 600)}` });
		this.refresh(true);
		return { hint_id: id, next: isPaused(run) ? "The run is paused; the planner reads it in its first round after /security-review resume." : "The planner reads it in its next round, which starts now." };
	}

	/** retire_hint of the front session. */
	private retireHint(hintId: number, reason: string): Record<string, unknown> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		const hint = retireNote(db, run.id, hintId, "hint", "user", reason);
		this.rounds.trigger({ notice: `The user withdrew the direction hint #${hint.id} ("${truncate(hint.text, 300)}"): ${truncate(reason, 300)}. It no longer applies; work already dispatched for it may need to be stopped or steered.` });
		this.refresh(true);
		return { retired: hint.id, next: "The planner is told in its next round." };
	}

	// ── requests of the planner to the user ───────────────────────

	/** request_policy_approval of a planner round: the draft is checked now and decided by the user later. */
	private async draftPolicy(params: { rules?: unknown; advisories?: unknown; reason?: unknown }): Promise<UserRequest> {
		const prepared = await this.preparePolicy(params);
		const request = createRequest(prepared.db, {
			runId: prepared.run.id,
			kind: "policy",
			askedBy: "planner",
			title: `policy version ${prepared.version}: ${truncate(prepared.reason, 100)}`,
			body: prepared.body,
			payload: { params: { rules: params.rules, advisories: params.advisories, reason: params.reason } },
		});
		this.announceRequest(request);
		return request;
	}

	/**
	 * request_user_login of a planner round: what can be checked is checked now; the window is opened for
	 * the user later, by showRequest, and a later round is told what was saved (docs/DESIGN.md §26.7).
	 */
	private draftLogin(params: { name: string; url: string; reason: string; check_url?: string }): UserRequest {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!browserAllowed(getPolicy(db, run.id)?.policy)) throw new ReviewError("the policy does not allow the browser; request an allow browser.use rule with request_policy_approval first");
		if (!LOGIN_NAME.test(params.name)) throw new ReviewError("name must be 1-40 letters, digits, '-' or '_', starting with a letter or digit");
		for (const [field, value] of [["url", params.url], ["check_url", params.check_url]] as const)
			if (value !== undefined && !/^https?:\/\//i.test(value)) throw new ReviewError(`${field} must start with http:// or https://`);
		const available = this.browserLogin ? { ok: true as const } : loginBrowserAvailability(this.config.browserLoginChannel);
		if (!available.ok) throw new ReviewError(`the login browser is not available: ${available.reason}. Ask the user with request_user_decision how to provide the session instead.`);
		const request = createRequest(db, {
			runId: run.id,
			kind: "login",
			askedBy: "planner",
			title: `login "${params.name}" at ${truncate(params.url, 80)}`,
			body: [`Log in as "${params.name}" at ${params.url}`, `Purpose: ${params.reason}`, ...(params.check_url ? [`Checked with: ${params.check_url}`] : [])].join("\n"),
			payload: { params },
		});
		this.announceRequest(request);
		return request;
	}

	/** Show a request of the planner to the user, after the ones already waiting. A later round is told the answer. */
	private announceRequest(request: UserRequest): void {
		this.requestChain = this.requestChain
			.then(() => this.showRequest(request.id))
			.catch((error) => {
				this.ctx?.ui.notify(`pi-security: request #${request.id} of the planner could not be shown: ${(error as Error).message}`, "error");
			});
	}

	private async showRequest(id: number): Promise<void> {
		const db = this.db;
		const ctx = this.ctx;
		const request = db ? getRequest(db, id) : undefined;
		// Without a user interface the request stays pending; the next session that takes up the run shows it.
		if (!db || !ctx?.hasUI || !request || request.state !== "pending") return;
		const run = getRun(db, request.run_id);
		if (!run || !isLive(run) || this.runId !== run.id) return void cancelRequest(db, id, "the run is not live in this session");
		const key = `request-${id}`;
		this.askOpen.add(key);
		this.refresh(true);
		let notice: string;
		let via: "pi" | "web" | "auto" = "pi";
		try {
			if (request.kind === "policy") {
				let result: Record<string, unknown>;
				try {
					result = await this.decidePolicy(await this.preparePolicy(request.payload.params ?? {}), ctx, "planner");
				} catch (error) {
					cancelRequest(db, id, `the draft can no longer be approved: ${(error as Error).message}`);
					this.rounds.trigger({ notice: `Your policy request #${id} was not shown to the user: ${truncate((error as Error).message, 300)}. Nothing changed.` });
					return;
				}
				const auto = !!result.answered_by;
				const who = auto ? "Auto mode's reviewer (the user did not answer)" : "The user";
				if (!answerRequest(db, id, { approved: result.approved === true, ...(result.version ? { version: result.version } : {}), ...(result.feedback ? { feedback: result.feedback } : {}), ...(result.reason ? { reason: result.reason } : {}) }, auto ? "auto" : "dialog"))
					return;
				notice =
					result.approved === true
						? `${who} approved your policy request #${id}: policy v${result.version} is in force. Tell running workers with steer_intent if it matters to their work.`
						: `${who} rejected your policy request #${id}${result.feedback && result.feedback !== "(no feedback given)" ? ` with this feedback: ${truncate(String(result.feedback), 600)}` : ""}${
								auto && result.reason ? ` Reason: ${truncate(String(result.reason), 400)}` : ""
							}. Nothing changed; ${auto ? "request the rules again without what the feedback names, and do not" : "do not"} propose the same rules again.`;
			} else if (request.kind === "login") {
				// The window is opened here, by pi-security itself: no model has to pass the request on.
				const params = (request.payload.params ?? {}) as { name?: string };
				let result: Record<string, unknown>;
				try {
					result = await this.requestUserLogin(params, ctx);
				} catch (error) {
					cancelRequest(db, id, `the login window could not be opened: ${(error as Error).message}`);
					this.rounds.trigger({
						notice: `Your login request #${id} ("${params.name ?? ""}") could not be carried out: ${truncate((error as Error).message, 300)}. Nothing was saved. Do not ask for the same login again until this is solved; ask the user with request_user_decision how to go on.`,
					});
					return;
				}
				const kept = { saved: result.saved === true, ...(result.logged_in !== undefined ? { logged_in: result.logged_in } : {}), ...(result.state_file ? { state_file: result.state_file } : {}), ...(result.note ? { note: result.note } : {}) };
				if (!answerRequest(db, id, kept, result.away ? "auto" : "dialog")) return;
				const check = result.check as LoginCheck | undefined;
				const hosts = ((result.observed_hosts ?? []) as Array<{ host: string; port?: number }>).slice(0, 30).map((o) => `${o.host}${o.port !== undefined ? `:${o.port}` : ""}`);
				notice =
					result.saved === true
						? `The user logged in for your request #${id}: login "${params.name}" is saved (${result.state_file}). ${
								check
									? check.passed
										? `The logged-in check passed (${check.url}).`
										: `The logged-in check FAILED: ${check.url} ended at ${check.final_url || "an unreadable page"}, and the user chose to save anyway. It is most likely not a logged-in session.`
									: "It was not checked (no check_url): whether the session is logged in is unknown until a worker loads it."
							}${hosts.length ? ` Hosts outside the policy the login window reached (workers are still refused there): ${hosts.join(", ")}. Request the ones workers need in one request_policy_approval call.` : ""}${
								((result.refused ?? []) as string[]).length ? ` Refused during the login: ${truncate(((result.refused ?? []) as string[]).join("; "), 300)}.` : ""
							}`
						: `Your login request #${id} ("${params.name}") ended without a saved login: ${truncate(String(result.note ?? "nothing was saved"), 600)}.${
								check && !check.passed ? ` The logged-in check failed: ${check.url} ended at ${check.final_url || "an unreadable page"}.` : ""
							} The saved logins are unchanged: do not dispatch work to check them, and do not ask for the same login again at once. ${
								result.away
									? "Do not ask the user about it either. Go on with work that needs no login of the user, and look for other ways to a session (accounts in the repository, self-registration)."
									: "Go on with work that does not need it, or ask the user with request_user_decision how to go on."
							}`;
			} else {
				const options = (request.payload.options ?? []) as string[];
				const descriptions = (request.payload.descriptions ?? []) as string[];
				const other = "Other (type an answer)";
				// Auto mode kept these goals twice already and nothing new was recorded since: the user decides.
				const stuck = this.autoOn() ? autoKeptGoals(db, run.id, (request.payload.goal_ids ?? []) as number[]) : undefined;
				const leave = !!stuck && stuck.times >= AUTO_KEEP_TRIES && !stuck.newFacts;
				if (leave) {
					addEvent(db, run.id, "auto_decision", "auto", `request #${id} is left to the user: the goal was kept ${stuck!.times} times and no fact was recorded since`);
					ctx.ui.notify(`pi-security auto mode: request #${id} of the planner is left to you: it asks again to abandon a goal the reviewer kept ${stuck!.times} times, and nothing new was recorded since.`, "warning");
				}
				const answer = await this.ask(ctx, {
					title: `pi-security: the planner of run #${run.id} asks`,
					body: [String(request.payload.question ?? request.body), "", ...options.map((o, i) => `- ${o}${descriptions[i] ? `: ${descriptions[i]}` : ""}`)].join("\n"),
					choices: [...options, other],
					vertical: true,
					feedback: { choice: options.length, prompt: "Your answer:", required: true },
					...(leave ? {} : { auto: { review: "question" as const, askedBy: "planner" as const } }),
					web: { who: "The planner", ...askTitle(String(request.payload.question ?? request.body), "The planner asks"), labels: [...options, "Something else…"], descriptions: [...descriptions, ""], quiet: [options.length], stack: true },
				});
				via = answer.via ?? "pi";
				if (answer.choice === undefined || (answer.choice === options.length && !answer.feedback)) {
					if (!cancelRequest(db, id, "the user closed the question without an answer")) return;
					notice = `Your request #${id} ("${truncate(request.title, 120)}") was closed by the user without an answer. Do not ask the same again; go on with what the record supports.`;
				} else {
					const choice = answer.choice === options.length ? String(answer.feedback) : options[answer.choice]!;
					if (!answerRequest(db, id, { choice, ...(answer.choice === options.length ? { typed: true } : {}), ...(answer.reason ? { reason: answer.reason } : {}) }, via === "web" ? "web" : via === "auto" ? "auto" : "dialog")) return;
					notice =
						via === "auto"
							? `Auto mode's reviewer answered your request #${id} ("${truncate(request.title, 120)}") in the place of the user, who did not answer: ${truncate(choice, 300)}. ${truncate(answer.reason ?? "", 1500)}`
							: `The user answered your request #${id} ("${truncate(request.title, 120)}"): ${truncate(choice, 300)}.`;
				}
			}
		} finally {
			this.askOpen.delete(key);
			this.refresh(true);
		}
		markApplied(db, id);
		this.rounds.trigger({ notice });
	}

	// ── confirmation and compaction ───────────────────────────────

	/**
	 * confirm_scope: the open questions one by one, then the draft with the answers for confirmation. Only an
	 * explicit Yes is recorded as the confirmation define_run needs; a rejection withdraws an earlier one.
	 */
	async confirmScope(toolCallId: string, params: { draft?: unknown; goals?: unknown; questions?: unknown }, ctx: ExtensionContext): Promise<Record<string, unknown>> {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) throw new ReviewError("there is no live security review run in this session");
		if (!ctx?.hasUI) throw new ReviewError("scope confirmation needs an interactive session");
		if (run.status !== "scoping" && listIntents(db, run.id).some((i) => i.state !== "open"))
			throw new ReviewError("the scope can no longer be confirmed because intents have already been dispatched");
		const draft = String(params?.draft ?? "").trim();
		if (draft.length < 20) throw new ReviewError("draft is required: the scope as the user should read it");
		const goals = (Array.isArray(params?.goals) ? params.goals : []).map((g: any, i: number): ScopeGoal => {
			const text = String(g?.text ?? "").trim();
			const success_criteria = String(g?.success_criteria ?? "").trim();
			if (!text || !success_criteria) throw new ReviewError(`goals[${i}] needs text and success_criteria`);
			if (!(GOAL_COMPLETIONS as readonly string[]).includes(g?.completion)) throw new ReviewError(`goals[${i}].completion must be one of ${GOAL_COMPLETIONS.join(", ")}`);
			return { text, success_criteria, completion: g.completion };
		});
		if (goals.length > 8) throw new ReviewError("list at most 8 goals");
		if (!goals.length && !run.scope_confirmed_at)
			throw new ReviewError("goals is required: list every goal with its success criteria and completion, so the user confirms what will be proved and how");
		const questions = (Array.isArray(params?.questions) ? params.questions : []) as Array<{ question?: unknown; options?: unknown }>;
		if (questions.length > 3) throw new ReviewError("ask at most 3 questions");
		const asked = questions.map((q, i) => {
			const question = String(q?.question ?? "").trim();
			const options = (Array.isArray(q?.options) ? q.options : []) as Array<{ label?: unknown; description?: unknown }>;
			if (!question || options.length < 2 || options.length > 4) throw new ReviewError(`question ${i + 1} needs its text and 2-4 options`);
			return { question, options: options.map((o) => ({ label: String(o?.label ?? "").trim(), description: String(o?.description ?? "").trim() })) };
		});
		const key = `confirm-${toolCallId}`;
		this.askOpen.add(key);
		this.refresh(true);
		const answers: Array<{ question: string; answer: string }> = [];
		let confirmed = false;
		let feedback = "";
		try {
			for (const [i, q] of asked.entries()) {
				const other = "Other (type an answer)";
				const labels = q.options.map((o) => o.label);
				const answer = await this.ask(ctx, {
					title: `pi-security: scope of run #${run.id} (question ${i + 1} of ${asked.length})`,
					body: [q.question, "", ...q.options.map((o) => `- ${o.label}${o.description ? `: ${o.description}` : ""}`)].join("\n"),
					choices: [...labels, other],
					vertical: true,
					feedback: { choice: labels.length, prompt: "Your answer:", required: true },
					auto: { review: "question", askedBy: "front" },
					web: {
						who: "Scope",
						...askTitle(q.question, "A question about the scope"),
						labels: [...labels, "Something else…"],
						descriptions: [...q.options.map((o) => o.description), ""],
						quiet: [labels.length],
						stack: true,
						step: [i + 1, asked.length + 1],
					},
				});
				const text = answer.choice === undefined ? "" : answer.choice === labels.length ? (answer.feedback ?? "") : labels[answer.choice]!;
				if (!text) {
					feedback = `the user closed question ${i + 1} without an answer`;
					break;
				}
				answers.push({ question: q.question, answer: text });
			}
			if (answers.length === asked.length) {
				const answer = await this.ask(ctx, {
					title: `pi-security: scope and goals of run #${run.id}`,
					body: scopeConfirmText(draft, goals, answers),
					sections: (theme) => scopeConfirmSections(theme, draft, goals, answers),
					question: answers.length ? "Confirm this scope and these goals, with your answers applied?" : "Confirm this scope and these goals?",
					choices: YES_NO,
					cancel: 1,
					feedback: { choice: 1, prompt: "What should change? (optional)" },
					auto: { review: "scope", askedBy: "front" },
					web: {
						who: "Scope",
						title: "Confirm the scope and goals?",
						text: draft,
						goals: goals.map((g) => ({ text: g.text, criteria: g.success_criteria, completion: g.completion })),
						facts: answers.map((a) => [a.question, a.answer] as [string, string]),
						labels: ["Confirm", "Ask for changes"],
						...(asked.length ? { step: [asked.length + 1, asked.length + 1] as [number, number] } : {}),
					},
				});
				confirmed = answer.choice === 0;
				if (!confirmed) feedback = answer.feedback || "(no feedback given)";
			}
		} finally {
			this.askOpen.delete(key);
		}
		const now = getRun(db, run.id);
		if (!isLive(now)) return { confirmed: false, feedback: "the run has ended", next: "Nothing was recorded." };
		if (!confirmed) {
			clearPendingConfirmation(db, run.id, `scope draft not confirmed: ${truncate(feedback, 200)}`);
			this.refresh(true);
			return {
				confirmed: false,
				feedback,
				...(answers.length ? { answers } : {}),
				next: "Nothing was recorded. Revise the draft with the user's feedback and call confirm_scope again, or ask the user what they want.",
			};
		}
		setPendingConfirmation(db, run.id, {
			tool_call_id: toolCallId,
			questions: { draft, ...(goals.length ? { goals } : {}), questions: asked },
			answers: ["Confirmed.", ...answers.map((a) => `${a.question} → ${a.answer}`)].join("\n"),
			at: nowIso(),
		});
		this.refresh(true);
		return {
			confirmed: true,
			...(answers.length ? { answers } : {}),
			next: getPolicy(db, run.id)
				? "Call define_run with the confirmed scope and goals" + (answers.length ? ", with the answers applied." : ".")
				: "Call request_policy_approval with the rules that follow from the confirmed scope, then define_run" + (answers.length ? " with the answers applied." : "."),
		};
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
				// This call is the front session's: pi keeps it in the compaction entry, which no reply's count includes.
				this.addFrontCall(run.id, reply);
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
		// A planner round in progress shows with its number; while the run is scoping, this session does the planner's part.
		const round = this.rounds.current()?.round;
		const phase: Phase = this.askOpen.size ? "awaiting_user" : round || (this.plannerBusy && this.run()?.status === "scoping") ? "planner" : "idle";
		return { phase, maxWorkers: this.config.maxWorkers, shortcut: this.config.panelShortcut, theme: this.ctx?.ui.theme, continueHint: !!this.db && !getLiveRun(this.db), ...(round ? { round } : {}) };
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
			const footer = footerRender(db, runId, this.footerOpts());
			this.footerFrame = footer.render;
			this.ctx.ui.setStatus(STATUS_KEY, footer.render(this.spinnerFrame));
			if (footer.spin && !this.spinner) {
				this.spinner = setInterval(() => {
					this.spinnerFrame++;
					if (this.footerFrame) this.ctx?.ui.setStatus(STATUS_KEY, this.footerFrame(this.spinnerFrame));
				}, SPINNER_INTERVAL_MS);
				this.spinner.unref?.();
			} else if (!footer.spin) this.stopSpinner();
		} catch {
			// transient DB contention: next tick
		}
	}

	private stopSpinner(): void {
		if (this.spinner) clearInterval(this.spinner);
		this.spinner = undefined;
	}

	private clearFooter(): void {
		this.stopSpinner();
		this.footerFrame = undefined;
		this.ctx?.ui.setStatus(STATUS_KEY, undefined);
	}

	/**
	 * Record the models the next planner round and the next worker will use, so the web UI shows a change
	 * (another model selected in pi, the run taken up by a session with another model) before the first
	 * reply of the new model. Written only when the choice differs from the one last recorded here.
	 */
	private syncModels(selected?: { provider?: string; id?: string }): void {
		const db = this.db;
		const run = this.run();
		if (!db || !run || !isLive(run)) return;
		try {
			const m = selected ?? (this.ctx?.model as { provider?: string; id?: string } | undefined);
			const session = m?.provider && m?.id ? `${m.provider}/${m.id}` : undefined;
			const planner = this.config.plannerModel ?? session;
			const worker = this.config.workerModel;
			// The thinking level each role's replies are made with, for the web UI's navigation.
			const plannerThinking = this.config.plannerThinking ?? this.sessionThinking();
			const workerThinking = this.config.workerThinking;
			const key = `${run.id}|${planner ?? ""}|${worker ?? ""}|${plannerThinking ?? ""}|${workerThinking ?? ""}`;
			if (key === this.modelsKey) return;
			setSelectedModels(db, run.id, { planner, worker, plannerThinking, workerThinking });
			this.modelsKey = key;
		} catch {
			// informational; never disturb the session
		}
	}

	private tick(): void {
		this.ticks++;
		this.syncModels();
		void this.checkScheduledPause();
		this.refresh(false);
		if (this.ticks % 2 === 0) this.engine.checkRefusals();
		// Poll-based completion detection backs up the check after a round's prove_goal or abandon_goal.
		if (this.ticks % 5 === 0) void this.engine.checkCompletion();
		// A run adopted from another session does not receive pi-subagents completion events.
		if (this.adopted && this.ticks % 15 === 0) void this.engine.reconcileWorkers();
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
