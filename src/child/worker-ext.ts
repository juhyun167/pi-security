// Worker-only extension, loaded through the security-worker agent's subagentOnlyExtensions.
// 1. Reads the pi-security binding (run, intent, DB, artifact dir) from PI_SUBAGENT_EXTENSION_BINDINGS.
// 2. Starts the worker-role MCP server bound to that intent and registers its tools as pi tools.
// 3. Enforces the run's approved policy (rules of engagement): bash runs in the sandbox, whose proxy
//    asks the policy about every connection. Files are not restricted, except the review record files.
// 4. Caps the timeout of each bash call so one long wait cannot consume the worker's time budget.
//    Before the worker's time limit it is told to record what it has and to finish (src/core/wrap-up.ts).
// 5. When the policy allows the browser (docs/DESIGN.md §26), registers the browser tool: a headless
//    Chromium driven through playwright-cli, running in the same sandbox.
// 6. When the parent has a web extension (docs/DESIGN.md §28.2), keeps its tools active and refuses
//    fetches of review targets, hosts the rules name, and private addresses.
// 7. When the policy allows IDA (docs/DESIGN.md §34), registers the ida_* tools: the user's ida-mcp
//    server, outside the sandbox, on copies of the binaries in .pi-security/ida.
// 8. After the worker's conversation was compacted, reminds it to read its assignment again.
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { BrowserSession } from "../browser/session.ts";
import type { IdaServer } from "../ida/install.ts";
import { GRACEFUL_END } from "../ida/processes.ts";
import { IdaSession, serverLaunch as idaServerLaunch } from "../ida/session.ts";
import { idaToolDefinitions } from "../ida/tool.ts";
import { browserToolDefinition } from "../browser/tool.ts";
import { ActivityRecorder, type ActivityLevel } from "../core/activity.ts";
import { type Db, openDb } from "../core/db.ts";
import { getPolicy } from "../core/policy-store.ts";
import { LiveWorkerUsage } from "../core/runs.ts";
import { labelOf } from "../core/refs.ts";
import { addEvent, getNodeRow, getScope } from "../core/store.ts";
import { START_MARGIN_SECONDS, WrapUp } from "../core/wrap-up.ts";
import { nodeBinary, serverLaunch } from "../mcp/launch.ts";
import { WORKER_COMPACTED, workerWrapUpMessage } from "../prompts.ts";
import { registerMcpProxyTools } from "../mcp/proxy.ts";
import { PolicyEnforcer, toolWritePath } from "../policy/enforcer.ts";
import { webToolRefusal } from "../policy/web-guard.ts";
import { type BashMode, sandboxedBashTool } from "../sandbox/bash.ts";
import { type CommandSandbox, createSandbox, explainSandboxFailure, type UpstreamProxy } from "../sandbox/runtime.ts";

export const BINDING_NAMESPACE = "pi-security/1";

export interface WorkerBinding {
	runId: number;
	intentId: number;
	db: string;
	cwd: string;
	artifactDir: string;
	/** Maximum seconds for one bash call. */
	bashTimeoutSeconds?: number;
	/** The worker's time limit (setting workerTimeoutMinutes), and how long before it the wrap-up begins (0: none). */
	timeoutSeconds?: number;
	wrapUpSeconds?: number;
	/** "disabled" only when the user explicitly accepted running this review without the sandbox. */
	sandbox?: "enforced" | "disabled";
	/** Upstream (organization) proxy the sandbox proxy chains through. */
	upstreamProxy?: UpstreamProxy;
	/** Linux: bubblewrap binary chosen by the parent. */
	bwrapPath?: string;
	/** PEM files with certificate authorities of review targets (setting targetCaCerts). */
	targetCaCerts?: string[];
	/** Output language (setting outputLanguage); recorded text is checked against it. */
	outputLanguage?: string;
	/** Present when the worker may use the browser (policy browser.use, docs/DESIGN.md §26). */
	browser?: { commandTimeoutSeconds: number; idleTimeoutSeconds: number };
	/** Web research tools this worker has (docs/DESIGN.md §28.2), loaded from the parent's web extension. */
	web?: string[];
	/** What the activity record keeps (setting activityLog, docs/DESIGN.md §30); absent means full. */
	activity?: ActivityLevel;
	/** Present when the worker may use IDA (policy ida.use, docs/DESIGN.md §34). */
	ida?: IdaBinding;
}

export interface IdaBinding {
	server: IdaServer;
	uv: string;
	uvx?: string;
	/** pi-security's IDA directory (.pi-security/ida). */
	root: string;
	executeTimeoutSeconds: number;
}

function idaBinding(raw: unknown): IdaBinding | undefined {
	const b = raw as Partial<IdaBinding> | undefined;
	if (!b || typeof b !== "object" || typeof b.uv !== "string" || typeof b.root !== "string" || !b.server || typeof b.server !== "object") return undefined;
	const s = b.server as Partial<IdaServer> & { dir?: unknown; version?: unknown; source?: unknown };
	const server: IdaServer | undefined =
		s.kind === "project" && typeof s.dir === "string"
			? { kind: "project", dir: s.dir, source: String(s.source ?? ""), ...(typeof s.version === "string" ? { version: s.version } : {}) }
			: s.kind === "uvx"
				? { kind: "uvx", source: String(s.source ?? "") }
				: undefined;
	if (!server) return undefined;
	return { server, uv: b.uv, ...(typeof b.uvx === "string" ? { uvx: b.uvx } : {}), root: b.root, executeTimeoutSeconds: positive(b.executeTimeoutSeconds, 120) };
}

export const DEFAULT_BASH_TIMEOUT_SECONDS = 300;
export const DEFAULT_BROWSER_COMMAND_TIMEOUT_SECONDS = 60;
export const DEFAULT_BROWSER_IDLE_TIMEOUT_SECONDS = 600;

function positive(value: unknown, fallback: number): number {
	const n = Number(value);
	return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Clamp a bash call's timeout (seconds) to the cap; a missing timeout becomes the cap. */
export function capBashTimeout(requested: unknown, cap: number): number {
	const n = typeof requested === "number" && Number.isFinite(requested) && requested > 0 ? requested : cap;
	return Math.min(n, cap);
}

export function readBinding(raw = process.env.PI_SUBAGENT_EXTENSION_BINDINGS): WorkerBinding | undefined {
	if (!raw) return undefined;
	try {
		const b = (JSON.parse(raw) as Record<string, Partial<WorkerBinding>>)[BINDING_NAMESPACE];
		if (!b || !b.intentId || !b.db || !b.artifactDir) return undefined;
		const cap = Number(b.bashTimeoutSeconds);
		const up = b.upstreamProxy && typeof b.upstreamProxy === "object" ? b.upstreamProxy : undefined;
		return {
			runId: Number(b.runId),
			intentId: Number(b.intentId),
			db: String(b.db),
			cwd: String(b.cwd ?? process.cwd()),
			artifactDir: String(b.artifactDir),
			bashTimeoutSeconds: Number.isFinite(cap) && cap > 0 ? cap : DEFAULT_BASH_TIMEOUT_SECONDS,
			...(Number(b.timeoutSeconds) > 0 ? { timeoutSeconds: Number(b.timeoutSeconds) } : {}),
			...(Number(b.wrapUpSeconds) > 0 ? { wrapUpSeconds: Number(b.wrapUpSeconds) } : {}),
			// Anything but an explicit "disabled" means the sandbox is required.
			sandbox: b.sandbox === "disabled" ? "disabled" : "enforced",
			...(up ? { upstreamProxy: up } : {}),
			...(typeof b.bwrapPath === "string" && b.bwrapPath ? { bwrapPath: b.bwrapPath } : {}),
			...(Array.isArray(b.targetCaCerts) ? { targetCaCerts: b.targetCaCerts.filter((p: unknown): p is string => typeof p === "string") } : {}),
			...(b.browser && typeof b.browser === "object"
				? {
						browser: {
							commandTimeoutSeconds: positive(b.browser.commandTimeoutSeconds, DEFAULT_BROWSER_COMMAND_TIMEOUT_SECONDS),
							idleTimeoutSeconds: positive(b.browser.idleTimeoutSeconds, DEFAULT_BROWSER_IDLE_TIMEOUT_SECONDS),
						},
					}
				: {}),
			...(Array.isArray(b.web) ? { web: b.web.filter((n: unknown): n is string => typeof n === "string") } : {}),
			...(idaBinding(b.ida) ? { ida: idaBinding(b.ida)! } : {}),
		};
	} catch {
		return undefined;
	}
}

/** The review database and its WAL files: never writable by model-driven commands or tools. */
export function recordFiles(dbPath: string): string[] {
	return [dbPath, `${dbPath}-wal`, `${dbPath}-shm`];
}

/**
 * Tell the worker once, when its wrap-up begins, to record what it has and to finish. The message is
 * queued behind the tool call in progress (steer), which the wrap-up's command limit keeps short.
 * finished: the worker already completed its intent and only has its closing words left.
 * Returns what cancels the timer.
 */
export function armWrapUp(pi: Pick<ExtensionAPI, "sendUserMessage">, wrapUp: WrapUp, opts: { finished: () => boolean; told?: (minutes: number) => void }): () => void {
	if (!wrapUp.enabled) return () => {};
	const timer = setTimeout(() => {
		wrapUp.begin();
		try {
			if (opts.finished()) return;
			const minutes = wrapUp.minutesLeft();
			pi.sendUserMessage(workerWrapUpMessage(minutes), { deliverAs: "steer" });
			opts.told?.(minutes);
		} catch {
			// the worker goes on as it would without the notice
		}
	}, wrapUp.msUntilStart());
	timer.unref?.();
	return () => clearTimeout(timer);
}

/**
 * Remind the worker of its assignment each time its conversation was compacted. A worker that runs for
 * hours fills its context, and the assignment it read at the start is what the summary keeps least
 * exactly. pi compacts within a run, so the message is queued into it (steer). finished: the worker
 * already completed its intent, and must not be set to work again.
 */
export function remindAfterCompaction(pi: Pick<ExtensionAPI, "on" | "sendUserMessage">, finished: () => boolean): void {
	pi.on("session_compact", () => {
		try {
			if (!finished()) pi.sendUserMessage(WORKER_COMPACTED, { deliverAs: "steer" });
		} catch {
			// the worker goes on as it would without the reminder
		}
	});
}

export default async function workerExtension(pi: ExtensionAPI) {
	const binding = readBinding();
	if (!binding) {
		// Fail closed: without a binding the worker tools cannot exist, and the allowlist check
		// in pi-subagents rejects the launch before the first model request.
		throw new Error("pi-security worker launched without a pi-security/1 extension binding");
	}
	mkdirSync(binding.artifactDir, { recursive: true });
	const launch = serverLaunch();
	const proxy = await registerMcpProxyTools(pi, {
		...launch,
		cwd: binding.cwd,
		clientName: `pi-security-worker-${binding.intentId}`,
		env: {
			PI_SECURITY_ROLE: "worker",
			PI_SECURITY_DB: binding.db,
			PI_SECURITY_CWD: binding.cwd,
			PI_SECURITY_RUN_ID: String(binding.runId),
			PI_SECURITY_INTENT_ID: String(binding.intentId),
			PI_SECURITY_ARTIFACT_DIR: binding.artifactDir,
			...(binding.outputLanguage ? { PI_SECURITY_LANGUAGE: binding.outputLanguage } : {}),
		},
	});

	let db: Db | undefined;
	try {
		db = openDb(binding.db);
	} catch {
		db = undefined;
	}
	// What this worker does, call by call, for the web UI's Activity (docs/DESIGN.md §30).
	const activity = new ActivityRecorder({ db: () => db, runId: () => binding.runId, actor: "worker", intentId: binding.intentId, level: binding.activity ?? "full" });
	pi.on("tool_execution_start", (event) => activity.toolStart(event.toolCallId, event.toolName, event.args));
	pi.on("tool_execution_end", (event) => activity.toolEnd(event.toolCallId, event.toolName, event.result, event.isError, event.durationMs));
	pi.on("message_end", (event) => activity.message(event.message));

	// Tokens and cost while the worker runs, after each reply, so the run's usage is current before the
	// worker ends (docs/DESIGN.md §19.2). The parent's final record replaces this count when it ends.
	const usage = new LiveWorkerUsage(() => db, binding.runId, binding.intentId);
	pi.on("session_start", (_event, ctx) => {
		try {
			usage.start(ctx.sessionManager.getSessionFile());
		} catch {
			// usage is informational; never disturb the worker
		}
	});
	pi.on("message_end", (event, ctx) => {
		try {
			usage.reply(event.message, ctx.sessionManager.getSessionFile());
		} catch {
			// usage is informational; never disturb the worker
		}
	});
	pi.on("session_compact", (event, ctx) => {
		try {
			usage.compacted(event.compactionEntry, ctx.sessionManager.getSessionFile());
		} catch {
			// usage is informational; never disturb the worker
		}
	});

	const enforcer = new PolicyEnforcer({
		db: () => db,
		runId: () => binding.runId,
		actor: "worker",
		intentId: binding.intentId,
		cwd: binding.cwd,
		protectedPaths: recordFiles(binding.db),
		inspecting: () => !!sandbox?.inspecting(),
	});

	// Start the sandbox now; commands wait for it. A sandbox that cannot start refuses every command
	// (the user approved this run with the sandbox, so it never silently runs without it).
	let sandbox: CommandSandbox | undefined;
	let ready: Promise<string | undefined> = Promise.resolve(undefined);
	if (binding.sandbox !== "disabled") {
		sandbox = createSandbox();
		ready = sandbox
			.start(enforcer.judge, binding.upstreamProxy, {
				...(binding.bwrapPath ? { bwrapPath: binding.bwrapPath } : {}),
				...(binding.targetCaCerts?.length ? { targetCaCerts: binding.targetCaCerts } : {}),
				requestJudge: enforcer.judgeRequest,
				tunnelJudge: enforcer.judgeTunnel,
			})
			.then(
			() => {
				try {
					if (db) addEvent(db, binding.runId, "worker_sandbox_ready", "system", `${labelOf(db, binding.intentId)}: bash runs in the sandbox`, binding.intentId);
				} catch {
					// the event is informational
				}
				return undefined;
			},
			(error: Error) => {
				const failure = `the sandbox could not start in this worker (${explainSandboxFailure(error.message)})`;
				enforcer.recordSandboxFailure(failure);
				return failure;
			},
		);
	}
	const mode = async (): Promise<BashMode> => {
		if (!sandbox) return { kind: "direct" };
		const failure = await ready;
		if (failure) {
			enforcer.recordSandboxFailure(failure);
			return { kind: "refuse", reason: failure };
		}
		return { kind: "sandbox", sandbox, fs: enforcer.sandboxFs(), upstream: !!binding.upstreamProxy, inspect: enforcer.wantsInspection() };
	};

	pi.on("session_start", (_event, ctx) => {
		pi.registerTool(sandboxedBashTool(pi, ctx.cwd || binding.cwd, mode));
	});

	// The browser runs in this worker's sandbox, in the proxy mode the policy needs (docs/DESIGN.md §26.3).
	let browser: BrowserSession | undefined;
	// One session per worker, also when the model calls the tool several times in one turn (parallel calls).
	let opening: Promise<BrowserSession> | undefined;
	if (binding.browser) {
		const settings = binding.browser;
		const open = async (): Promise<BrowserSession> => {
			if (sandbox) {
				const failure = await ready;
				if (failure) {
					enforcer.recordSandboxFailure(failure);
					throw new Error(`pi-security: ${failure}; the browser was not started`);
				}
			}
			browser = new BrowserSession({
				name: `intent-${binding.intentId}`,
				outputDir: join(binding.artifactDir, "browser"),
				...(sandbox ? { sandbox } : {}),
				inspect: () => enforcer.wantsInspection(),
				commandTimeoutMs: settings.commandTimeoutSeconds * 1000,
				idleTimeoutMs: settings.idleTimeoutSeconds * 1000,
				node: nodeBinary(),
			});
			return browser;
		};
		pi.registerTool(
			browserToolDefinition({
				refusal: () => (enforcer.browserAllowed() ? undefined : enforcer.recordBrowserRefusal()),
				session: () => {
					opening ??= open().catch((error) => {
						opening = undefined;
						throw error;
					});
					return opening;
				},
			}) as never,
		);
	}

	// IDA (docs/DESIGN.md §34.5): one ida-mcp server for this worker, started on the first IDA call.
	let ida: IdaSession | undefined;
	if (binding.ida) {
		const settings = binding.ida;
		for (const tool of idaToolDefinitions({
			refusal: () => (enforcer.idaAllowed() ? undefined : enforcer.recordIdaRefusal()),
			session: async () => {
				ida ??= new IdaSession({
					launch: idaServerLaunch(settings.server, { uv: settings.uv, ...(settings.uvx ? { uvx: settings.uvx } : {}), root: settings.root }),
					root: settings.root,
					clientName: `pi-security-worker-${binding.intentId}`,
					node: nodeBinary(),
				});
				return ida;
			},
			cwd: binding.cwd,
			root: settings.root,
			artifactDir: binding.artifactDir,
			maxTimeoutSeconds: settings.executeTimeoutSeconds,
		}))
			pi.registerTool(tool as never);
	}

	// The worker's last minutes: it is told once to record and finish, and what takes long is no longer started.
	// pi-subagents stops the worker by its own clock, which started before this process did.
	const wrapUp = new WrapUp({ timeoutSeconds: binding.timeoutSeconds, wrapUpSeconds: binding.wrapUpSeconds, marginSeconds: START_MARGIN_SECONDS });
	const finished = () => !!(db && getNodeRow(db, binding.intentId)?.body.outcome);
	remindAfterCompaction(pi, finished);
	const disarmWrapUp = armWrapUp(pi, wrapUp, {
		finished,
		told: (minutes) => {
			if (db) addEvent(db, binding.runId, "worker_wrap_up", "system", `${labelOf(db, binding.intentId)}: its worker was told to record and finish, ${minutes} min before its time limit`, binding.intentId);
		},
	});
	const slowTool = (name: string) => name === "browser" || name.startsWith("ida_") || (binding.web ?? []).includes(name);

	// A web extension may start with its tools switched off (behind a loader tool); the worker's
	// prompt says it has them, so they are switched on before the first request.
	const webTools = binding.web ?? [];
	if (webTools.length)
		pi.on("before_agent_start", () => {
			const registered = new Set(pi.getAllTools().map((t) => t.name));
			const missing = webTools.filter((n) => registered.has(n) && !pi.getActiveTools().includes(n));
			if (missing.length) pi.setActiveTools([...pi.getActiveTools(), ...missing]);
		});

	pi.on("tool_call", async (event) => {
		const late = wrapUp.refusal(event.toolName, slowTool);
		if (late) return { block: true, reason: `pi-security: ${late}` };
		if (webTools.includes(event.toolName)) {
			const reason = await webToolRefusal(event.toolName, event.input, {
				policy: db ? getPolicy(db, binding.runId)?.policy : undefined,
				scope: db ? getScope(db, binding.runId) : undefined,
			});
			return reason ? { block: true, reason } : undefined;
		}
		if (event.toolName === "bash") {
			const input = event.input as { timeout?: number };
			input.timeout = wrapUp.bashCap(capBashTimeout(input.timeout, binding.bashTimeoutSeconds ?? DEFAULT_BASH_TIMEOUT_SECONDS));
			return undefined;
		}
		const path = toolWritePath(event.toolName, event.input);
		const reason = path ? enforcer.checkRecordWrite(path) : undefined;
		return reason ? { block: true, reason: `pi-security: ${reason}. Record results with the pi-security tools.` } : undefined;
	});

	pi.on("session_shutdown", async () => {
		disarmWrapUp();
		activity.close();
		// A worker stopped during an IDA call: the call is cancelled and the IDA it kept busy is ended (docs/DESIGN.md §34.6).
		const idaClosed = await ida?.close().catch(() => ({ ended: [] as number[] }));
		if (idaClosed?.ended.length && db) {
			try {
				addEvent(
					db,
					binding.runId,
					"ida_ended",
					"system",
					`${labelOf(db, binding.intentId)}: the worker stopped during an IDA call; IDA process ${idaClosed.ended.join(", ")} ${GRACEFUL_END ? "was told to save and exit (killed after 8 s if it did not, losing unsaved changes)" : "was ended (on Windows IDA cannot be told to save first: changes since its last save are lost)"}. Other workers open that database again.`,
					binding.intentId,
				);
			} catch {
				// the event is informational
			}
		}
		await browser?.dispose().catch(() => {});
		await proxy.close();
		await sandbox?.stop();
		try {
			db?.close();
		} catch {
			// ignore
		}
	});
}

