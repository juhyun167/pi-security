// pi-security settings: ~/.pi/agent/pi-security.json, then <project>/.pi/pi-security.json for trusted projects.
import { ACTIVITY_LEVELS, type ActivityLevel } from "./core/activity.ts";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { languageName } from "./core/language.ts";
import { DEFAULT_REPORT_THINKING, REPORT_THINKING_LEVELS, type ReportThinking } from "./report/thinking.ts";

/** Workers that may run at once: the default, and the most the maxWorkers setting allows. */
export const MAX_WORKERS = 32;

export interface PiSecurityConfig {
	/** Concurrent workers, 1 to MAX_WORKERS. */
	maxWorkers: number;
	/**
	 * A worker is stopped after this many minutes, 5 to 240. Long enough by default for work that needs hours
	 * of one line of thought (a driver, a protocol); a worker that is done earlier ends earlier.
	 */
	workerTimeoutMinutes: number;
	/**
	 * Minutes before its time limit at which a worker is told to record what it has and to finish, with
	 * what remains as leads (src/core/wrap-up.ts). Never more than half of workerTimeoutMinutes. 0 turns it off.
	 */
	workerWrapUpMinutes: number;
	/** Worker model, e.g. "anthropic/claude-sonnet-4-5". Omit to use pi-subagents defaults. */
	workerModel?: string;
	workerThinking?: string;
	/** Planner model, e.g. "anthropic/claude-sonnet-5-5". Omit to use the model of the session that runs the review. */
	plannerModel?: string;
	/** Thinking level of planner rounds: off, minimal, low, medium, high, xhigh, max. Omit to use the session's. */
	plannerThinking?: string;
	/** A planner round is stopped after this many minutes; what it did not record is lost. */
	plannerTimeoutMinutes: number;
	/**
	 * A planner round starts when nothing has changed for this many minutes while workers run, so that
	 * the planner looks at intents that need attention. 0 turns it off.
	 */
	plannerHeartbeatMinutes: number;
	/** Model for /security-review report, e.g. "anthropic/claude-sonnet-5-5". Omit to use the session's model. */
	reportModel?: string;
	/** Thinking level of the report's model calls: off, minimal, low, medium, high, xhigh, max. Clamped to the model. */
	reportThinking: ReportThinking;
	/** Extra extension paths loaded into workers (for example an extension that registers the model provider). */
	workerExtensions: string[];
	panelShortcut: string;
	/** "auto": the language of the request (docs/DESIGN.md §25); otherwise the English name of a language. */
	outputLanguage: string;
	/** Hide pi-subagents completion notices for security workers from the front session's model input. */
	hideWorkerNotifications: boolean;
	/**
	 * Pause the run when the model API fails for a planner round or a worker after pi's own retries (a rate
	 * limit, a gateway error, a lost connection, a refused key): nothing runs until /security-review
	 * resume (docs/DESIGN.md §35). Off: a failed worker goes to the planner, and a failed round is tried again later.
	 */
	pauseOnProviderError: boolean;
	/** How long changes are collected before a planner round starts, so that workers ending together are told in one round. */
	wakeDebounceMs: number;
	/** Upper bound for a single worker bash call, in seconds. Long waits go back to the planner instead. */
	workerBashTimeoutSeconds: number;
	/**
	 * Organization proxy that sandboxed commands must go through for outbound access. When omitted,
	 * HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY of the pi process are used.
	 */
	upstreamProxy?: { http?: string; https?: string; noProxy?: string };
	/**
	 * false: new runs start without the sandbox and without asking (docs/DESIGN.md §15.5). Their bash
	 * commands, workers and browser are then not restricted by the approved policy. Runs already
	 * recorded with the sandbox keep it when resumed.
	 */
	sandbox: boolean;
	/**
	 * Linux: bubblewrap binary for the sandbox. Defaults to /usr/local/lib/pi-security/bwrap when
	 * scripts/setup-ubuntu-bwrap.sh installed it, else the system bwrap.
	 */
	sandboxBwrapPath?: string;
	/**
	 * PEM files with certificate authorities the sandbox proxy should trust when it inspects HTTPS:
	 * the CA of a review target with a private certificate, or of a TLS-inspecting organization proxy.
	 */
	targetCaCerts: string[];
	/** Upper bound for one browser command of a worker, in seconds (docs/DESIGN.md §26.9). */
	browserCommandTimeoutSeconds: number;
	/** A worker's browser stops (state saved) after this many seconds without a command. */
	browserIdleTimeoutSeconds: number;
	/** Browser for the user's own login (request_user_login): "chromium" (downloaded) or "chrome" (installed Google Chrome). */
	browserLoginChannel: "chromium" | "chrome";
	/** How long request_user_login waits for the user, in minutes. */
	browserLoginTimeoutMinutes: number;
	/**
	 * ida-mcp source directory to run (docs/DESIGN.md §34.2), for example a clone. Omit to use the
	 * ida-mcp pi package, the IDA plugin hcli installed, or PyPI, in that order.
	 */
	idaMcpPath?: string;
	/** Upper bound for one ida_execute_python call of a worker, in seconds (docs/DESIGN.md §34.5). */
	idaExecuteTimeoutSeconds: number;
	/** Port of the web UI (docs/web-ui/ARCHITECTURE.md §2.2); omit to use the directory's own port. */
	webPort?: number;
	/**
	 * What the run's activity record keeps (docs/DESIGN.md §30): "full" tool calls and messages,
	 * "commands" tool calls only, "off" nothing.
	 */
	activityLog: ActivityLevel;
	/**
	 * true: new runs start in auto mode (docs/DESIGN.md §36). After the scope and the first rules are
	 * confirmed, a question nobody answers within autoModeWaitSeconds is answered by a reviewer model
	 * that follows the user's stated intent, and a run stopped by a model API failure is resumed by
	 * itself. /security-review auto on|off switches it for the live run.
	 */
	autoMode: boolean;
	/** Auto mode: how long a question waits for the user before it is answered automatically. */
	autoModeWaitSeconds: number;
	/** Auto mode: the reviewer's model, e.g. "anthropic/claude-sonnet-5-5". Omit to use the session's model. */
	autoModeModel?: string;
	/** Auto mode: thinking level of the reviewer's calls: off, minimal, low, medium, high, xhigh, max. Clamped to the model. */
	autoModeThinking: ReportThinking;
}

/** Thinking levels a planner round can be started with (pi-subagents' delegation request). */
export const PLANNER_THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"] as const;

export const DEFAULT_CONFIG: PiSecurityConfig = {
	maxWorkers: MAX_WORKERS,
	workerTimeoutMinutes: 120,
	workerWrapUpMinutes: 3,
	plannerTimeoutMinutes: 10,
	plannerHeartbeatMinutes: 10,
	workerExtensions: [],
	// Free in pi (ctrl+] is the editor's jump to character) and in the extensions pi-security is used with.
	panelShortcut: "ctrl+\\",
	reportThinking: DEFAULT_REPORT_THINKING,
	targetCaCerts: [],
	outputLanguage: "auto",
	hideWorkerNotifications: true,
	pauseOnProviderError: true,
	sandbox: true,
	activityLog: "full",
	wakeDebounceMs: 2000,
	workerBashTimeoutSeconds: 300,
	browserCommandTimeoutSeconds: 60,
	browserIdleTimeoutSeconds: 600,
	browserLoginChannel: "chromium",
	browserLoginTimeoutMinutes: 15,
	idaExecuteTimeoutSeconds: 120,
	autoMode: false,
	autoModeWaitSeconds: 30,
	autoModeThinking: DEFAULT_REPORT_THINKING,
};

function readJson(path: string): Record<string, unknown> {
	if (!existsSync(path)) return {};
	try {
		const value = JSON.parse(readFileSync(path, "utf8"));
		return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
	} catch {
		return {};
	}
}

export function loadConfig(agentDir: string, projectConfigDir: string | undefined): { config: PiSecurityConfig; warnings: string[] } {
	const merged = {
		...readJson(join(agentDir, "pi-security.json")),
		...(projectConfigDir ? readJson(join(projectConfigDir, "pi-security.json")) : {}),
		// Explicit override file (CI, end-to-end tests); never written by pi-security.
		...(process.env.PI_SECURITY_CONFIG ? readJson(process.env.PI_SECURITY_CONFIG) : {}),
	};
	const warnings: string[] = [];
	const config: PiSecurityConfig = { ...DEFAULT_CONFIG };
	const num = (key: keyof PiSecurityConfig, min: number, max: number) => {
		const v = merged[key];
		if (v === undefined) return;
		if (typeof v === "number" && Number.isInteger(v) && v >= min && v <= max) (config as unknown as Record<string, unknown>)[key] = v;
		else warnings.push(`pi-security: ${key} must be an integer between ${min} and ${max}; using ${config[key]}`);
	};
	num("maxWorkers", 1, MAX_WORKERS);
	num("workerTimeoutMinutes", 5, 240);
	num("workerWrapUpMinutes", 0, 30);
	num("plannerTimeoutMinutes", 1, 120);
	num("plannerHeartbeatMinutes", 0, 240);
	num("wakeDebounceMs", 0, 60000);
	num("workerBashTimeoutSeconds", 30, 3600);
	num("browserCommandTimeoutSeconds", 10, 600);
	num("browserIdleTimeoutSeconds", 60, 7200);
	num("browserLoginTimeoutMinutes", 1, 120);
	num("idaExecuteTimeoutSeconds", 10, 1800);
	num("autoModeWaitSeconds", 5, 3600);
	if (typeof merged.autoMode === "boolean") config.autoMode = merged.autoMode;
	else if (merged.autoMode !== undefined) warnings.push("pi-security: autoMode must be true or false; using false");
	if (typeof merged.autoModeModel === "string" && /^[^/\s]+\/\S+$/.test(merged.autoModeModel.trim())) config.autoModeModel = merged.autoModeModel.trim();
	else if (merged.autoModeModel !== undefined) warnings.push('pi-security: autoModeModel must look like "provider/model-id"; using the session model');
	if ((REPORT_THINKING_LEVELS as readonly unknown[]).includes(merged.autoModeThinking)) config.autoModeThinking = merged.autoModeThinking as ReportThinking;
	else if (merged.autoModeThinking !== undefined) warnings.push(`pi-security: autoModeThinking must be one of ${REPORT_THINKING_LEVELS.join(", ")}; using ${DEFAULT_REPORT_THINKING}`);
	if (typeof merged.idaMcpPath === "string" && merged.idaMcpPath.trim()) config.idaMcpPath = merged.idaMcpPath.trim();
	else if (merged.idaMcpPath !== undefined) warnings.push("pi-security: idaMcpPath must be a directory path; ignoring it");
	if (merged.webPort !== undefined) {
		if (typeof merged.webPort === "number" && Number.isInteger(merged.webPort) && merged.webPort >= 1024 && merged.webPort <= 65535) config.webPort = merged.webPort;
		else warnings.push("pi-security: webPort must be an integer between 1024 and 65535; using the directory's own port");
	}
	if (merged.browserLoginChannel === "chromium" || merged.browserLoginChannel === "chrome") config.browserLoginChannel = merged.browserLoginChannel;
	else if (merged.browserLoginChannel !== undefined) warnings.push('pi-security: browserLoginChannel must be "chromium" or "chrome"; using "chromium"');
	if (typeof merged.workerModel === "string" && merged.workerModel.trim()) config.workerModel = merged.workerModel.trim();
	if (typeof merged.workerThinking === "string" && merged.workerThinking.trim()) config.workerThinking = merged.workerThinking.trim();
	if (typeof merged.plannerModel === "string" && /^[^/\s]+\/\S+$/.test(merged.plannerModel.trim())) config.plannerModel = merged.plannerModel.trim();
	else if (merged.plannerModel !== undefined) warnings.push('pi-security: plannerModel must look like "provider/model-id"; using the session model');
	if ((PLANNER_THINKING_LEVELS as readonly unknown[]).includes(merged.plannerThinking)) config.plannerThinking = merged.plannerThinking as string;
	else if (merged.plannerThinking !== undefined) warnings.push(`pi-security: plannerThinking must be one of ${PLANNER_THINKING_LEVELS.join(", ")}; using the session's`);
	if (typeof merged.reportModel === "string" && /^[^/\s]+\/\S+$/.test(merged.reportModel.trim())) config.reportModel = merged.reportModel.trim();
	else if (merged.reportModel !== undefined) warnings.push('pi-security: reportModel must look like "provider/model-id"; using the session model');
	if ((REPORT_THINKING_LEVELS as readonly unknown[]).includes(merged.reportThinking)) config.reportThinking = merged.reportThinking as ReportThinking;
	else if (merged.reportThinking !== undefined) warnings.push(`pi-security: reportThinking must be one of ${REPORT_THINKING_LEVELS.join(", ")}; using ${DEFAULT_REPORT_THINKING}`);
	if (Array.isArray(merged.workerExtensions)) config.workerExtensions = merged.workerExtensions.filter((p): p is string => typeof p === "string");
	if (typeof merged.panelShortcut === "string" && merged.panelShortcut.trim()) config.panelShortcut = merged.panelShortcut.trim();
	if (Array.isArray(merged.targetCaCerts) && merged.targetCaCerts.every((p) => typeof p === "string" && p.trim()))
		config.targetCaCerts = (merged.targetCaCerts as string[]).map((p) => (p.startsWith("~/") ? join(homedir(), p.slice(2)) : p));
	else if (merged.targetCaCerts !== undefined) warnings.push("pi-security: targetCaCerts must be a list of PEM file paths; ignoring it");
	if (merged.outputLanguage === "auto") config.outputLanguage = "auto";
	else if (languageName(merged.outputLanguage)) config.outputLanguage = languageName(merged.outputLanguage)!;
	else if (merged.outputLanguage !== undefined) warnings.push('pi-security: outputLanguage must be "auto" or a language such as "ko", "en", or "Japanese"; using "auto"');
	if (merged.upstreamProxy !== undefined) {
		const u = merged.upstreamProxy as Record<string, unknown> | null;
		const fields = ["http", "https", "noProxy"] as const;
		if (u && typeof u === "object" && fields.some((f) => typeof u[f] === "string") && Object.keys(u).every((k) => (fields as readonly string[]).includes(k) && typeof u[k] === "string"))
			config.upstreamProxy = Object.fromEntries(fields.filter((f) => typeof u[f] === "string" && (u[f] as string).trim()).map((f) => [f, (u[f] as string).trim()]));
		else warnings.push('pi-security: upstreamProxy must be an object with string fields "http", "https", "noProxy"; ignoring it');
	}
	if (typeof merged.sandboxBwrapPath === "string" && merged.sandboxBwrapPath.trim()) config.sandboxBwrapPath = merged.sandboxBwrapPath.trim();
	else if (merged.sandboxBwrapPath !== undefined) warnings.push("pi-security: sandboxBwrapPath must be a path string; ignoring it");
	if (typeof merged.sandbox === "boolean") config.sandbox = merged.sandbox;
	else if (merged.sandbox !== undefined) warnings.push("pi-security: sandbox must be true or false; using true");
	if (typeof merged.hideWorkerNotifications === "boolean") config.hideWorkerNotifications = merged.hideWorkerNotifications;
	if (typeof merged.pauseOnProviderError === "boolean") config.pauseOnProviderError = merged.pauseOnProviderError;
	else if (merged.pauseOnProviderError !== undefined) warnings.push("pi-security: pauseOnProviderError must be true or false; using true");
	if (ACTIVITY_LEVELS.includes(merged.activityLog as ActivityLevel)) config.activityLog = merged.activityLog as ActivityLevel;
	else if (merged.activityLog !== undefined) warnings.push('pi-security: activityLog must be "full", "commands", or "off"; using "full"');
	return { config, warnings };
}
