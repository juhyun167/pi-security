// The worker's IDA tools (docs/DESIGN.md §34.5): the ida-mcp server's tools under pi-security's
// control. Binaries are opened from a copy in pi-security's IDA directory, the GUI cannot be asked
// for, Python calls get a capped timeout, and every call first checks that the policy in force still
// allows IDA. Long results are cut, with the whole text saved in the worker's artifact directory.
import { existsSync, mkdirSync, statSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { expandHome } from "./install.ts";
import type { IdaCallResult, IdaSession } from "./session.ts";
import { analysisCopy } from "./store.ts";

export const IDA_TOOL_NAMES = ["ida_open_database", "ida_execute_python", "ida_reference", "ida_list_databases", "ida_save_database", "ida_close_database"] as const;

/** Tool names of the ida-mcp server; other agents and pi's MCP support expose them under these names. */
const SERVER_TOOLS = ["open_database", "execute_python", "reference", "list_databases", "save_database", "close_database"];

/**
 * Tools of an IDA integration pi-security did not set up: the ida-mcp pi package (ida_*), or an MCP
 * server configured for pi (mcp__<server>__*). The planner must not run IDA itself (docs/DESIGN.md §34.7).
 */
export function isForeignIdaTool(name: string): boolean {
	const m = /^(?:ida_|mcp__[A-Za-z0-9_]+?__)(\w+)$/.exec(name);
	return !!m && SERVER_TOOLS.includes(m[1]!) && m[1] !== "reference";
}

const MAX_TEXT = 30_000;

export interface IdaToolDeps {
	session(): Promise<IdaSession>;
	/** Refusal reason when the policy in force does not allow IDA (recorded by the caller). */
	refusal(): string | undefined;
	/** The worker's working directory: relative paths are resolved against it. */
	cwd: string;
	/** pi-security's IDA directory; copies go to its store. */
	root: string;
	/** Where full outputs that were cut are saved. */
	artifactDir: string;
	/** Upper bound for ida_execute_python's timeout, in seconds. */
	maxTimeoutSeconds: number;
}

const instance = { instance_id: { type: "string", description: "Database instance id; omit for the current one" } };

export function idaToolDescriptions(maxTimeoutSeconds: number): Record<(typeof IDA_TOOL_NAMES)[number], string> {
	return {
		ida_open_database:
			"Open a compiled binary (or an .i64/.idb database) in IDA Pro and make it current. pi-security analyzes a copy kept in .pi-security/ida/store/<sha256>/, shared with other workers and runs; the target's directory is not changed. The first open runs auto-analysis. load_options (processor, file_type such as binary, image_base, entry_point) apply only when the copy has no database yet.",
		ida_execute_python: `Run IDAPython against the current (or the given) database: \`db\` is the ida-domain Database, \`ida_domain\` and the ida_* modules are importable, and a trailing expression is returned with stdout and stderr. Globals persist between your calls. Look the API up with ida_reference first. timeout is in seconds, at most ${maxTimeoutSeconds}; analysis that the first call waits for is not counted. Runs outside the sandbox: analysis of the open database only.`,
		ida_reference: "Look up the ida-domain Python API by task or name (for example \"decompile function\", \"xrefs to address\", \"list strings\"); returns signatures and examples.",
		ida_list_databases: "List the IDA databases open for pi-security, with their instance ids and which one is current.",
		ida_save_database: "Save the database so names, comments, and types you added persist. Closing saves too.",
		ida_close_database: "Release your hold on a database; IDA saves and closes it when no other worker holds it.",
	};
}

export function idaToolDefinitions(deps: IdaToolDeps) {
	const descriptions = idaToolDescriptions(deps.maxTimeoutSeconds);
	const define = (name: (typeof IDA_TOOL_NAMES)[number], label: string, properties: Record<string, unknown>, required: string[], run: (params: Record<string, unknown>, signal?: AbortSignal) => Promise<string>) => ({
		name,
		label,
		description: descriptions[name],
		parameters: { type: "object", properties, required, additionalProperties: false } as never,
		async execute(_toolCallId: string, params: Record<string, unknown>, signal?: AbortSignal) {
			// Closing is always allowed, so a worker can let go of a database after IDA was switched off.
			const refused = name === "ida_close_database" ? undefined : deps.refusal();
			if (refused) throw new Error(`pi-security: ${refused}. IDA cannot be used now; continue without it, or complete as blocked and say what the analysis was for.`);
			const text = await run(params ?? {}, signal);
			return { content: [{ type: "text" as const, text }], details: undefined };
		},
	});
	let saved = 0;
	// The model may call ida_open_database and the tools that use the database in one turn, which pi runs
	// in parallel: those calls wait until the opening in progress has finished (docs/DESIGN.md §34.5).
	let opening: Promise<unknown> = Promise.resolve();
	const afterOpening = () => opening.catch(() => {});
	const shown = (r: IdaCallResult, tool: string): string => {
		if (r.isError) throw new Error(r.text || `${tool} failed`);
		const text = render(r);
		if (text.length <= MAX_TEXT) return text;
		const dir = join(deps.artifactDir, "ida");
		mkdirSync(dir, { recursive: true });
		const file = join(dir, `${tool}-${Date.now()}-${++saved}.txt`);
		writeFileSync(file, text);
		return `${text.slice(0, MAX_TEXT)}\n\n[pi-security: output cut at ${MAX_TEXT} of ${text.length} characters; the whole output is in ${file}]`;
	};
	const idOnly = (p: Record<string, unknown>) => (typeof p.instance_id === "string" && p.instance_id ? { instance_id: p.instance_id } : {});

	return [
		define(
			"ida_open_database",
			"IDA open",
			{
				path: { type: "string", description: "The binary to analyze, absolute or relative to the working directory" },
				load_options: {
					type: "object",
					properties: {
						processor: { type: "string", description: "IDA processor module, e.g. metapc or arm" },
						file_type: { type: "string", description: "IDA input file type, e.g. binary for a raw image" },
						image_base: { type: "integer", description: "Load address (16-byte aligned)" },
						entry_point: { type: "integer", description: "Entry point address" },
					},
					additionalProperties: false,
				},
			},
			["path"],
			async (p, signal) => {
				const raw = String(p.path ?? "").trim();
				if (!raw) throw new Error("path is required");
				const expanded = expandHome(raw);
				const file = isAbsolute(expanded) ? expanded : resolve(deps.cwd, expanded);
				if (!existsSync(file) || !statSync(file).isFile()) throw new Error(`${file} is not a file`);
				const options = p.load_options && typeof p.load_options === "object" ? { load_options: p.load_options } : {};
				const previous = afterOpening();
				const run = (async () => {
					await previous;
					const copy = await analysisCopy(file, join(deps.root, "store"));
					const session = await deps.session();
					return { copy, session, r: await session.call("open_database", { path: copy.copy, set_current: true, ...options }, { ...(signal ? { signal } : {}), timeoutMs: 30 * 60_000 }) };
				})();
				opening = run;
				const { copy, session, r } = await run;
				if (!r.isError) session.noteDatabase(copy.copy);
				if (r.isError) return shown(r, "ida_open_database");
				const result = (r.structured ?? {}) as Record<string, unknown>;
				return JSON.stringify(
					{
						instance_id: result.instance_id,
						backend: result.backend,
						status: result.status,
						recovery: result.recovery,
						original: file,
						sha256: copy.sha256,
						analyzed_copy: copy.copy,
						database: copy.reused ? "an earlier database of this content was reused: names and comments in it may come from other workers" : "new",
						next: "Look the API up with ida_reference, then analyze with ida_execute_python.",
					},
					null,
					1,
				);
			},
		),
		define(
			"ida_execute_python",
			"IDA Python",
			{
				code: { type: "string", description: "Python code; db is the current database" },
				...instance,
				timeout: { type: "number", description: `Seconds, at most ${deps.maxTimeoutSeconds}` },
			},
			["code"],
			async (p, signal) => {
				const requested = typeof p.timeout === "number" && Number.isFinite(p.timeout) && p.timeout > 0 ? p.timeout : deps.maxTimeoutSeconds;
				const timeout = Math.min(requested, deps.maxTimeoutSeconds);
				await afterOpening();
				const session = await deps.session();
				// The request waits for the database's first auto-analysis before the code runs; that wait has its own bound in the server.
				const r = await session.call("execute_python", { code: String(p.code ?? ""), timeout, ...idOnly(p) }, { ...(signal ? { signal } : {}), timeoutMs: 30 * 60_000 });
				return shown(r, "ida_execute_python");
			},
		),
		define("ida_reference", "IDA reference", { query: { type: "string", description: "Task, class, or method name" } }, ["query"], async (p, signal) =>
			shown(await (await deps.session()).call("reference", { query: String(p.query ?? "") }, { ...(signal ? { signal } : {}), timeoutMs: 120_000 }), "ida_reference"),
		),
		define("ida_list_databases", "IDA databases", {}, [], async (_p, signal) => {
			await afterOpening();
			return shown(await (await deps.session()).call("list_databases", {}, { ...(signal ? { signal } : {}), timeoutMs: 120_000 }), "ida_list_databases");
		}),
		define("ida_save_database", "IDA save", { ...instance }, [], async (p, signal) => {
			await afterOpening();
			return shown(await (await deps.session()).call("save_database", idOnly(p), { ...(signal ? { signal } : {}), timeoutMs: 600_000 }), "ida_save_database");
		}),
		define("ida_close_database", "IDA close", { ...instance }, [], async (p, signal) => {
			await afterOpening();
			return shown(await (await deps.session()).call("close_database", idOnly(p), { ...(signal ? { signal } : {}), timeoutMs: 600_000 }), "ida_close_database");
		}),
	];
}

/** A result as text: execute_python as result, stdout, and stderr; other structured results as JSON. */
export function render(r: IdaCallResult): string {
	const s = r.structured as Record<string, unknown> | undefined;
	if (s && typeof s === "object" && "result" in s && ("stdout" in s || "stderr" in s)) {
		const value = typeof s.result === "string" ? s.result : JSON.stringify(s.result, null, 1);
		const parts = [`result: ${value}`];
		if (typeof s.stdout === "string" && s.stdout) parts.push(`stdout:\n${s.stdout.replace(/\n$/, "")}`);
		if (typeof s.stderr === "string" && s.stderr) parts.push(`stderr:\n${s.stderr.replace(/\n$/, "")}`);
		return parts.join("\n");
	}
	// A tool that returns a string (reference) arrives wrapped as { result }.
	if (s && typeof s === "object" && Object.keys(s).length === 1 && typeof s.result === "string") return s.result;
	return s !== undefined ? JSON.stringify(s, null, 1) : r.text;
}
