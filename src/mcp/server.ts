// stdio MCP server for the pi-security review record.
//   PI_SECURITY_ROLE=planner  → planner + history tools (registered by the parent via pi.registerMcpServer)
//   PI_SECURITY_ROLE=worker   → worker tools bound to PI_SECURITY_INTENT_ID (proxied by child/worker-ext.ts)
import { realpathSync } from "node:fs";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { openDb } from "../core/db.ts";
import { labelOf } from "../core/refs.ts";
import { invokeTool, type Role, type ToolContext, toolsFor } from "./tools.ts";

export const SERVER_NAME = "pi-security";
export const SERVER_VERSION = "0.1.0";

export function createServer(ctx: ToolContext): McpServer {
	const server = new McpServer(
		{ name: SERVER_NAME, version: SERVER_VERSION },
		{
			instructions:
				ctx.role === "planner"
					? "pi-security review record: planner and history tools for the live security review run."
					: `pi-security review record: worker tools bound to ${ctx.intentId ? labelOf(ctx.db, ctx.intentId) : "an intent"}.`,
		},
	);
	for (const def of toolsFor(ctx.role)) {
		server.registerTool(
			def.name,
			{ description: def.description, inputSchema: def.input, annotations: { readOnlyHint: !!def.readOnly, destructiveHint: false, openWorldHint: false } },
			async (args: unknown) => {
				const { text, isError } = invokeTool(def, ctx, args);
				return { content: [{ type: "text" as const, text }], isError };
			},
		);
	}
	slimToolList(server);
	return server;
}

/**
 * Schema keywords that every request would carry but that tell the model nothing it needs: the
 * JSON Schema dialect, closed objects, and the positive-id bound. The server still validates every
 * call with the full zod schema, so a call that breaks them is refused with an error.
 */
export function slimSchema(schema: unknown): unknown {
	if (Array.isArray(schema)) return schema.map(slimSchema);
	if (!schema || typeof schema !== "object") return schema;
	const out: Record<string, unknown> = {};
	for (const [key, value] of Object.entries(schema)) {
		if (key === "$schema" || (key === "additionalProperties" && value === false) || (key === "exclusiveMinimum" && value === 0)) continue;
		out[key] = key === "properties" && value && typeof value === "object" ? Object.fromEntries(Object.entries(value).map(([k, v]) => [k, slimSchema(v)])) : slimSchema(value);
	}
	return out;
}

/** Wrap the SDK's tools/list handler so that the listed input schemas are slimmed (see slimSchema). */
function slimToolList(server: McpServer): void {
	const protocol = server.server as unknown as { _requestHandlers: Map<string, (request: unknown, extra: unknown) => Promise<{ tools: Array<Record<string, unknown>> }>> };
	const list = protocol._requestHandlers.get("tools/list");
	if (!list) return;
	server.server.removeRequestHandler("tools/list");
	server.server.setRequestHandler(ListToolsRequestSchema, async (request, extra) => {
		const result = await list(request, extra);
		return { ...result, tools: result.tools.map((t) => ({ ...t, inputSchema: slimSchema(t.inputSchema) })) } as never;
	});
}

export async function main(): Promise<void> {
	const role = (process.env.PI_SECURITY_ROLE ?? "") as Role;
	if (role !== "planner" && role !== "worker") throw new Error("PI_SECURITY_ROLE must be planner or worker");
	const dbPath = process.env.PI_SECURITY_DB;
	if (!dbPath) throw new Error("PI_SECURITY_DB is required");
	const intentId = process.env.PI_SECURITY_INTENT_ID ? Number(process.env.PI_SECURITY_INTENT_ID) : undefined;
	if (role === "worker" && !intentId) throw new Error("PI_SECURITY_INTENT_ID is required for the worker role");
	const db = openDb(dbPath);
	const server = createServer({
		db,
		role,
		cwd: process.env.PI_SECURITY_CWD || process.cwd(),
		dataDir: dirname(dbPath),
		intentId,
		artifactDir: process.env.PI_SECURITY_ARTIFACT_DIR || undefined,
		...(process.env.PI_SECURITY_LANGUAGE === "ko" || process.env.PI_SECURITY_LANGUAGE === "en" ? { language: process.env.PI_SECURITY_LANGUAGE } : {}),
	});
	const transport = new StdioServerTransport();
	const close = () => {
		try {
			db.close();
		} catch {
			// already closed
		}
	};
	transport.onclose = close;
	process.on("SIGTERM", () => {
		close();
		process.exit(0);
	});
	await server.connect(transport);
}

function isEntryPoint(): boolean {
	const argv1 = process.argv[1];
	if (!argv1) return false;
	try {
		return realpathSync(argv1) === realpathSync(fileURLToPath(import.meta.url));
	} catch {
		return false;
	}
}

if (isEntryPoint() || process.env.PI_SECURITY_MCP_MAIN === "1") {
	main().catch((error) => {
		process.stderr.write(`pi-security MCP server failed: ${error instanceof Error ? error.message : String(error)}\n`);
		process.exit(1);
	});
}
