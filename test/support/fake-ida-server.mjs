// A stand-in for the ida-mcp server (docs/DESIGN.md §34), for tests without IDA. It speaks MCP over
// stdio with the same tool names, logs every call to FAKE_IDA_LOG, and can play a stuck IDA:
// with FAKE_IDA_SPAWN set, open_database starts a long-lived "IDA" process whose command line names the
// database, and records it in the ida-nexus registry under IDA_NEXUS_STATE_DIR, as ida-nexus does.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { spawn } from "node:child_process";
import { appendFileSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";

const log = (entry) => process.env.FAKE_IDA_LOG && appendFileSync(process.env.FAKE_IDA_LOG, `${JSON.stringify(entry)}\n`);
const reply = (value, isError = false) => ({ content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value) }], ...(isError ? { isError: true } : { structuredContent: typeof value === "string" ? { result: value } : value }) });
const server = new McpServer({ name: "ida", version: "0.0.0-fake" });
// Like ida-mcp: Python needs an open database; FAKE_IDA_OPEN_MS makes opening take that long.
let opened = false;
log({ tool: "(start)", env: Object.keys(process.env).sort(), cwd: process.cwd() });

server.registerTool("open_database", { inputSchema: { path: z.string(), set_current: z.boolean().optional(), load_options: z.any().optional(), gui: z.boolean().optional() } }, async (args) => {
	log({ tool: "open_database", args });
	if (process.env.FAKE_IDA_OPEN_MS) await new Promise((r) => setTimeout(r, Number(process.env.FAKE_IDA_OPEN_MS)));
	opened = true;
	if (process.env.FAKE_IDA_SPAWN) {
		const idb = `${realpathSync(args.path)}.i64`;
		const ida = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => process.exit(0)); setInterval(() => {}, 1000);", idb], { detached: true, stdio: "ignore" });
		ida.unref();
		const dir = join(process.env.IDA_NEXUS_STATE_DIR, "instances");
		mkdirSync(dir, { recursive: true });
		writeFileSync(join(dir, `${ida.pid}-abc.json`), JSON.stringify({ pid: ida.pid, idb_path: idb, backend: "idat" }));
		writeFileSync(process.env.FAKE_IDA_SPAWN, String(ida.pid));
	}
	return reply({ instance_id: "inst1", backend: "idat", status: "current", recovery: "none", log_path: "/x", mcp_id: null, hint: "h" });
});

server.registerTool("execute_python", { inputSchema: { code: z.string(), instance_id: z.string().nullable().optional(), timeout: z.number().optional() } }, async (args) => {
	log({ tool: "execute_python", args });
	if (!opened) return reply("no open database instance; call open_database() first", true);
	if (args.code.includes("STUCK")) await new Promise((r) => setTimeout(r, 600_000));
	if (args.code.includes("FAIL")) return reply("Traceback: NameError: x", true);
	if (args.code.includes("BIG")) return reply({ result: "A".repeat(40_000), stdout: "", stderr: "" });
	return reply({ result: 42, stdout: "printed\n", stderr: "" });
});

server.registerTool("reference", { inputSchema: { query: z.string() } }, async (args) => {
	log({ tool: "reference", args });
	return reply(`reference for ${args.query}`);
});
server.registerTool("list_databases", { inputSchema: {} }, async () => reply({ instances: [] }));
server.registerTool("save_database", { inputSchema: { instance_id: z.string().nullable().optional() } }, async () => reply({ path: "/x.i64" }));
server.registerTool("close_database", { inputSchema: { instance_id: z.string().nullable().optional() } }, async (args) => {
	log({ tool: "close_database", args });
	return reply({ closed: true, final_lease: true, idb_path: "/x.i64" });
});

await server.connect(new StdioServerTransport());
