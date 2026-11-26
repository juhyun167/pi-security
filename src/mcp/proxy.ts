// Connect to an MCP server over stdio and expose its tools as named pi tools.
// Used by the worker child extension: pi-subagents resolves `mcp:` selectors against the parent's
// tool registry, so a per-intent worker server must be wired by the child itself (spikes/REPORT.md S1).
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

export interface ProxyOptions {
	command: string;
	args: string[];
	env: Record<string, string>;
	cwd?: string;
	clientName: string;
}

export interface ProxyHandle {
	toolNames: string[];
	close(): Promise<void>;
}

export async function registerMcpProxyTools(pi: ExtensionAPI, opts: ProxyOptions): Promise<ProxyHandle> {
	const client = new Client({ name: opts.clientName, version: "0.1.0" });
	const env: Record<string, string> = {};
	for (const [k, v] of Object.entries(process.env)) if (typeof v === "string") env[k] = v;
	await client.connect(
		new StdioClientTransport({ command: opts.command, args: opts.args, env: { ...env, ...opts.env }, cwd: opts.cwd, stderr: "ignore" }),
	);
	const { tools } = await client.listTools();
	for (const tool of tools) {
		pi.registerTool({
			name: tool.name,
			label: tool.name.replace(/_/g, " "),
			description: tool.description ?? tool.name,
			parameters: tool.inputSchema as never,
			async execute(_toolCallId, params, signal) {
				const result = await client.callTool({ name: tool.name, arguments: (params ?? {}) as Record<string, unknown> }, undefined, { signal });
				const blocks = (result.content as Array<{ type: string; text?: string }> | undefined) ?? [];
				const text = blocks
					.filter((b) => b.type === "text")
					.map((b) => b.text ?? "")
					.join("\n");
				if (result.isError) throw new Error(text || `${tool.name} failed`);
				return { content: [{ type: "text" as const, text }], details: undefined };
			},
		});
	}
	return {
		toolNames: tools.map((t) => t.name),
		close: async () => {
			await client.close().catch(() => {});
		},
	};
}
