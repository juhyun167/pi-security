// How to start the MCP server process. Prefers the esbuild bundle (dist/mcp-server.mjs, required
// when the package is installed under node_modules, where Node does not strip TypeScript types),
// and falls back to running the TypeScript source directly (Node >= 22.18 strips types).
import { existsSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

export function nodeBinary(): string {
	const exe = process.execPath;
	return /^node(\.exe)?$/i.test(basename(exe)) ? exe : "node";
}

export function serverLaunch(): { command: string; args: string[] } {
	const bundle = join(PACKAGE_ROOT, "dist", "mcp-server.mjs");
	if (existsSync(bundle)) return { command: nodeBinary(), args: ["--no-warnings", bundle] };
	return { command: nodeBinary(), args: ["--no-warnings", join(PACKAGE_ROOT, "src", "mcp", "server.ts")] };
}
