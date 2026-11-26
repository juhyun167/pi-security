// Network clients in the sandbox and web research tools (docs/DESIGN.md §28).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createLocalBashOperations } from "@earendil-works/pi-coding-agent";
import { recordFiles } from "../src/child/worker-ext.ts";
import { listBlocks } from "../src/core/policy-store.ts";
import { detectWebTools } from "../src/orchestrator/policy.ts";
import { PolicyEnforcer } from "../src/policy/enforcer.ts";
import { decideTunnel, looksLikeSsh, validatePolicy } from "../src/policy/policy.ts";
import { isPrivateAddress, scopeHosts, WEB_TOOLS, webToolRefusal } from "../src/policy/web-guard.ts";
import { workerPrompt } from "../src/prompts.ts";
import { isDirectFailure, refusalNote } from "../src/sandbox/bash.ts";
import { CONNECT_COMMAND, writeNetTools } from "../src/sandbox/net-tools.ts";
import { chooseBwrapPath, createSandbox, tunnelPatched } from "../src/sandbox/runtime.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const has = (cmd: string, args: string[]) => {
	try {
		execFileSync(cmd, args, { stdio: "ignore" });
		return true;
	} catch {
		return false;
	}
};
const supported =
	(process.platform === "darwin" && existsSync("/usr/bin/sandbox-exec")) ||
	(process.platform === "linux" && has("bwrap", ["--version"]) && has("socat", ["-V"]) && has("rg", ["--version"]));
const hasSsh = has("ssh", ["-V"]);

function listen(onConnection: (socket: import("node:net").Socket) => void): Promise<{ server: Server; port: number; connections: () => number }> {
	let count = 0;
	return new Promise((resolve) => {
		const server = createServer((socket) => {
			count++;
			onConnection(socket);
		});
		server.listen(0, "127.0.0.1", () => resolve({ server, port: (server.address() as { port: number }).port, connections: () => count }));
	});
}

test("the commands are written once, executable, and find the real ssh programs", () => {
	const dir = mkdtempSync(join(tmpdir(), "pisec-nt-"));
	try {
		const written = writeNetTools(dir, process.execPath);
		assert.ok(written.includes(CONNECT_COMMAND));
		for (const name of written) assert.ok(statSync(join(dir, name)).mode & 0o100, `${name} is executable`);
		if (hasSsh) assert.ok(written.includes("ssh"));
		const usage = (() => {
			try {
				execFileSync(join(dir, CONNECT_COMMAND), [], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
				return "";
			} catch (error) {
				return String((error as { stderr?: string }).stderr);
			}
		})();
		assert.match(usage, /usage: pisec-connect \[-w SECONDS\] HOST PORT/);
	} finally {
		rmSync(dir, { recursive: true, force: true });
	}
});

test("direct connections are recognized in command output", () => {
	for (const line of [
		"ssh: connect to host 158.180.89.74 port 22: Operation not permitted",
		"PermissionError: [Errno 1] Operation not permitted",
		"Error: connect EPERM 10.0.0.1:5432",
		"nc: getaddrinfo: nodename nor servname provided, or not known",
		"ssh: Could not resolve hostname oci: Temporary failure in name resolution",
		"connect: Network is unreachable",
	])
		assert.ok(isDirectFailure(line), line);
	for (const line of ["rm: cannot remove 'x': Operation not permitted", "HTTP/1.1 403 Forbidden", "EPERM: operation not permitted, open '/x'"]) assert.ok(!isDirectFailure(line), line);
});

test("ssh, scp, sftp, and pisec-connect reach allowed hosts through the policy", { skip: supported ? false : "needs macOS sandbox-exec, or Linux bubblewrap, socat and ripgrep" }, async () => {
	const t = tempDb();
	const echo = await listen((s) => s.pipe(s));
	const banner = await listen((s) => {
		s.end("SSH-2.0-pisec-test\r\n");
	});
	const other = await listen((s) => s.end("should-not-reach\n"));
	const sandbox = createSandbox();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: `${echo.port},${banner.port}` }]);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: recordFiles(t.path) });
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, bwrapPath ? { bwrapPath } : {});
		const local = createLocalBashOperations();
		const sh = async (command: string) => {
			let out = "";
			const r = await sandbox.exec(command, t.dir, enforcer.sandboxFs(), { onData: (d) => (out += d.toString()) }, (c, d, o) => local.exec(c, d, o));
			return { out, ...r };
		};
		const relayed = await sh(`printf 'ping-through-proxy\\n' | ${CONNECT_COMMAND} -w 2 127.0.0.1 ${echo.port}`);
		assert.match(relayed.out, /ping-through-proxy/);
		assert.equal(relayed.refused.length, 0);
		const greeted = await sh(`${CONNECT_COMMAND} 127.0.0.1 ${banner.port} </dev/null`);
		assert.match(greeted.out, /SSH-2\.0-pisec-test/, "the answer is not lost when stdin ends at once");
		const denied = await sh(`${CONNECT_COMMAND} 127.0.0.1 ${other.port} </dev/null; echo "exit=$?"`);
		assert.match(denied.out, /pisec-connect: 127\.0\.0\.1:\d+: 403 pi-security policy: 127\.0\.0\.1:\d+ is not covered by any allow rule/);
		assert.match(denied.out, /exit=1/);
		assert.doesNotMatch(denied.out, /should-not-reach/);
		assert.equal(denied.refused.length, 1);
		if (hasSsh) {
			const opts = "-o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR";
			const before = banner.connections();
			const ssh = await sh(`ssh ${opts} -p ${banner.port} probe@127.0.0.1 true 2>&1; echo "exit=$?"`);
			assert.equal(banner.connections(), before + 1, `ssh reached the server through the proxy: ${ssh.out}`);
			assert.doesNotMatch(ssh.out, /Operation not permitted/);
			const sshDenied = await sh(`ssh ${opts} -p ${other.port} probe@127.0.0.1 true 2>&1`);
			assert.match(sshDenied.out, /403 pi-security policy/);
			assert.equal(other.connections(), 0);
			const scp = await sh(`scp ${opts} -P ${banner.port} probe@127.0.0.1:/x ${join(t.dir, "x")} 2>&1; true`);
			assert.equal(banner.connections(), before + 2, `scp went through the proxy: ${scp.out}`);
		}
		assert.ok(listBlocks(t.db, run.id).some((b) => b.target === `127.0.0.1:${other.port}`), "refusals are recorded");
	} finally {
		await sandbox.stop();
		for (const s of [echo, banner, other]) s.server.close();
		t.cleanup();
	}
});

test("web fetches of targets, hosts the rules name, and private addresses are refused", async () => {
	const policy = validatePolicy({
		rules: [
			{ effect: "allow", action: "net.connect", host: "app.example.com", ports: "443" },
			{ effect: "deny", action: "net.connect", host: "*.prod.example.com" },
			{ effect: "allow", action: "net.connect", cidr: "198.51.100.0/24" },
		],
		advisories: [],
	});
	const scope = { targets: [{ kind: "web_app", locator: "https://shop.example.org:8443/app" }, { kind: "repository", locator: "/src/repo" }] };
	const resolve = async (host: string) => ({ "docs.example.net": ["203.0.113.5"], "intranet.example.net": ["10.1.2.3"], "cdn.example.net": ["198.51.100.20"] })[host] ?? [];
	const check = (toolName: string, input: unknown) => webToolRefusal(toolName, input, { policy, scope: scope as never, resolve });
	assert.equal(await check("fetch_content", { url: "https://docs.example.net/advisory" }), undefined);
	assert.equal(await check("web_search", { query: "XS-Leaks connection pool" }), undefined);
	assert.match((await check("fetch_content", { url: "https://app.example.com/login" }))!, /rules of engagement name \(R1\)/);
	assert.match((await check("fetch_content", { urls: ["https://docs.example.net/", "https://api.prod.example.com/x"] }))!, /api\.prod\.example\.com is a host the rules of engagement name \(R2\)/);
	assert.match((await check("fetch_content", { url: "https://cdn.example.net/x.js" }))!, /\(R3\)/);
	assert.match((await check("fetch_content", { url: "shop.example.org:8443/app" }))!, /is a review target/);
	assert.match((await check("fetch_content", { url: "http://localhost:8585/" }))!, /local or private address/);
	assert.match((await check("fetch_content", { url: "https://intranet.example.net/" }))!, /local or private address/);
	assert.match((await check("fetch_content", { url: "http://[::ffff:192.168.1.1]/" }))!, /local or private address/);
	assert.match((await check("fetch_content", { url: "https://docs.example.net/", auth: true }))!, /browser cookies/);
	assert.match((await check("web_search", { query: "x", proxy: "http://p:8080" }))!, /do not set proxy/);
	assert.equal(await check("fetch_content", { url: "/Users/me/talk.pdf" }), undefined, "local files are not fetches");
	assert.deepEqual(scopeHosts(scope as never), ["shop.example.org"]);
	assert.ok(isPrivateAddress("172.20.0.1") && isPrivateAddress("fd00::1") && isPrivateAddress("169.254.169.254"));
	assert.ok(!isPrivateAddress("8.8.8.8") && !isPrivateAddress("2001:4860::8888"));
});

test("the web extension is found by the file that registers web_search", () => {
	const ext = "/ext/pi-web-access/index.ts";
	const tools = [
		{ name: "web_search", sourceInfo: { path: ext } },
		{ name: "fetch_content", sourceInfo: { path: ext } },
		{ name: "get_search_content", sourceInfo: { path: "/other/ext.ts" } },
		{ name: "read", sourceInfo: { path: "builtin:read" } },
	];
	assert.deepEqual(detectWebTools(tools, WEB_TOOLS), { extension: ext, tools: ["web_search", "fetch_content"] });
	assert.equal(detectWebTools([{ name: "web_search", sourceInfo: { path: "builtin:web" } }], WEB_TOOLS), undefined);
	assert.equal(detectWebTools([{ name: "read" }], WEB_TOOLS), undefined);
	const prompt = workerPrompt({ web: ["web_search", "fetch_content"] });
	assert.match(prompt, /You have web_search, fetch_content for public information/);
	assert.match(prompt, /Never put target host names,\s+credentials/);
	assert.match(workerPrompt(), /use pisec-connect HOST PORT/);
});

test("in inspection mode only SSH tunnels pass, and only to destinations without http.request rules", () => {
	const policy = validatePolicy({
		rules: [
			{ effect: "allow", action: "net.connect", host: "ops.example.net", ports: "22" },
			{ effect: "allow", action: "net.connect", host: "app.example.com", ports: "22,443" },
			{ effect: "allow", action: "http.request", host: "app.example.com", methods: ["GET"] },
		],
		advisories: [],
	});
	const ssh = Buffer.from("SSH-2.0-OpenSSH_9.6\r\n");
	assert.ok(looksLikeSsh(ssh) && looksLikeSsh(Buffer.from("SSH")) && !looksLikeSsh(Buffer.from("GET /")) && !looksLikeSsh(Buffer.alloc(0)));
	const ok = decideTunnel(policy, { host: "ops.example.net", port: 22 }, ssh);
	assert.equal(ok.allowed, true);
	assert.equal(ok.ruleId, "R1");
	const covered = decideTunnel(policy, { host: "app.example.com", port: 22 }, ssh);
	assert.equal(covered.allowed, false);
	assert.equal(covered.ruleId, "R3");
	assert.match(covered.reason, /http\.request rule R3 covers it.*A net\.connect rule does not change this/);
	const other = decideTunnel(policy, { host: "ops.example.net", port: 22 }, Buffer.from("GET / HTTP/1.1\r\n"));
	assert.equal(other.allowed, false);
	assert.match(other.reason, /only HTTP, HTTPS, and SSH/);
	assert.match(decideTunnel(policy, { host: "elsewhere.example.org", port: 22 }, ssh).reason, /not covered by any allow rule/);
	// A runtime without the patch refuses every tunnel; the note says why a net.connect rule cannot help.
	assert.match(refusalNote(["deny http-request CONNECT ops.example.net:22 (tunnel carries no TLS and cannot be inspected)"]), /HTTP inspection is on for this run.*a net\.connect rule does not change this/);
	assert.doesNotMatch(refusalNote(["deny network-outbound a:1 (pi-security policy: x)"]), /HTTP inspection is on/);
});

test("the inspecting sandbox lets SSH through to hosts without HTTP rules", { skip: !supported ? "needs the sandbox" : !tunnelPatched() ? "needs the opaque-tunnel patch (npm run patch-srt)" : false }, async () => {
	const t = tempDb();
	const firstBytes: string[] = [];
	const plain = await listen((s) => s.once("data", (d) => (firstBytes.push(d.toString("latin1")), s.end(`echo:${d.toString("latin1")}`))));
	const ruled = await listen((s) => s.end("should-not-reach\n"));
	const sandbox = createSandbox();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		approvePolicy(t.db, run.id, [
			{ effect: "allow", action: "net.connect", host: "127.0.0.1", ports: `${plain.port},${ruled.port}` },
			{ effect: "allow", action: "http.request", host: "127.0.0.1", ports: String(ruled.port), methods: ["GET"] },
		]);
		const enforcer = new PolicyEnforcer({ db: () => t.db, runId: () => run.id, actor: "worker", intentId, cwd: t.dir, protectedPaths: recordFiles(t.path), inspecting: () => sandbox.inspecting() });
		const bwrapPath = chooseBwrapPath(undefined);
		await sandbox.start(enforcer.judge, undefined, { ...(bwrapPath ? { bwrapPath } : {}), requestJudge: enforcer.judgeRequest, tunnelJudge: enforcer.judgeTunnel });
		assert.equal(enforcer.wantsInspection(), true);
		const local = createLocalBashOperations();
		const sh = async (command: string) => {
			let out = "";
			const r = await sandbox.exec(command, t.dir, enforcer.sandboxFs(), { onData: (d) => (out += d.toString()) }, (c, d, o) => local.exec(c, d, o), true);
			return { out, ...r };
		};
		assert.equal(await sandbox.selfTest(), undefined, "the inspection self-test still refuses a plain tunnel");
		const passed = await sh(`printf 'SSH-2.0-pisec\\r\\n' | ${CONNECT_COMMAND} -w 3 127.0.0.1 ${plain.port}; echo "exit=$?"`);
		assert.match(passed.out, /echo:SSH-2\.0-pisec/);
		assert.match(passed.out, /exit=0/);
		assert.equal(passed.refused.length, 0);
		const notSsh = await sh(`printf 'GET / HTTP/1.0\\r\\n\\r\\n' | ${CONNECT_COMMAND} -w 3 127.0.0.1 ${plain.port}; echo "exit=$?"`);
		assert.match(notSsh.out, /closed without data/);
		assert.match(notSsh.out, /exit=1/, "the shell's later output is not lost");
		assert.match(notSsh.refused.join("\n"), /only HTTP, HTTPS, and SSH/);
		const covered = await sh(`printf 'SSH-2.0-pisec\\r\\n' | ${CONNECT_COMMAND} -w 3 127.0.0.1 ${ruled.port}`);
		assert.match(covered.refused.join("\n"), /http\.request rule R2 covers it/);
		assert.equal(ruled.connections(), 0);
		assert.deepEqual(firstBytes, ["SSH-2.0-pisec\r\n"], "the refused tunnel never reached the server");
		const blocks = listBlocks(t.db, run.id).map((b) => [b.target, b.rule_id]);
		assert.deepEqual(blocks.sort(), [[`127.0.0.1:${plain.port}`, null], [`127.0.0.1:${ruled.port}`, "R2"]].sort(), "tunnel refusals are recorded");
	} finally {
		await sandbox.stop();
		plain.server.close();
		ruled.server.close();
		t.cleanup();
	}
});
