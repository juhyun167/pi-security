// Where IDA and the ida-mcp server are on this machine (docs/DESIGN.md §34.2). Nothing is bundled:
// pi-security finds the user's own IDA and runs the ida-mcp server installed next to it, in the same
// order ida-nexus itself uses to find IDA.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, delimiter, dirname, join } from "node:path";

/** IDA versions before this have no ida-nexus support. */
export const MIN_IDA_VERSION = [9, 4] as const;

/** The ida-mcp server to run: a uv project directory (an hcli plugin, a pi package, a clone), or PyPI through uvx. */
export type IdaServer = { kind: "project"; dir: string; version?: string; source: string } | { kind: "uvx"; source: string };

export interface IdaInstall {
	dir: string;
	/** Where the directory was named: IDADIR, or the ida-config.json file. */
	from: string;
	/** Read from the macOS application bundle, else from the directory's name ("IDA Professional 9.5"). */
	version?: string;
}

export type IdaAvailability =
	| { ok: true; ida: IdaInstall; server: IdaServer; uv: string; uvx?: string }
	| { ok: false; reason: string };

export function expandHome(path: string): string {
	return path === "~" ? homedir() : /^~[/\\]/.test(path) ? join(homedir(), path.slice(2)) : path;
}

/** IDA's user directories (IDAUSR, else the platform default), in search order. */
export function idausrDirs(env: NodeJS.ProcessEnv = process.env): string[] {
	const listed = (env.IDAUSR ?? "").split(delimiter).map((s) => s.trim()).filter(Boolean).map(expandHome);
	if (listed.length) return listed;
	return [process.platform === "win32" ? join(env.APPDATA ?? "", "Hex-Rays", "IDA Pro") : join(homedir(), ".idapro")];
}

/** IDADIR, else Paths.ida-install-dir of <IDAUSR>/ida-config.json. */
export function idaInstallDir(env: NodeJS.ProcessEnv = process.env): { dir: string; from: string } | undefined {
	if (env.IDADIR?.trim()) return { dir: expandHome(env.IDADIR.trim()), from: "IDADIR" };
	const config = join(idausrDirs(env)[0]!, "ida-config.json");
	try {
		const dir = (JSON.parse(readFileSync(config, "utf8")) as { Paths?: Record<string, unknown> })?.Paths?.["ida-install-dir"];
		if (typeof dir === "string" && dir.trim()) return { dir: expandHome(dir.trim()), from: config };
	} catch {
		// absent or unreadable: IDA was not set up through hcli or the installer
	}
	return undefined;
}

/** File names that show an IDA installation: idat, or the idalib library. */
export function idaFileNames(platform: NodeJS.Platform = process.platform): { idat: string; idalib: string } {
	if (platform === "win32") return { idat: "idat.exe", idalib: "idalib.dll" };
	return { idat: "idat", idalib: platform === "darwin" ? "libidalib.dylib" : "libidalib.so" };
}

/** An executable or library of the installation, in the flat or the macOS bundle layout. */
export function idaFile(root: string, name: string): string | undefined {
	for (const c of [join(root, name), join(root, "Contents", "MacOS", name)]) {
		try {
			if (statSync(c).isFile()) return c;
		} catch {
			// not here
		}
	}
	return undefined;
}

/** Availability is asked before every planner turn; the version of an installation is read once per change of its Info.plist. */
const versions = new Map<string, string | undefined>();

function bundleVersion(root: string): string | undefined {
	const plist = join(root, "Contents", "Info.plist");
	if (process.platform !== "darwin") return undefined;
	let key: string;
	try {
		key = `${plist}:${statSync(plist).mtimeMs}`;
	} catch {
		return undefined;
	}
	if (versions.has(key)) return versions.get(key);
	let version: string | undefined;
	try {
		version = execFileSync("/usr/libexec/PlistBuddy", ["-c", "Print :CFBundleShortVersionString", plist], { encoding: "utf8", timeout: 3000 }).trim() || undefined;
	} catch {
		version = undefined;
	}
	versions.set(key, version);
	return version;
}

/** The version in the name of an installation directory without a bundle ("IDA Professional 9.5", "ida-pro-9.4"). */
export function dirVersion(root: string): string | undefined {
	return /^ida\b.*?(\d+\.\d+)$/i.exec(basename(root))?.[1];
}

/** True when a dotted version is older than MIN_IDA_VERSION. */
export function tooOld(version: string | undefined): boolean {
	const m = /^(\d+)\.(\d+)/.exec(version ?? "");
	if (!m) return false;
	const [major, minor] = [Number(m[1]), Number(m[2])];
	return major < MIN_IDA_VERSION[0] || (major === MIN_IDA_VERSION[0] && minor < MIN_IDA_VERSION[1]);
}

/** A directory the server runs from: a uv project with a lock file that ships the ida_mcp package. */
export function serverProject(dir: string, source: string): IdaServer | undefined {
	if (!existsSync(join(dir, "pyproject.toml")) || !existsSync(join(dir, "uv.lock")) || !existsSync(join(dir, "ida_mcp", "mcp.py"))) return undefined;
	let version: string | undefined;
	try {
		version = /^version\s*=\s*"([^"]+)"/m.exec(readFileSync(join(dir, "pyproject.toml"), "utf8"))?.[1];
	} catch {
		// the version is informational
	}
	return { kind: "project", dir, ...(version ? { version } : {}), source };
}

/** A variable of `env`; on Windows its name has no case (Path, PATH). */
function envValue(env: NodeJS.ProcessEnv, name: string, platform: NodeJS.Platform): string | undefined {
	if (env[name] !== undefined || platform !== "win32") return env[name];
	const key = Object.keys(env).find((k) => k.toUpperCase() === name);
	return key === undefined ? undefined : env[key];
}

/** An executable on PATH; on Windows with the extensions of PATHEXT (uv.exe). */
export function onPath(name: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string | undefined {
	const exts = platform === "win32" ? (envValue(env, "PATHEXT", platform) ?? ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean) : [""];
	for (const d of (envValue(env, "PATH", platform) ?? "").split(delimiter)) {
		if (!d) continue;
		for (const ext of exts) {
			const c = join(d, name + ext.toLowerCase());
			try {
				if (statSync(c).isFile()) return c;
			} catch {
				// not in this directory
			}
		}
	}
	return undefined;
}

/**
 * Directories of ida-mcp pi packages loaded in this session: the nearest directory with a
 * pyproject.toml above the extension file that registers ida_open_database (at the root of the
 * package, as ida-mcp.ts, or below it, as extension/pi.ts).
 */
export function piPackageDirs(tools: ReadonlyArray<{ name: string; sourceInfo?: { path?: string } }>): string[] {
	const root = (file: string) => {
		let dir = dirname(file);
		for (let i = 0; i < 3; i++) {
			if (existsSync(join(dir, "pyproject.toml"))) return dir;
			const up = dirname(dir);
			if (up === dir) break;
			dir = up;
		}
		return dirname(file);
	};
	const dirs = tools.filter((t) => t.name === "ida_open_database" && t.sourceInfo?.path && !t.sourceInfo.path.startsWith("<") && !t.sourceInfo.path.startsWith("builtin:")).map((t) => root(t.sourceInfo!.path!));
	return [...new Set(dirs)];
}

/**
 * The server to run, in order: the idaMcpPath setting, an ida-mcp pi package of this session, the
 * plugin hcli installed into IDA, and finally the PyPI release through uvx.
 */
export function findServer(opts: { configured?: string; piPackages?: string[]; env?: NodeJS.ProcessEnv; uvx?: string }): IdaServer | { problem: string } | undefined {
	const env = opts.env ?? process.env;
	if (opts.configured) {
		const dir = expandHome(opts.configured);
		return serverProject(dir, "setting idaMcpPath") ?? { problem: `the idaMcpPath setting names ${dir}, which is not an ida-mcp source directory (pyproject.toml, uv.lock and ida_mcp/ expected)` };
	}
	for (const dir of opts.piPackages ?? []) {
		const s = serverProject(dir, "ida-mcp pi package");
		if (s) return s;
	}
	for (const u of idausrDirs(env)) {
		const s = serverProject(join(u, "plugins", "ida-mcp"), "IDA plugin (hcli)");
		if (s) return s;
	}
	return opts.uvx ? { kind: "uvx", source: "PyPI (uvx ida-mcp)" } : undefined;
}

/** Whether workers can use IDA on this machine, and with which installation and server. */
export function idaAvailability(opts: { configured?: string; piPackages?: string[]; env?: NodeJS.ProcessEnv; platform?: NodeJS.Platform } = {}): IdaAvailability {
	const env = opts.env ?? process.env;
	const platform = opts.platform ?? process.platform;
	if (platform !== "darwin" && platform !== "linux" && platform !== "win32") return { ok: false, reason: `IDA support runs on macOS, Linux, and Windows only (this is ${platform})` };
	const install = idaInstallDir(env);
	if (!install) return { ok: false, reason: `IDA was not found (set IDADIR, or Paths.ida-install-dir in ${join(idausrDirs(env)[0]!, "ida-config.json")}, which the IDA installer and hcli write)` };
	if (!existsSync(install.dir)) return { ok: false, reason: `IDA is configured at ${install.dir} (${install.from}), but that directory does not exist` };
	const files = idaFileNames(platform);
	if (!idaFile(install.dir, files.idat) && !idaFile(install.dir, files.idalib)) return { ok: false, reason: `${install.dir} has neither ${files.idat} nor ${files.idalib}; IDA Pro 9.4 or later is needed` };
	const version = bundleVersion(install.dir) ?? dirVersion(install.dir);
	if (tooOld(version)) return { ok: false, reason: `IDA ${version} is too old; ida-mcp needs IDA ${MIN_IDA_VERSION.join(".")} or later` };
	const uv = onPath("uv", env, platform);
	if (!uv) return { ok: false, reason: "uv is not on PATH; ida-mcp runs with uv (https://github.com/astral-sh/uv)" };
	const uvx = onPath("uvx", env, platform);
	const server = findServer({ ...(opts.configured ? { configured: opts.configured } : {}), ...(opts.piPackages ? { piPackages: opts.piPackages } : {}), env, ...(uvx ? { uvx } : {}) });
	if (!server) return { ok: false, reason: "the ida-mcp server was not found (install it with hcli mcp install, or set idaMcpPath to an ida-mcp source directory)" };
	if ("problem" in server) return { ok: false, reason: server.problem };
	return { ok: true, ida: { ...install, ...(version ? { version } : {}) }, server, uv, ...(uvx ? { uvx } : {}) };
}

/** One line for the planner, the approval dialog, and the report: which IDA and which server. */
export function describeIda(a: Extract<IdaAvailability, { ok: true }>): string {
	const server = a.server.kind === "project" ? `ida-mcp ${a.server.version ?? ""} from ${a.server.dir} (${a.server.source})`.replace(/\s+/g, " ") : `ida-mcp from ${a.server.source}`;
	return `IDA${a.ida.version ? ` ${a.ida.version}` : ""} at ${a.ida.dir}; ${server}`;
}
