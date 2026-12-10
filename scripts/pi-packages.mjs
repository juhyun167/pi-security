// Where the installed pi keeps the packages this extension builds against. pi provides them at run
// time; type checking and tests have to find them on their own. Used by the test loader, the panel
// smoke test, and `npm run typecheck` (run directly, it refreshes the links tsconfig.json points at).
//
// Searched in order:
//   1. PI_GLOBAL_NODE_MODULES: a node_modules directory, when set
//   2. pi's managed install (pi 1.6+): <agent dir>/install/releases/<current version>/node_modules
//   3. the global npm directory (npm root -g)
// A package is taken from beside pi-coding-agent (managed install) or from inside it (global npm).
import { execSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCOPE = "@earendil-works";
/** Packages the sources and tests import, and the type declarations of each. */
const PACKAGES = {
	"@earendil-works/pi-coding-agent": "dist/index.d.ts",
	"@earendil-works/pi-tui": "dist/index.d.ts",
	"@earendil-works/pi-ai": "dist/index.d.ts",
	"@earendil-works/pi-agent-core": "dist/index.d.ts",
	typebox: "build/index.d.mts",
};

function managedRoots() {
	const installs = [process.env.PI_MANAGED_INSTALL_ROOT, join(process.env.PI_CODING_AGENT_DIR ?? join(homedir(), ".pi", "agent"), "install")].filter(Boolean);
	const out = [];
	for (const install of installs) {
		try {
			const version = readFileSync(join(install, "current-version"), "utf8").trim();
			if (version) out.push(join(install, "releases", version, "node_modules"));
		} catch {
			// not a managed install
		}
	}
	return out;
}

function npmRoot() {
	try {
		return [execSync("npm root -g", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim()];
	} catch {
		return [];
	}
}

/** The node_modules directory that holds pi-coding-agent, or undefined when pi is not found. */
export function piNodeModules() {
	const has = (root) => existsSync(join(root, SCOPE, "pi-coding-agent", "package.json"));
	const fromEnv = process.env.PI_GLOBAL_NODE_MODULES;
	if (fromEnv) return has(fromEnv) ? fromEnv : undefined;
	return [...managedRoots(), ...npmRoot()].find(has);
}

/** Directory of one of pi's packages, or undefined. */
export function piPackageDir(name) {
	const root = piNodeModules();
	if (!root) return undefined;
	return [join(root, name), join(root, SCOPE, "pi-coding-agent", "node_modules", name)].find((dir) => existsSync(join(dir, "package.json")));
}

/** File that `import "<name>"` loads. */
export function piPackageEntry(name) {
	const dir = piPackageDir(name);
	if (!dir) return undefined;
	const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
	const root = typeof pkg.exports === "object" && pkg.exports !== null ? (pkg.exports["."] ?? pkg.exports) : pkg.exports;
	const pick = (e) => (typeof e === "string" ? e : e && typeof e === "object" ? pick(e.import ?? e.default) : undefined);
	return join(dir, pick(root) ?? pkg.module ?? pkg.main ?? "dist/index.js");
}

/**
 * Point node_modules/.pi/<package> at the installed pi, for the paths in tsconfig.json. Links are
 * replaced on every call, so they follow a pi update.
 */
export function linkPiTypes(projectDir) {
	const target = join(projectDir, "node_modules", ".pi");
	rmSync(target, { recursive: true, force: true });
	const missing = [];
	for (const [name, types] of Object.entries(PACKAGES)) {
		const dir = piPackageDir(name);
		if (!dir || !existsSync(join(dir, types))) {
			missing.push(name);
			continue;
		}
		const link = join(target, name);
		mkdirSync(dirname(link), { recursive: true });
		// A junction on Windows: directory symlinks there need administrator rights or developer mode.
		symlinkSync(dir, link, process.platform === "win32" ? "junction" : "dir");
	}
	return { root: piNodeModules(), missing };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	const { root, missing } = linkPiTypes(resolve(dirname(fileURLToPath(import.meta.url)), ".."));
	if (!root || missing.length) {
		console.error(
			root
				? `pi-security: pi was found at ${root}, but these packages are missing there: ${missing.join(", ")}`
				: "pi-security: pi is not installed where this script looks (pi's managed install, then the global npm directory). Set PI_GLOBAL_NODE_MODULES to the node_modules directory that holds @earendil-works/pi-coding-agent.",
		);
		process.exit(1);
	}
	const version = JSON.parse(readFileSync(join(root, SCOPE, "pi-coding-agent", "package.json"), "utf8")).version;
	console.log(`pi-security: type checking against pi ${version} (${root})`);
}
