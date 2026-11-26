// Render the control panel and footer outside pi (pi-tui resolved from the installed pi: scripts/pi-packages.mjs).
//   node --no-warnings e2e/panel-smoke.mjs <path to security.db>
import { register } from "node:module";
import { piPackageEntry } from "../scripts/pi-packages.mjs";
const tui = piPackageEntry("@earendil-works/pi-tui");
if (!tui) throw new Error("pi is not installed where scripts/pi-packages.mjs looks; set PI_GLOBAL_NODE_MODULES");
register(`data:text/javascript,export async function resolve(s, c, n) { if (s === "@earendil-works/pi-tui") return { url: ${JSON.stringify("file://" + tui)}, shortCircuit: true }; return n(s, c); }`, import.meta.url);

const { openDb } = await import("../src/core/db.ts");
const { SecurityPanel } = await import("../src/ui/panel.ts");
const { footerText } = await import("../src/ui/footer.ts");
const dbPath = process.argv[2];
const db = openDb(dbPath, { readOnly: true });
const theme = { fg: (_c, s) => s, bold: (s) => s };
const fakeTui = { terminal: { rows: 30 }, requestRender() {} };
let closed = false;
const applied = [];
const panel = new SecurityPanel(fakeTui, theme, () => db, () => 1, "ctrl+]", () => (closed = true), {
	live: () => true,
	// The database is opened read-only here: show what would be applied instead of applying it.
	apply: (change) => {
		applied.push(change);
		return { error: "smoke test (read-only database)" };
	},
});
const show = (label, width) => console.log(`\n=== ${label} (width ${width}) ===\n${panel.render(width).join("\n")}`);
show("Overview", 80);
panel.handleInput("5");
show("Findings", 200);
panel.handleInput("\r");
show("Findings expanded", 80);
panel.handleInput("3");
panel.handleInput("j");
panel.handleInput("\r");
show("Intents, second expanded", 100);
panel.handleInput("2");
show("Plan", 80);
panel.handleInput("7");
show("Constraints", 100);
panel.handleInput(" ");
panel.handleInput("\r");
show("Constraints, first rule switched off (staged) and expanded", 100);
panel.handleInput("a");
show("Constraints after pressing a", 80);
console.log("\napply was called with:", JSON.stringify(applied));
panel.handleInput("\x1b");
console.log("\nclosed by Esc:", closed);
const { visibleWidth } = await import("@earendil-works/pi-tui");
const widthOk = [80, 120, 200].every((w) => panel.render(w).every((l) => visibleWidth(l) <= w));
console.log("all lines fit width:", widthOk);
console.log("\nfooter:", footerText(db, 1, { phase: "idle", maxWorkers: 4, shortcut: "ctrl+]" }));
panel.dispose();
