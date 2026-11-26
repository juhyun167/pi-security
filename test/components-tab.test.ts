// Components tab of the control panel (docs/DESIGN.md §24.7).
import assert from "node:assert/strict";
import { seqOf } from "../src/core/refs.ts";
import { test } from "node:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import type { Db } from "../src/core/db.ts";
import { componentRecords, componentTree, recordFacts, reportFinding, setFindingState, setRunStatus, upsertComponents } from "../src/core/store.ts";
import { SecurityPanel, type WebEntry } from "../src/ui/panel.ts";
import { activeRun, tempDb } from "./helpers.ts";

const NAMES = ["accent", "muted", "dim", "success", "warning", "error", "border", "borderMuted"];
const plain = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
const coded = { fg: (c: string, s: string) => `\x1b[38;5;${NAMES.indexOf(c) + 100}m${s}\x1b[39m`, bold: (s: string) => s, bg: (c: string, s: string) => `\x1b[48;5;${c === "toolErrorBg" ? 1 : 3}m${s}\x1b[49m` };
const decode = (s: string) =>
	s
		.replace(/\x1b\[38;5;(\d+)m/g, (_m, n) => `<${NAMES[Number(n) - 100]}>`)
		.replace(/\x1b\[39m/g, "</>")
		.replace(/\x1b\[48;5;\d+m/g, "[bg]")
		.replace(/\x1b\[49m/g, "[/bg]");
const KEY = { up: "\x1b[A", down: "\x1b[B", enter: "\r", esc: "\x1b", backspace: "\x7f" };

const finding = (title: string, severity: "high" | "medium", ids: number[]) => ({
	title,
	severity,
	category: "idor",
	description: "d",
	impact: "i",
	evidence: "e",
	verification: { status: "confirmed" as const, method: "behavioral_observation" as const, summary: "s" },
	remediation: "r",
	affected_component_ids: ids,
});

/** Two runs: an earlier one that recorded a legacy file, and the live one with a web target and its code. */
function sample(db: Db, dir: string) {
	const first = activeRun(db, dir);
	upsertComponents(db, first.run.id, "w", dir, [{ ref: "lf", kind: "code.function", locator: "src/legacy/report.js#render" }]);
	setRunStatus(db, first.run.id, "completed", "test");
	const { run, intentId } = activeRun(db, dir);
	const { ids } = upsertComponents(db, run.id, "w", dir, [
		{ ref: "orders", kind: "web.endpoint", locator: "GET https://app.test/api/orders/123" },
		{ ref: "include", kind: "web.parameter", locator: "GET https://app.test/api/orders/123#query:include" },
		{ ref: "login", kind: "web.endpoint", locator: "POST https://app.test/api/login" },
		{ ref: "user", kind: "web.parameter", locator: "POST https://app.test/api/login#body:username" },
		{ ref: "health", kind: "web.endpoint", locator: "GET https://app.test/health" },
		{ ref: "fn", kind: "code.function", locator: "src/orders.js#getOrder" },
		{ ref: "auth", kind: "code.function", locator: "src/auth.js#login" },
		{ ref: "dep", kind: "code.dependency", locator: "npm:jsonwebtoken@8.5.1" },
	]);
	const high = reportFinding(db, intentId, finding("Order lookup has no ownership check", "high", [ids.orders!, ids.fn!]));
	const dismissed = reportFinding(db, intentId, finding("Health endpoint leaks the version", "medium", [ids.health!]));
	setFindingState(db, run.id, dismissed.id, { state: "dismissed", reason: "public by design" });
	const facts = recordFacts(db, intentId, [
		{ title: "Another user's order is returned", evidence: "curl", confidence: "observed", component_ids: [ids.orders!] },
		{ title: "The handler reads the id from the path", evidence: "orders.js:20", confidence: "inferred", component_ids: [ids.orders!] },
	]);
	return { run, ids, high, facts };
}

function open(db: Db, runId: number | undefined, theme: unknown = plain, rows = 60) {
	const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows } } as never, theme as never, () => db, () => runId, "ctrl+]", () => {}, undefined, "Components");
	const text = (width = 100) => panel.render(width).map((l) => decode(l).replace(/\x1b\[[0-9;]*m/g, "")).join("\n");
	const press = (...keys: string[]) => {
		for (const k of keys) panel.handleInput(k);
		return text();
	};
	return { panel, text, press };
}

test("components of every run as a tree: categories, folding, and findings rolled up to the branches", () => {
	const t = tempDb();
	try {
		const { run, ids, high } = sample(t.db, t.dir);
		const rows = componentTree(t.db, run.id);
		assert.equal(rows.find((c) => c.name === "render")!.in_run, false, "recorded by the earlier run only");
		assert.deepEqual(rows.find((c) => c.id === ids.orders)!.findings, [{ id: high.id, severity: "high" }]);
		assert.deepEqual(rows.find((c) => c.id === ids.health)!.findings, [], "a dismissed finding is not counted");

		const { panel, text, press } = open(t.db, run.id);
		try {
			let out = text();
			assert.match(out, /\[6 Components\]/);
			assert.match(out, new RegExp(`${rows.length} components · ${rows.filter((c) => c.in_run).length} in run #${run.id} · 2 with findings`));
			const lines = () => out.split("\n").map((l) => l.replace(/^│ ?|\s*│$/g, ""));
			const at = (re: RegExp) => lines().findIndex((l) => re.test(l));
			// Categories in order, each with its count and the column title.
			assert.ok(at(/^web {2}\d+ +findings$/) > 0 && at(/^web /) < at(/^code {2}\d+ +findings$/));
			// The tree: origin, its endpoints by path, and the branch with the finding opened down to it.
			assert.match(out, /› ▾ https:\/\/app\.test:443 +HIGH +1 /, "the first entry is selected; the origin carries the finding below it");
			assert.ok(at(/▸ POST {3}\/api\/login {2}\(1\)$/) > 0, "a folded branch shows how many components are under it");
			assert.ok(at(/▸ GET {4}\/api\/orders\/\{id\} {2}\(1\) +HIGH +1$/) > at(/\/api\/login/), "endpoints are in path order");
			assert.ok(at(/^ {6}GET {4}\/health$/) > 0, "a leaf has no fold mark and no finding column");
			assert.ok(at(/▾ repo /) < at(/dep jsonwebtoken@8\.5\.1/), "the repository comes before the dependency beside it");
			assert.ok(at(/▾ src\/orders\.js +HIGH +1$/) > 0 && at(/fn getOrder +HIGH +1$/) > 0, "the path to a finding starts open");
			assert.ok(at(/▸ src\/auth\.js {2}\(1\)$/) > 0 && at(/fn login/) < 0, "other branches start folded");

			// Space folds and unfolds; the selection stays on the component.
			out = press(KEY.down, KEY.down);
			assert.match(out, /› {3}▸ GET {4}\/api\/orders\/\{id\}/);
			out = press(" ");
			assert.match(out, /› {3}▾ GET {4}\/api\/orders\/\{id\} +HIGH +1 /);
			assert.ok(at(/^ {8}query {2}include$/) > 0);
			out = press(" ");
			assert.ok(at(/query {2}include/) < 0);
			// Folding the origin hides the whole branch and keeps its findings on the row.
			out = press(KEY.up, KEY.up, " ");
			assert.match(out, /› ▸ https:\/\/app\.test:443 {2}\(5\) +HIGH +1 /);
			assert.ok(at(/\/api\/login/) < 0);
			// A component recorded while the panel is open does not move the selection.
			upsertComponents(t.db, run.id, "w", t.dir, [{ ref: "x", kind: "web.endpoint", locator: "GET https://aaa.test/first" }]);
			panel.invalidate();
			out = text();
			assert.match(out, /› ▸ https:\/\/app\.test:443 {2}\(5\)/);
			assert.ok(at(/▾ https:\/\/aaa\.test:443/) < at(/› ▸ https:\/\/app\.test/));
			for (const l of panel.render(72)) assert.ok(visibleWidth(l) <= 72);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("an opened component shows what it is and the findings and facts about it, across runs", () => {
	const t = tempDb();
	try {
		const { run, ids, high, facts } = sample(t.db, t.dir);
		assert.equal(componentRecords(t.db, ids.health!).set_aside, 1);
		const { panel, press, text } = open(t.db, run.id);
		try {
			text();
			const out = press(KEY.down, KEY.down, KEY.enter);
			assert.match(out, new RegExp(`┃ web\\.endpoint · c${ids.orders} · first recorded in run #${run.id}`));
			assert.match(out, /┃ Identity *│\n[^\n]*┃ {3}GET https:\/\/app\.test:443\/api\/orders\/\{id\} *│\n[^\n]*┃ {3}method {6}GET *│\n[^\n]*┃ {3}path {8}\/api\/orders\/\{id\}/);
			assert.match(out, new RegExp(`┃ Findings *│\\n[^\\n]*HIGH  #${seqOf(t.db, high.id)} Order lookup has no ownership check · run #${run.id} · confirmed`));
			assert.match(out, new RegExp(`┃ Facts *│\\n[^\\n]*◐ #${seqOf(t.db, facts.ids[1])} The handler reads the id from the path · run #${run.id} *│\\n[^\\n]*● #${seqOf(t.db, facts.ids[0])} Another user's order is returned`));
			// Enter closes it again.
			assert.doesNotMatch(press(KEY.enter), /┃/);
			// A component with nothing recorded, and one whose only finding was dismissed.
			const health = press(KEY.down, KEY.enter);
			assert.match(health, /› {5}GET {4}\/health/);
			assert.match(health, /No finding or fact names this component\./);
			assert.match(health, /1 dismissed or duplicate record\(s\) not shown/);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("search: typing filters by name and full locator, keeps the branch above a match, and Esc clears before it closes", () => {
	const t = tempDb();
	try {
		const { run } = sample(t.db, t.dir);
		let closed = 0;
		const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 60 } } as never, plain as never, () => t.db, () => run.id, "ctrl+]", () => closed++, undefined, "Components");
		const text = () => panel.render(100).join("\n");
		const press = (...keys: string[]) => {
			for (const k of keys) panel.handleInput(k);
			return text();
		};
		try {
			text();
			// Letters that are shortcuts elsewhere (q closes, digits switch tabs) are text while typing.
			let out = press("/", "q", "7");
			assert.match(out, /search: q7▏ {2}0 of \d+/);
			assert.match(out, /No component matches "q7"\./);
			assert.match(out, /type to search · ↑↓ select · Enter keep · Esc clear/);
			assert.equal(closed, 0);
			out = press(KEY.backspace, KEY.backspace, ..."getorder");
			assert.match(out, /search: getorder▏ {2}1 of \d+/);
			assert.match(out, /▾ repo [^\n]*\n[^\n]*▾ src\/orders\.js[^\n]*\n[^\n]*› {7}fn getOrder +HIGH +1 /, "the match is selected, under the branch it belongs to");
			assert.doesNotMatch(out, /app\.test|auth\.js|jsonwebtoken/);
			// Enter keeps the filter and gives the keys back to the list; Esc then clears it; Esc again closes.
			out = press(KEY.enter);
			assert.match(out, /search: getorder {2}1 of/);
			assert.match(out, /Esc clear search/);
			out = press(KEY.esc);
			assert.equal(closed, 0);
			assert.match(out, /\d+ components · /);
			assert.match(out, /app\.test/);
			assert.match(out, /› {7}fn getOrder/, "the selection stays on the match");
			// The full locator matches too: everything under the host.
			out = press("/", ..."APP.TEST/api/login", KEY.enter);
			assert.match(out, /▾ POST {3}\/api\/login[^\n]*\n[^\n]*body {3}username/);
			assert.doesNotMatch(out, /orders|health/);
			press(KEY.esc, KEY.esc);
			assert.equal(closed, 1);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("colors: the open tab and category titles in the accent, components the viewed run did not touch dimmed, own findings tinted", () => {
	const t = tempDb();
	try {
		const { run } = sample(t.db, t.dir);
		const { panel, text, press } = open(t.db, run.id, coded);
		try {
			let out = text();
			assert.match(out, /<accent>\[6 Components\]<\/>/);
			assert.match(out, /<accent>web<\/> {2}<muted>\d+<\/> +<muted>findings<\/>/);
			assert.match(out, /<accent>› <\/><accent>▾<\/> <accent>https:\/\/app\.test:443<\/>/, "the selected row");
			// On the endpoint itself: tinted. On the origin above it: the color only.
			assert.match(out, /\/api\/orders\/\{id\}<muted> {2}\(1\)<\/> +\[bg\]<error> HIGH <\/>\[\/bg\] {4}1/);
			assert.match(out, /https:\/\/app\.test:443<\/> +<error> HIGH <\/><muted> {4}1<\/>/);
			assert.match(out, /<muted>GET {3}<\/> \/health/);
			assert.match(out, /<muted>▸<\/> <dim>src\/legacy\/report\.js<\/>/, "not part of the run being viewed");
			out = press("/", ..."order");
			assert.match(out, /<accent>search: <\/>order<accent>▏<\/><muted> {2}\d+ of \d+<\/>/);
			assert.match(out, /\/api\/<\/?[a-z]*>?<accent>order<\/>s\/\{id\}|\/api\/<accent>order<\/>/, "the matched letters stand out");
			assert.match(out, /<dim>repo<\/> <dim>[^<]+<\/>/, "a branch shown only for what is under it is dimmed");
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("the tab works without a run, and a narrow window shortens the other tabs instead of cutting the open one", () => {
	const t = tempDb();
	try {
		const empty = open(t.db, undefined);
		try {
			assert.match(empty.text(), /No components recorded yet\. Workers register them as they map the target\./);
			assert.match(empty.text(), /0 components · 0 with findings/);
		} finally {
			empty.panel.dispose();
		}
		sample(t.db, t.dir);
		const { panel, text } = open(t.db, undefined, plain, 20);
		try {
			assert.match(text(100), /1 Overview {2}2 Plan {2}3 Intents {2}4 Facts {2}5 Findings {2}\[6 Components\] {2}7 Constraints {2}8 Runs/);
			assert.match(text(84), /1 Over {2}2 Plan {2}3 Inte {2}4 Fact {2}5 Find {2}\[6 Components\] {2}7 Cons {2}8 Runs/);
			assert.match(text(60), /│ 1 {2}2 {2}3 {2}4 {2}5 {2}\[6 Components\] {2}7 {2}8 /);
			// A short terminal: the summary stays, the list scrolls, and the frame fits.
			const short = panel.render(100);
			assert.ok(short.length <= 20);
			assert.match(short.join("\n"), /\d+ components · 2 with findings/);
			assert.match(short.join("\n"), /lines 1-\d+ of \d+ · ↓ \d+ more/);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("a box at the bottom shows a link that opens the web UI, kept fresh; another session's address; or how to start it", () => {
	const t = tempDb();
	try {
		const { run } = sample(t.db, t.dir);
		let web: WebEntry | undefined = { kind: "link", url: "http://127.0.0.1:47321/#c=abc" };
		let renders = 0;
		const control = { live: () => false, apply: () => ({}), web: () => web };
		const panel = new SecurityPanel({ requestRender: () => renders++, terminal: { rows: 40 } } as never, plain as never, () => t.db, () => run.id, "ctrl+]", () => {}, control, "Overview");
		try {
			// A box of its own under the key hints: a rule, the link that opens the page, then the plain bottom edge.
			let out = panel.render(100);
			assert.match(out.at(-1)!, /^╰─+╯$/);
			assert.match(out.at(-2)!, /^│ Web UI {2}http:\/\/127\.0\.0\.1:47321\/#c=abc {2}· opens once; a new link follows +│$/);
			assert.match(out.at(-3)!, /^├─+┤$/);
			assert.match(out.at(-4)!, /Esc/, "the key hints stay above it");
			// The link was used: the panel redraws with the new one on its next tick.
			web = { kind: "link", url: "http://127.0.0.1:47321/#c=def" };
			const before = renders;
			(panel as unknown as { refreshIfChanged(): void }).refreshIfChanged();
			assert.ok(renders > before);
			assert.match(panel.render(100).at(-2)!, /#c=def/);
			// Another pi session serves the directory: its address, and where the link comes from.
			web = { kind: "elsewhere", origin: "http://127.0.0.1:47322", pid: 4242 };
			(panel as unknown as { refreshIfChanged(): void }).refreshIfChanged();
			assert.match(panel.render(140).at(-2)!, /Web UI {2}http:\/\/127\.0\.0\.1:47322 {2}· served by pi pid 4242; its \/security-review web gives the link/);
			web = undefined;
			(panel as unknown as { refreshIfChanged(): void }).refreshIfChanged();
			out = panel.render(101);
			assert.match(out.at(-2)!, /^│ Web UI {2}off {2}· start it with \/security-review web +│$/);
			// Without the control (tests, the planner-less panel) there is no box.
			const bare = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 40 } } as never, plain as never, () => t.db, () => run.id, "ctrl+]", () => {}, undefined, "Overview");
			const b = bare.render(100);
			assert.match(b.at(-1)!, /^╰─+╯$/);
			assert.doesNotMatch(b.join("\n"), /Web UI/);
			bare.dispose();
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});
