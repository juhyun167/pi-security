// Tool-input repairs (docs/DESIGN.md §23) and the look of the control panel (§24).
import assert from "node:assert/strict";
import { test } from "node:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import { leakedFields, restoreEscapes, restoreEscapesInText } from "../src/core/input.ts";
import { completeIntent, createRun, defineRun, listFindings, recordFacts, reportFinding, setPendingConfirmation } from "../src/core/store.ts";
import { invokeTool, schemaFieldNames, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { SecurityDialog, YES_NO } from "../src/ui/dialog.ts";
import { SecurityPanel } from "../src/ui/panel.ts";
import { fill, renderDetail, section, severityBadge, splitEnumeration, withThinkingFrame, wrapWords } from "../src/ui/style.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const plain = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
/** A theme that marks colors as tags, so tests can read them. */
const tagged = {
	fg: (c: string, s: string) => `<${c}>${s}</>`,
	bold: (s: string) => s,
	bg: (c: string, s: string) => {
		if (c === "missingBg") throw new Error("Unknown theme color");
		return `\x1b[48;5;${c.length}m${s}\x1b[49m`;
	},
};
/** The same marks as zero-width color codes, for output that is measured and cut to a width. decode() turns them back into tags. */
const NAMES = ["accent", "border", "borderMuted", "muted", "dim", "error", "warning", "success"];
const coded = { ...tagged, fg: (c: string, s: string) => `\x1b[38;5;${NAMES.indexOf(c) + 100}m${s}\x1b[39m` };
const decode = (s: string) => s.replace(/\x1b\[38;5;(\d+)m/g, (_m, n) => `<${NAMES[Number(n) - 100]}>`).replace(/\x1b\[39m/g, "</>");
const tool = (name: string) => WORKER_TOOLS.find((x) => x.name === name)!;
const finding = (over: Record<string, unknown> = {}) => ({
	title: "Missing tenant check",
	severity: "high",
	category: "broken-access-control",
	description: "Members of any org can be listed.",
	impact: "Cross-tenant data exposure.",
	evidence: "src/org.ts:42 query without org filter",
	verification: { status: "confirmed", method: "source_review", summary: "Traced request to query." },
	remediation: "Filter by the caller's org.",
	...over,
});

test("written-out unicode escapes become text; ASCII escapes, code, and lone surrogates stay", () => {
	assert.equal(restoreEscapesInText("CTF lab \\uc810\\uac80(run #1). \\ub300\\uc0c1\\uc740 localhost:8585"), "CTF lab 점검(run #1). 대상은 localhost:8585");
	assert.equal(restoreEscapesInText("payload \\u003cscript\\u003e reflected"), "payload \\u003cscript\\u003e reflected");
	assert.equal(restoreEscapesInText("sent `\\uc810` and got\n```\n\\uac80\n```\nback \\uac80"), "sent `\\uc810` and got\n```\n\\uac80\n```\nback 검");
	assert.equal(restoreEscapesInText("\\ud83d\\ude00 and \\ud83d"), "😀 and \\ud83d");
	assert.equal(restoreEscapesInText("C:\\users\\name and 점검"), "C:\\users\\name and 점검");
	assert.deepEqual(restoreEscapes({ reason: "\\uc810\\uac80", rules: [{ note: "\\ub300\\uc0c1", ports: 8080 }], n: null }), { reason: "점검", rules: [{ note: "대상", ports: 8080 }], n: null });
});

test("fields written as markup inside another field are detected; HTML in evidence is not", () => {
	const names = schemaFieldNames(tool("report_finding").input);
	assert.ok(names.includes("impact") && names.includes("affected_component_ids"));
	assert.ok(schemaFieldNames(tool("record_facts").input).includes("evidence"), "names inside arrays of objects are included");
	assert.deepEqual(leakedFields({ impact: 'x.</impact>\n<parameter name="evidence">1) curl' }, names), ["evidence"]);
	assert.deepEqual(leakedFields({ description: "a</description>\n<impact>b</impact>\n<evidence>c</evidence>" }, names), ["impact", "evidence"]);
	assert.deepEqual(leakedFields({ remediation: 'Fix it.</remediation>\n<parameter name="affected_component_ids">[38, 11]' }, names), ["affected_component_ids"]);
	assert.deepEqual(leakedFields({ evidence: "body: '<title>HTTP Status 500</title><h1>Error</h1>' and </description> alone" }, names), []);
	assert.deepEqual(leakedFields({ facts: [{ evidence: "<title>x</title>\n<detail>y</detail>" }] }, schemaFieldNames(tool("record_facts").input)), ["detail"]);
});

test("worker tools restore escapes before recording and refuse a call with leaked fields", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const ctx: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId };
		const ok = invokeTool(tool("report_finding"), ctx, finding({ title: "\\uc778\\uc99d \\uc6b0\\ud68c", evidence: "sent `\\u003c` and \\uc751\\ub2f5 200" }));
		assert.equal(ok.isError, false, ok.text);
		const stored = listFindings(t.db, { runId: run.id });
		assert.equal(stored[0]!.title, "인증 우회");
		// Only an optional field was swallowed, so the schema check alone would have accepted this call.
		const leaked = invokeTool(tool("report_finding"), ctx, finding({ remediation: 'Filter by org.</remediation>\n<parameter name="affected_component_ids">[1]' }));
		assert.equal(leaked.isError, true);
		assert.match(leaked.text, /report_finding was not recorded: the call is malformed\. The field\(s\) affected_component_ids were written as markup/);
		assert.match(leaked.text, /every field as a separate JSON property/);
		assert.equal(listFindings(t.db, { runId: run.id }).length, 1);
	} finally {
		t.cleanup();
	}
});

test("numbered runs are split into lines only when they count up from 1", () => {
	assert.deepEqual(splitEnumeration("1) curl a -> 302 2) curl b -> 500 3) done"), ["1) curl a -> 302", "2) curl b -> 500", "3) done"]);
	assert.deepEqual(splitEnumeration("Observed: 1) first 2) second"), ["Observed:", "1) first", "2) second"]);
	assert.deepEqual(splitEnumeration("see step 2) of the guide"), ["see step 2) of the guide"]);
	assert.deepEqual(splitEnumeration("1) only one item"), ["1) only one item"]);
	assert.deepEqual(splitEnumeration("f(1) and g(2) are called"), ["f(1) and g(2) are called"]);
});

test("an opened entry keeps written lines, wraps long words instead of cutting them, and colors by kind", () => {
	const url = `https://example.test/${"a".repeat(90)}`;
	const lines = renderDetail(tagged, [{ text: "high · CWE-862", style: "meta" }, ...section("Evidence", `1) GET /a -> 302 2) see ${url}\n    indented line with \`code\``), ...section("Impact", "")], 60, "error");
	const text = lines.join("\n");
	for (const l of lines) assert.ok(visibleWidth(l.replace(/<\/?[a-zA-Z]*>/g, "")) <= 60, l);
	assert.ok(lines.every((l) => l.startsWith("  <error>┃</> ")), "every line stands beside the bar in the entry's color");
	assert.match(text, /<muted>high · CWE-862<\/>/);
	assert.match(text, /<accent>Evidence<\/>/);
	assert.doesNotMatch(text, /Impact/, "empty sections are left out");
	assert.match(text, /┃<\/> {3}1\) GET \/a -> 302\n.*┃<\/> {3}2\) see/);
	assert.equal(text.replace(/<\/?[a-zA-Z]*>|[\s┃]/g, "").includes(url), true, "the long word is all there");
	assert.match(text, / {6}indented line with <accent>`code`<\/>/);
	assert.notEqual(lines.at(-1), lines[0]!.slice(0, lines[0]!.indexOf("┃") + 5), "no empty line at the end");
});

test("severity badges: tinted background for critical, high, medium; text only for low and info; equal width", () => {
	const strip = (s: string) => s.replace(/\x1b\[[0-9;]*m|<\/?[a-zA-Z]*>/g, "");
	assert.deepEqual(["critical", "high", "medium", "low", "info"].map((s) => strip(severityBadge(tagged, s))), [" CRIT ", " HIGH ", " MED  ", " LOW  ", " INFO "]);
	assert.match(severityBadge(tagged, "critical"), /^\x1b\[48;5;11m<error> CRIT <\/>\x1b\[49m$/);
	assert.match(severityBadge(tagged, "medium"), /^\x1b\[48;5;13m<warning>/);
	assert.equal(severityBadge(tagged, "low"), "<muted> LOW  </>");
	assert.equal(severityBadge(tagged, "info"), "<dim> INFO </>");
	// Without background support (plain themes, tests) the label is still there.
	assert.equal(severityBadge(plain, "high"), " HIGH ");
});

test("a background covers the whole line and comes back after a badge or a reset inside it", () => {
	const line = `a ${tagged.bg("toolErrorBg", "B")} c\x1b[0m d`;
	const filled = fill(tagged, "toolPendingBg", line);
	assert.equal(filled, "\x1b[48;5;13ma \x1b[48;5;11mB\x1b[49m\x1b[48;5;13m c\x1b[0m\x1b[48;5;13m d\x1b[49m");
	assert.equal(fill(plain, "toolPendingBg", "x"), "x");
	assert.equal(fill(tagged, "missingBg", "x"), "x", "a theme without the token draws no background");
});

test("the panel shows findings, facts, and intents in sections, and scrolls a long entry with PgUp/PgDn", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		recordFacts(t.db, intentId, [{ title: "Raw URI check", evidence: "GET /user/%6Dypage -> 200\n  GET /user/mypage -> 302", confidence: "observed", detail: "Compares `getRequestURI()` without decoding." }]);
		reportFinding(t.db, intentId, finding({ severity: "critical", title: "Admin API reachable", evidence: "1) GET /a -> 302 2) POST /b -> 500", remediation: "1) Normalize the path. 2) Deny by default." }) as never);
		reportFinding(t.db, intentId, finding({ severity: "medium", title: "Session fixation" }) as never);
		completeIntent(t.db, intentId, { outcome: "done", summary: "Bypass confirmed.", leads: [{ title: "check export endpoint", evidence: "src/export.ts:10" }] });
		const tui = { requestRender: () => {}, terminal: { rows: 60 } };
		const panel = new SecurityPanel(tui as never, coded as never, () => t.db, () => run.id, "ctrl+]", () => {});
		try {
			const text = () => panel.render(100).map((l) => decode(l).replace(/\x1b\[[0-9;]*m/g, "")).join("\n");
			panel.show("Findings");
			panel.handleInput("\r");
			let out = text();
			assert.match(out, /<error> CRIT <\/> #\d+ Admin API reachable/);
			assert.match(out, /<warning> MED {2}<\/> #\d+ Session fixation/);
			assert.match(out, /<error>┃<\/> <muted>critical · broken-access-control · confirmed \(source_review\)<\/>/);
			assert.match(out, /<muted>Origin {4}intent #\d+<\/>/);
			for (const title of ["Description", "Impact", "Evidence", "Verification", "Remediation"]) assert.match(out, new RegExp(`<accent>${title}</>`), title);
			assert.match(out, /1\) GET \/a -> 302 *<border>│<\/>\n.*2\) POST \/b -> 500/);
			assert.match(out, /Traced request to query\./);
			// The frame and the window background.
			const raw = panel.render(100).map(decode);
			assert.match(raw[0]!, /<border>╭─<\/><accent> pi-security · Run #/);
			// No window or row background: the only background on screen is the badges'.
			assert.equal(raw.filter((l) => l.includes("\x1b[48;5;")).length, 2, "the CRIT and MED badges");
			assert.match(raw.find((l) => l.includes("Admin API reachable"))!, /<accent>› /, "the selected row is in the accent color");

			panel.show("Facts");
			panel.handleInput("\r");
			out = text();
			assert.match(out, /<success>┃<\/> <muted>observed · from intent #\d+/);
			assert.match(out, /<accent>Detail<\/>[\s\S]*Compares <accent>`getRequestURI\(\)`<\/> without decoding\./);
			assert.match(out, /GET \/user\/%6Dypage -> 200 *<border>│<\/>\n[^\n]*┃<\/> {5}GET \/user\/mypage -> 302/, "written line breaks and indentation are kept");

			panel.show("Intents");
			panel.handleInput("\r");
			out = text();
			assert.match(out, /<muted>Recorded {2}fact #\d+, finding #\d+, finding #\d+<\/>/);
			for (const title of ["Objective", "Done when", "Outcome", "Leads"]) assert.match(out, new RegExp(`<accent>${title}</>`), title);
			assert.match(out, /- L1 check export endpoint \(src\/export\.ts:10\)/);
		} finally {
			panel.dispose();
		}

		// A short terminal: the opened entry does not fit, PgDn reaches its end, and a selection key returns to it.
		const small = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 20 } } as never, plain as never, () => t.db, () => run.id, "ctrl+]", () => {});
		try {
			small.show("Findings");
			small.handleInput("\r");
			let out = small.render(100).join("\n");
			assert.match(out, /› {2}CRIT {2}#\d+ Admin API reachable/);
			assert.doesNotMatch(out, /Remediation/);
			assert.match(out, /lines 1-\d+ of \d+ · ↓ \d+ more/);
			small.handleInput("\x1b[6~");
			small.handleInput("\x1b[6~");
			out = small.render(100).join("\n");
			assert.match(out, /Remediation/);
			assert.match(out, /· end/);
			assert.doesNotMatch(out, /Admin API reachable/);
			small.handleInput("\x1b[5~");
			small.handleInput("\x1b[5~");
			assert.match(small.render(100).join("\n"), /Admin API reachable/);
			small.handleInput("\x1b[6~");
			small.handleInput("\x1b[A");
			assert.match(small.render(100).join("\n"), /Admin API reachable/, "a selection key brings the view back to the selection");
		} finally {
			small.dispose();
		}
	} finally {
		t.cleanup();
	}
});

test("the question dialog uses the same frame, and marks the selected choice", () => {
	const dialog = new SecurityDialog({ requestRender: () => {}, terminal: { rows: 40 } } as never, coded as never, { title: "Delete run #1?", body: "It removes 3 findings.", question: "Delete this run?", choices: YES_NO, initial: 1 }, () => {});
	const lines = dialog.render(70).map(decode);
	assert.match(lines[0]!, /<border>╭<\/><border>─<\/><accent> Delete run #1\? <\/>/);
	assert.ok(lines.every((l) => !l.includes("\x1b[48;")), "no background");
	const choices = lines.find((l) => l.includes("Yes"))!;
	assert.match(choices, / {3}Yes  <accent> → No <\/>/);
	assert.ok(lines.every((l) => visibleWidth(l.replace(/<\/?[a-zA-Z]*>/g, "")) <= 70));
});

test("the window frame and emphasis take the color pi gives its input box for the thinking level", () => {
	let level: string | undefined = "high";
	const piTheme = { ...tagged, getThinkingBorderColor: (l: string) => (text: string) => `<thinking-${l}>${text}</>` };
	const theme = withThinkingFrame(piTheme as never, () => level);
	assert.equal(theme.fg("border", "│"), "<thinking-high>│</>");
	assert.equal(theme.fg("accent", "x"), "<thinking-high>x</>", "emphasis follows the level too");
	assert.equal(theme.fg("muted", "x"), "<muted>x</>", "other colors are untouched");
	assert.equal(theme.fg("borderMuted", "─"), "<borderMuted>─</>");
	assert.equal(theme.frameKey!(), "high");
	level = undefined;
	assert.equal(theme.fg("border", "│"), "<thinking-off>│</>");

	// The panel redraws when the level changes, although nothing else did.
	const t = tempDb();
	try {
		const { run } = activeRun(t.db, t.dir);
		level = "low";
		const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 30 } } as never, withThinkingFrame({ ...plain, getThinkingBorderColor: (l: string) => (text: string) => `{${l}}${text}` } as never, () => level) as never, () => t.db, () => run.id, "ctrl+]", () => {});
		try {
			assert.match(panel.render(100)[0]!, /^\{low\}╭─/);
			level = "xhigh";
			assert.match(panel.render(100)[0]!, /^\{xhigh\}╭─/);
			assert.match(panel.render(100).at(-1)!, /^\{xhigh\}╰/);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}

	// A theme without that color, a level getter that throws, or a color function that throws: the border color.
	assert.equal(withThinkingFrame(tagged, () => "high").fg("border", "│"), "<border>│</>");
	const broken = withThinkingFrame(piTheme as never, () => {
		throw new Error("stale context");
	});
	assert.equal(broken.fg("border", "│"), "<thinking-off>│</>");
	const throwing = withThinkingFrame({ ...tagged, getThinkingBorderColor: () => { throw new Error("Unknown theme color"); } } as never, () => "max");
	assert.equal(throwing.fg("border", "│"), "<border>│</>");
});

test("wrapping keeps words whole, keeps spacing inside a line, and carries colors onto the next lines", () => {
	const gray = (s: string) => `\x1b[38;5;145m${s}\x1b[39m`;
	// A Korean sentence breaks at spaces, never inside a word or before its period.
	const ko = wrapWords("대상은 localhost:8585 하나로 한정하고, 같은 기기의 다른 포트는 차단합니다.", 30);
	assert.deepEqual(ko, ["대상은 localhost:8585 하나로", "한정하고, 같은 기기의 다른", "포트는 차단합니다."]);
	for (const l of ko) assert.ok(visibleWidth(l) <= 30);
	// Every line of a colored text is colored, not only the first.
	const colored = wrapWords(gray("aaa bbb ccc ddd eee fff"), 8);
	assert.deepEqual(colored, ["\x1b[38;5;145maaa bbb", "\x1b[38;5;145mccc ddd", "\x1b[38;5;145meee fff\x1b[39m"]);
	// A color that ended is not carried, and bold is.
	assert.deepEqual(wrapWords(`${gray("aaa")} bbb \x1b[1mccc ddd\x1b[22m`, 8), ["\x1b[38;5;145maaa\x1b[39m bbb", "\x1b[1mccc ddd\x1b[22m"]);
	assert.deepEqual(wrapWords("\x1b[1maaa bbb ccc\x1b[22m", 7), ["\x1b[1maaa bbb", "\x1b[1mccc\x1b[22m"]);
	assert.deepEqual(wrapWords("findings    3 high", 40), ["findings    3 high"], "aligned columns stay aligned");
	assert.deepEqual(wrapWords(" CRIT  #5 title", 40), [" CRIT  #5 title"], "leading space of the first word stays");
	assert.equal(wrapWords(`see ${"x".repeat(30)}`, 10).join("").replace(/see/, "").length, 30, "a word longer than the line is still broken, not cut");
	assert.deepEqual(wrapWords("", 10), [""]);
});

test("Overview shows the run in sections with the request as written; Constraints colors every line of a wrapped note", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "CTF 문제로 보안 점검을 연습하려고 합니다.\n- flag 를 얻는 경로를 찾아 주세요\n- 다른 포트는 건드리지 마세요", sessionId: "s", language: { name: "Korean", fixed: false } });
		setPendingConfirmation(t.db, run.id, { tool_call_id: "x", questions: [], answers: "ok", at: new Date().toISOString() });
		approvePolicy(t.db, run.id, [{ effect: "allow", action: "net.connect", host: "localhost", ports: "8585" }], ["요청 속도를 낮게 유지하고 계정 잠금을 유발하는 반복 로그인 시도는 하지 않습니다"]);
		t.db.prepare("UPDATE run_policies SET reason = ? WHERE run_id = ?").run("대상은 localhost:8585 하나로 한정하고, 같은 기기의 다른 포트와 외부 호스트는 명시적으로 차단합니다. 허용 범위는 lab HTTP 요청입니다.", run.id);
		defineRun(t.db, run.id, { scope: { targets: [{ kind: "web_app", locator: "http://localhost:8585" }], modes: ["behavioral_test"], out_of_scope: ["8585 이외 포트"] }, goals: [{ text: "flag 획득 경로 확인", success_criteria: "c" }] });
		const panel = new SecurityPanel({ requestRender: () => {}, terminal: { rows: 60 } } as never, coded as never, () => t.db, () => run.id, "ctrl+]", () => {});
		try {
			const text = () => panel.render(70).map((l) => decode(l).replace(/\x1b\[[0-9;]*m/g, "")).join("\n");
			panel.show("Overview");
			let out = text();
			for (const title of ["Request", "Scope", "Rules of engagement", "Goals", "Workers", "Results"]) assert.match(out, new RegExp(`<border>│</> <accent>${title}</>`), title);
			// The request keeps its lines.
			assert.match(out, /│<\/> {3}CTF 문제로 보안 점검을 연습하려고 합니다\. *<border>│<\/>\n[^\n]*│<\/> {3}- flag 를 얻는 경로를 찾아 주세요 *<border>│<\/>\n[^\n]*│<\/> {3}- 다른 포트는 건드리지 마세요/);
			assert.match(out, /<muted>language {4}<\/>Korean/);
			assert.match(out, /web_app http:\/\/localhost:8585/);
			assert.match(out, /<muted>out of scope {2}<\/>8585 이외 포트/);
			assert.match(out, /○ #\d+ flag 획득 경로 확인/);
			assert.match(out, /<muted>findings {4}<\/><error>0 critical<\/>/);
			assert.doesNotMatch(out, /Request {2}CTF/, "no title and text on one line");

			panel.show("Constraints");
			out = text();
			const note = out.split("\n").filter((l) => /한정하고|차단합니다|허용 범위/.test(l));
			assert.ok(note.length >= 2, "the note is long enough to wrap");
			for (const l of note) assert.match(l, /│<\/> {3}<muted>/, "every wrapped line is indented and in the muted color");
			// A long advisory wraps under its text instead of being cut.
			assert.match(out, /요청 속도를 낮게 유지하고[^\n]*\n[^\n]*│<\/> {7}[^\n]*않습니다/);
		} finally {
			panel.dispose();
		}
	} finally {
		t.cleanup();
	}
});
