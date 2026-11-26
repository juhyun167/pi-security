// pi-security's question dialog (docs/DESIGN.md §21): the choices stay on screen whatever the length of
// the text and the height of the terminal, the text scrolls, and a rejection takes feedback in place.
import assert from "node:assert/strict";
import { test } from "node:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import { type DialogResult, type DialogSpec, SecurityDialog, YES_NO } from "../src/ui/dialog.ts";

const theme = { fg: (_c: unknown, s: string) => s, bold: (s: string) => s };
const KEY = { up: "\u001b[A", down: "\u001b[B", right: "\u001b[C", left: "\u001b[D", pageDown: "\u001b[6~", pageUp: "\u001b[5~", end: "\u001b[F", home: "\u001b[H", esc: "\u001b", enter: "\r", tab: "\t" };

function open(spec: DialogSpec, rows = 30) {
	const results: DialogResult[] = [];
	const tui = { requestRender: () => {}, terminal: { rows } };
	const dialog = new SecurityDialog(tui as never, theme, spec, (r) => results.push(r));
	return { dialog, results, tui, text: (width = 100) => dialog.render(width).join("\n") };
}

const rules = Array.from({ length: 80 }, (_, i) => `  allow http.request api${i}.example.com GET /v1/resource-${i}/**`);
const policy: DialogSpec = {
	title: "pi-security: rules of engagement for run #3 (version 2)",
	body: ["Purpose: add the admin API", "", "Changes from version 1:", "  + allow net.connect admin.example.com:443", "", "Rules:", ...rules, "Default: deny"].join("\n"),
	question: "Approve this policy?",
	choices: YES_NO,
	cancel: 1,
	feedback: { choice: 1, prompt: "What should change in the policy? (optional)" },
};

test("a long text never pushes the question and choices off the terminal, at any size", () => {
	for (const rows of [8, 9, 10, 15, 24, 40, 80]) {
		for (const width of [60, 80, 140]) {
			const d = open(policy, rows);
			const lines = d.dialog.render(width);
			assert.ok(lines.length <= Math.min(Math.floor(rows * 0.9), rows - 2), `${rows} rows: ${lines.length} lines`);
			assert.ok(lines.every((l) => visibleWidth(l) <= width), `fits ${width} columns`);
			const out = lines.join("\n");
			assert.match(out, /Approve this policy\?/);
			assert.match(out, /→ Yes {5}No/);
			if (rows >= 10) assert.match(out, /Enter confirm · Esc = No|↑↓ PgUp PgDn scroll/, "key hints are on screen");
			assert.match(out, /Purpose: add the admin API/, "the purpose and the changes come first");
			assert.match(out, /lines 1-\d+ of \d+ · ↓ \d+ more · \d+ not shown yet/);
		}
	}
});

test("the text scrolls by line, page, and to both ends; the unread warning goes away at the end", () => {
	const d = open(policy, 30);
	assert.match(d.text(), /lines 1-19 of 87/);
	d.dialog.handleInput(KEY.down);
	assert.match(d.text(), /lines 2-20 of 87/);
	d.dialog.handleInput(KEY.pageDown);
	assert.match(d.text(), /lines 20-38 of 87/);
	d.dialog.handleInput(KEY.pageUp);
	d.dialog.handleInput(KEY.up);
	d.dialog.handleInput(KEY.up);
	assert.match(d.text(), /lines 1-19 of 87/, "stops at the top");
	assert.match(d.text(), /↓ 68 more · 49 not shown yet/, "lines seen once stay counted as seen");
	d.dialog.handleInput(KEY.end);
	const end = d.text();
	assert.match(end, /lines 69-87 of 87 · end/);
	assert.match(end, /Default: deny/);
	assert.doesNotMatch(end, /not shown yet/);
	d.dialog.handleInput(KEY.home);
	assert.match(d.text(), /lines 1-19 of 87/);
	assert.deepEqual(d.results, [], "scrolling answers nothing");
});

test("long lines wrap with a hanging indent instead of being cut", () => {
	const d = open({ title: "t", body: `  allow http.request example.com GET ${"/very/long/path".repeat(12)}`, choices: YES_NO }, 30);
	const lines = d.dialog.render(60);
	const body = lines.slice(1, lines.findIndex((l) => l.startsWith("├")));
	assert.ok(body.length >= 4);
	assert.match(body[0]!, /^│ {3}allow/);
	assert.match(body[1]!, /^│ {5}\S/);
	assert.equal(body.map((l) => l.slice(1, -1).trim()).join("").replace(/\s/g, "").includes("/very/long/path".repeat(12)), true, "nothing is lost");
});

test("Enter confirms the selected choice; left, right, Tab, and digits select; Esc gives the cancel choice", () => {
	let d = open(policy);
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, [{ choice: 0 }]);
	d.dialog.handleInput(KEY.enter);
	assert.equal(d.results.length, 1, "answers once");

	d = open({ ...policy, feedback: undefined });
	d.dialog.handleInput(KEY.right);
	assert.match(d.text(), /Yes {3}→ No/);
	d.dialog.handleInput(KEY.tab);
	d.dialog.handleInput(KEY.left);
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, [{ choice: 1 }]);

	d = open(policy);
	d.dialog.handleInput(KEY.esc);
	assert.deepEqual(d.results, [{ choice: 1 }], "Esc rejects without asking for feedback");

	d = open({ title: "t", body: "b", choices: ["A", "B"] });
	d.dialog.handleInput(KEY.esc);
	assert.deepEqual(d.results, [{ choice: undefined }]);

	d = open({ ...policy, initial: 1, feedback: undefined });
	assert.match(d.text(), /Yes {3}→ No/);
	d.dialog.handleInput("1");
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, [{ choice: 0 }]);
});

test("rejecting asks for feedback in the same dialog, with the text still on screen and scrollable", () => {
	const d = open(policy, 30);
	d.dialog.handleInput(KEY.right);
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, []);
	let out = d.text();
	assert.match(out, /No: What should change in the policy\? \(optional\)/);
	assert.match(out, /Purpose: add the admin API/);
	assert.match(out, /Enter send · Esc back to the choices/);
	d.dialog.handleInput(KEY.pageDown);
	assert.match(d.text(), /lines 18-35 of 87/);
	for (const ch of "drop api7, j and k are text here") d.dialog.handleInput(ch);
	out = d.text();
	assert.match(out, /> drop api7, j and k are text here/);
	d.dialog.handleInput(KEY.esc);
	assert.match(d.text(), /Yes {3}→ No/, "Esc returns to the choices");
	assert.deepEqual(d.results, []);
	d.dialog.handleInput(KEY.enter);
	for (const ch of " port 9090 ") d.dialog.handleInput(ch);
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, [{ choice: 1, feedback: "port 9090" }]);
});

test("without text to scroll the arrow keys choose, and long choices are listed one per line", () => {
	const choices = ["Stop and keep the run (partial report)", "Stop and delete the run", "Cancel (keep running)"];
	const d = open({ title: "Stop security review run #4?", body: "", choices, cancel: 2 }, 24);
	let lines = d.dialog.render(50);
	assert.equal(lines.length, 6, "title, three choices, hint, bottom");
	assert.match(lines[1]!, /→ Stop and keep the run/);
	assert.doesNotMatch(lines.join("\n"), /scroll|├/);
	d.dialog.handleInput(KEY.down);
	d.dialog.handleInput(KEY.down);
	d.dialog.handleInput(KEY.down);
	lines = d.dialog.render(50);
	assert.match(lines[3]!, /→ Cancel \(keep running\)/);
	d.dialog.handleInput(KEY.up);
	d.dialog.handleInput(KEY.enter);
	assert.deepEqual(d.results, [{ choice: 1 }]);
	assert.match(open({ title: "t", body: "", choices, cancel: 2 }).text(140), /→ Stop and keep the run \(partial report\) {5}Stop and delete the run {5}Cancel/);
});

test("a dialog with sections draws them instead of the plain text; aligned rows wrap under their column", async () => {
	const { policyApprovalSections } = await import("../src/ui/policy-view.ts");
	const { validatePolicy } = await import("../src/policy/policy.ts");
	const previous = validatePolicy({ rules: [{ effect: "allow", action: "net.connect", host: "localhost", ports: "9090" }] });
	const next = validatePolicy({
		rules: [
			{ effect: "allow", action: "net.connect", host: "a-rather-long-host-name.internal.example.com", ports: "8443" },
			{ effect: "deny", action: "http.request", host: "*", paths: ["/admin/**"] },
		],
		advisories: ["Keep the request rate low"],
	});
	const { text } = open({ ...policy, body: "PLAIN", sections: (t) => policyApprovalSections(t, { reason: "add the admin host", version: 2, policy: next, previous: { version: 1, policy: previous }, warnings: ["Warning: proxy"] }) }, 60);
	const out = text(64);
	assert.doesNotMatch(out, /PLAIN/);
	for (const part of ["Purpose", "Version       v2 · replaces v1", "Changes from v1", "- allow net.connect localhost:9090", "Rules", "Advisories", "• Keep the request rate low", "HTTP inspection is ON", "Warnings", "• proxy"]) assert.ok(out.includes(part), part);
	const lines = out.split("\n");
	const first = lines.findIndex((l) => l.includes("R1  allow  net.connect"));
	const column = lines[first]!.indexOf("a-rather") >= 0 ? lines[first]!.indexOf("a-rather") : lines[first]!.indexOf("net.connect") + "net.connect   ".length;
	assert.equal(lines[first + 1]!.slice(1).search(/\S/) + 1, column, "the continuation starts under the rule's target");
	assert.match(lines.find((l) => l.includes("R2  deny"))!, /R2  deny   http\.request  \* \* \/admin\/\*\*  new/);
	for (const l of lines) assert.ok(visibleWidth(l) <= 64);
});
