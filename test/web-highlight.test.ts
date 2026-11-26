// The web UI's code colors (web/src/highlight.ts) and the order of the Findings list (src/web/api.ts).
import assert from "node:assert/strict";
import { seqsOf } from "../src/core/refs.ts";
import { test } from "node:test";
import { reportFinding } from "../src/core/store.ts";
import { findings } from "../src/web/api.ts";
import { codeSpans, fences, langOfInfo, type Piece, sniff, tokens } from "../web/src/highlight.ts";
import { activeRun, tempDb } from "./helpers.ts";

/** The pieces of a kind, as text. */
const of = (pieces: Piece[], kind: string) => pieces.filter((p): p is { kind: any; text: string } => typeof p !== "string" && p.kind === kind).map((p) => p.text);
const joined = (pieces: Piece[]) => pieces.map((p) => (typeof p === "string" ? p : p.text)).join("");

test("fences: a labeled block, a language, prose between, and a block left open", () => {
	const text = 'Done.\n\n```acceptance report (intent #15)\n{\n  "a": 1\n}\n```\n\nThen:\n\n```bash\ncurl -s x \\\n  -d y\n```\n\n```json\n{"cut": ';
	const parts = fences(text);
	assert.deepEqual(
		parts.map((p) => (p.code ? `code[${p.info}]` : "prose")),
		["prose", "code[acceptance report (intent #15)]", "prose", "code[bash]", "prose", "code[json]"],
	);
	assert.equal(parts[1]!.text, '{\n  "a": 1\n}', "the whole block, not its first line");
	assert.equal(parts[3]!.text, "curl -s x \\\n  -d y");
	assert.equal(parts[5]!.text, '{"cut": ', "an open fence runs to the end of the text");
	assert.deepEqual(fences("no code here"), [{ code: false, text: "no code here" }]);
});

test("the language: from the fence, else told from the text", () => {
	assert.equal(langOfInfo("json"), "json");
	assert.equal(langOfInfo("bash"), "shell");
	assert.equal(langOfInfo("acceptance report (intent #15)"), undefined);
	assert.equal(sniff('{"a": [1, 2]}'), "json");
	assert.equal(sniff('{"error": "cut off here'), "json", "a clipped reply is still JSON");
	assert.equal(sniff("GET /api/orders/7 HTTP/1.1\nHost: x"), "http");
	assert.equal(sniff("HTTP/1.1 403 Forbidden\n\nno"), "http");
	assert.equal(sniff("curl -s http://127.0.0.1:8080/"), "shell");
	assert.equal(sniff("The handler does not check the owner."), undefined);
	// What a command printed is never colored as a command.
	assert.equal(sniff("curl: (7) Failed to connect", ["json", "http"]), undefined);
	assert.equal(sniff('[{"id":1}]', ["json", "http"]), "json");
});

test("JSON: keys, strings, numbers and literals, punctuation; the text is kept as it was", () => {
	const src = '{\n  "intent": 15,\n  "ok": true,\n  "notes": "a \\"quoted\\" word",\n  "next": null\n}';
	const p = tokens(src, "json");
	assert.equal(joined(p), src);
	assert.deepEqual(of(p, "k"), ['"intent"', '"ok"', '"notes"', '"next"']);
	assert.deepEqual(of(p, "s"), ['"a \\"quoted\\" word"']);
	assert.deepEqual(of(p, "n"), ["15", "true", "null"]);
});

test("shell: the command, flags, strings, variables; a continued line is one command", () => {
	const src = "curl -s -X PUT -H \"Authorization: Bearer $TOKEN\" \\\n  -d '{\"role\":\"admin\"}' http://x/1 | jq .role";
	const p = tokens(src, "shell");
	assert.equal(joined(p), src);
	assert.deepEqual(of(p, "c"), ["curl", "jq"], "the second command starts after the pipe, not after the line break");
	assert.deepEqual(of(p, "m"), ["-s", "-X", "-H", "-d"]);
	assert.deepEqual(of(p, "s"), ['"Authorization: Bearer $TOKEN"', "'{\"role\":\"admin\"}'"]);
	const loop = tokens("for i in $(seq 1 12); do sudo curl -s x; done", "shell");
	assert.deepEqual(of(loop, "c"), ["seq", "curl"]);
	assert.ok(of(loop, "m").includes("sudo") && of(loop, "m").includes("for"));
	assert.deepEqual(of(tokens("FOO=1 node app.js", "shell"), "c"), ["node"], "an assignment before the command is not the command");
	assert.deepEqual(of(tokens("curl http://x/#top", "shell"), "p"), [], "# inside a word is not a comment");
});

test("HTTP: the method or status, header names, and a JSON body", () => {
	const src = 'PUT /api/users/1 HTTP/1.1\nContent-Type: application/json\n\n{"role":"admin"}\n\nHTTP/1.1 200 OK\n{"id":1}';
	const p = tokens(src, "http");
	assert.equal(joined(p), src);
	assert.deepEqual(of(p, "c"), ["PUT", "200"]);
	assert.deepEqual(of(p, "k"), ["Content-Type", '"role"', '"id"']);
});

test("the Findings list: most severe first, and the newest first within a severity", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const add = (title: string, severity: "high" | "medium") =>
			reportFinding(t.db, intentId, {
				title,
				severity,
				category: "idor",
				description: "d",
				impact: "i",
				evidence: "e",
				verification: { status: "confirmed", method: "behavioral_observation", summary: "s" },
				remediation: "r",
			}).id;
		const a = add("older high", "high");
		const b = add("a medium", "medium");
		const c = add("newer high", "high");
		assert.deepEqual(
			findings(t.db, run.id).findings.map((f) => f.id),
			seqsOf(t.db, [c, a, b]),
			"listed by their numbers in the run",
		);
	} finally {
		t.cleanup();
	}
});

test("codeSpans: backtick runs of the same length, on one line; anything else stays text", () => {
	assert.deepEqual(codeSpans("`getOrder`는 `user`를 무시합니다."), [{ code: "getOrder" }, "는 ", { code: "user" }, "를 무시합니다."]);
	assert.deepEqual(codeSpans("no code"), ["no code"]);
	assert.deepEqual(codeSpans(""), []);
	// Code that holds a backtick is written in a longer run; one space of padding is dropped.
	assert.deepEqual(codeSpans("see ``Buffer.from(`${id}`)`` here"), ["see ", { code: "Buffer.from(`${id}`)" }, " here"]);
	assert.deepEqual(codeSpans("`` `x` ``"), [{ code: "`x`" }]);
	// Not closed, closed on another line, or empty: text.
	assert.deepEqual(codeSpans("a ` b"), ["a ` b"]);
	assert.deepEqual(codeSpans("a `b\nc` d"), ["a `b\nc` d"]);
	assert.deepEqual(codeSpans("a `` b"), ["a `` b"]);
	assert.deepEqual(codeSpans("<b>`<script>`</b>"), ["<b>", { code: "<script>" }, "</b>"]);
});
