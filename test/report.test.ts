// Consolidated report (/security-review report): finding types, collection, reply validation, fallbacks,
// and rendering. The model is replaced by scripted replies. See docs/DESIGN.md §17.
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { type Db, openDb } from "../src/core/db.ts";
import { completeIntent, getNodeDetail, recordFacts, reportFinding, setFindingState, setRunStatus } from "../src/core/store.ts";
import { collectReport, detectLanguage } from "../src/report/collect.ts";
import { consolidate, inventedCodeLines, sentenceProblems } from "../src/report/consolidate.ts";
import { REPORT_MARKER, renderConsolidatedReport } from "../src/report/render.ts";
import { checkCwe, cweCatalogSize, lookupCwe } from "../src/report/cwe.ts";
import {
	fallbackType,
	familiesFromCategory,
	familyFromCwe,
	FINDING_FAMILIES,
	FINDING_TYPE_HELP,
	FINDING_TYPES,
	MAPPED_CWE_COUNT,
	MAPPED_CWE_IDS,
	normalizeCwe,
	resolveType,
	TYPE_FAMILY,
	typeFromCategory,
	typeFromCwe,
	typesOfFamily,
} from "../src/report/types.ts";
import { activeRun, tempDb, tempDir } from "./helpers.ts";

// ── types (plan B: fixed at recording; plan A: older records mapped) ──

test("finding types: recording accepts only the fixed list; older categories and CWE ids map deterministically", () => {
	assert.ok(MAPPED_CWE_COUNT >= 235, `mapped CWE ids: ${MAPPED_CWE_COUNT}`);
	assert.equal(normalizeCwe("cwe 639"), "CWE-639");
	assert.equal(normalizeCwe("CWE-0639"), "CWE-639");
	assert.equal(normalizeCwe("Broken access"), undefined);
	for (const [cwe, type] of [
		["CWE-639", "idor"],
		["CWE-862", "broken-access-control"],
		["CWE-79", "xss"],
		["CWE-352", "client-side"],
		["CWE-89", "database-injection"],
		["CWE-918", "ssrf"],
		["CWE-787", "buffer-overflow"],
		["CWE-680", "integer-overflow"],
		["CWE-1395", "vulnerable-dependency"],
		["CWE-427", "untrusted-code-loading"],
		["CWE-259", "exposed-credentials"],
		["CWE-321", "exposed-credentials"],
		["CWE-1464", "session-management"],
		["CWE-926", "insecure-ipc"],
	] as const)
		assert.equal(typeFromCwe(cwe), type, cwe);
	assert.equal(typeFromCwe("CWE-99999"), undefined);
	// Broad ids name a family but no type.
	assert.equal(typeFromCwe("CWE-20"), undefined);
	assert.equal(familyFromCwe("CWE-20"), "injection");
	assert.equal(familyFromCwe("CWE-639"), "access-control");
	for (const t of FINDING_TYPES) assert.ok(FINDING_FAMILIES.includes(TYPE_FAMILY[t]), t);
	assert.deepEqual(typesOfFamily("access-control"), ["broken-access-control", "idor", "privilege-escalation", "insecure-ipc"], "the general type first");

	// Free-form categories of earlier versions: keywords name types, or families when no type keyword matches.
	for (const [category, type] of [
		["IDOR", "idor"],
		["authorization", "broken-access-control"],
		["information-disclosure", "data-leakage"],
		["crypto", "weak-cryptography"],
		["session_management", "session-management"],
		["SQL injection", "database-injection"],
		["rate-limit", "denial-of-service"],
		["buffer-overflow", "buffer-overflow"],
		["use-after-free", "use-after-free"],
		["vulnerable-dependency", "vulnerable-dependency"],
		["outdated-components", "vulnerable-dependency"],
		["resource-exhaustion", "denial-of-service"],
		["memory-leak", "denial-of-service"],
		["source-code-disclosure", "data-leakage"],
		["padding-oracle", "weak-cryptography"],
		["stack-trace", "data-leakage"],
		["brute-force-protection", "weak-authentication"],
		["subresource-integrity", "untrusted-code-loading"],
		["RCE/other", "remote-code-execution"],
		["XSS(stored)", "xss"],
		["CSRF", "client-side"],
		["missing ACL", "broken-access-control"],
		["unauthorized-access", "broken-access-control"],
		["security-misconfiguration", "security-misconfiguration"],
		["weak-encryption", "weak-cryptography"],
		["race-condition", "race-condition"],
		["ReDoS", "denial-of-service"],
		["misc", "other"],
		// A specific type wins over a general or result type the words also name.
		["in-memory-secret-exposure", "exposed-credentials"],
		["debug-endpoint-exposed", "security-misconfiguration"],
		["password-hashing", "weak-cryptography"],
	] as const)
		assert.equal(typeFromCategory(category), type, category);
	assert.equal(typeFromCategory("weird-stuff"), undefined);
	for (const category of ["enforcement", "reinforce", "oracle", "trace", "windows", "missing-integrity-check", "resource"]) assert.equal(typeFromCategory(category), undefined, category);
	// An earlier type is a family, not a type.
	assert.equal(typeFromCategory("access-control"), undefined);
	assert.deepEqual(familiesFromCategory("access-control"), ["access-control"]);
	assert.deepEqual(familiesFromCategory("broken-auth"), ["authentication"]);
	assert.deepEqual(familiesFromCategory("injection-flaw"), ["injection"]);
	assert.deepEqual(familiesFromCategory("SQL injection"), [], "a type keyword matched, so no family");

	// A recorded type decides on its own.
	assert.deepEqual(resolveType("idor", "CWE-639"), { type: "idor", source: "both" });
	assert.deepEqual(resolveType("broken-access-control", "CWE-306"), { type: "broken-access-control", source: "category" });
	assert.deepEqual(resolveType("session-management", "CWE-347"), { type: "session-management", source: "category" });
	// "other" yields to a mapped CWE, or to the family a broad CWE names.
	assert.deepEqual(resolveType("other", "CWE-89"), { type: "database-injection", source: "cwe" });
	assert.deepEqual(resolveType("misc", null), { type: "other", source: "category" });
	assert.deepEqual(resolveType("other", "CWE-506"), { type: undefined, candidates: ["vulnerable-dependency", "untrusted-code-loading"], reason: "family" });
	// An earlier type (now a family) with a CWE the family accepts: the CWE's type.
	assert.deepEqual(resolveType("access-control", "CWE-639"), { type: "idor", source: "both" });
	assert.deepEqual(resolveType("authentication", "CWE-798"), { type: "exposed-credentials", source: "both" }, "hard-coded passwords were counted as authentication");
	assert.deepEqual(resolveType("cryptography", "CWE-321"), { type: "exposed-credentials", source: "both" }, "hard-coded keys were counted as cryptography");
	assert.deepEqual(resolveType("session", null), { type: "session-management", source: "category" }, "a family of one type");
	assert.deepEqual(resolveType("access-control", null), { type: undefined, candidates: ["broken-access-control", "idor", "privilege-escalation", "insecure-ipc"], reason: "family" });
	assert.deepEqual(resolveType("authentication", "CWE-347"), { type: undefined, candidates: ["weak-cryptography", "authentication-bypass", "weak-authentication"], reason: "conflict" });
	// Free-form categories.
	assert.deepEqual(resolveType("crypto", null), { type: "weak-cryptography", source: "category" });
	assert.deepEqual(resolveType("password-hashing", "CWE-916"), { type: "weak-cryptography", source: "both" });
	assert.deepEqual(resolveType("password-hashing", "CWE-89"), { type: undefined, candidates: ["database-injection", "weak-cryptography"], reason: "conflict" });
	assert.deepEqual(resolveType("authorization", "CWE-639"), { type: "idor", source: "both" }, "a general type and a more specific CWE of its family");
	assert.deepEqual(resolveType("authorization-bypass", "CWE-306"), { type: undefined, candidates: ["authentication-bypass", "broken-access-control"], reason: "conflict" });
	assert.deepEqual(resolveType("default-credentials", null), { type: undefined, candidates: ["weak-authentication", "security-misconfiguration"], reason: "conflict" });
	assert.deepEqual(resolveType("broken-auth", "CWE-307"), { type: "weak-authentication", source: "both" });
	assert.deepEqual(resolveType("broken-auth", null), { type: undefined, candidates: ["authentication-bypass", "weak-authentication"], reason: "family" });
	assert.deepEqual(resolveType("injection-flaw", "CWE-20"), { type: undefined, candidates: typesOfFamily("injection"), reason: "family" });
	assert.deepEqual(resolveType("weird-stuff", "CWE-89"), { type: "database-injection", source: "cwe" });
	const unmapped = resolveType("weird-stuff", "CWE-99999");
	assert.equal(unmapped.type, undefined);
	assert.equal((unmapped as { reason: string }).reason, "unmapped");
	// Shown when nothing decides: the CWE's type, the family's general type, or other.
	assert.equal(fallbackType(resolveType("authorization-bypass", "CWE-306")), "authentication-bypass");
	assert.equal(fallbackType(resolveType("access-control", null)), "broken-access-control");
	assert.equal(fallbackType(resolveType("injection", null)), "other", "injection has no general type");
	assert.equal(fallbackType(unmapped), "other");

	const t = tempDb();
	try {
		const { intentId } = activeRun(t.db, t.dir);
		const base = { title: "t", severity: "high", description: "d", impact: "i", evidence: "e", verification: { status: "confirmed", method: "source_review", summary: "s" }, remediation: "r" } as const;
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "broken-auth" } as never), /category must be one of the types below[\s\S]*name the defect the fix would change/);
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "access-control" } as never), /category access-control is a family of types, not a type; choose one of: broken-access-control, idor, privilege-escalation, insecure-ipc/);
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "weak-authentication", cwe: "missing auth" } as never), /cwe must look like "CWE-639"/);
		const ok = reportFinding(t.db, intentId, { ...base, category: "IDOR", cwe: "cwe-639" } as never);
		const attrs = getNodeDetail(t.db, ok.id).attrs;
		assert.deepEqual([attrs.category, attrs.cwe], ["idor", "CWE-639"]);
		assert.equal(ok.warnings, undefined, "a specific CWE that matches the category records without warnings");
		// The CWE must exist and be usable for mapping.
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "session-management", cwe: "CWE-99999" } as never), /CWE-99999 is not in the CWE catalog/);
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "session-management", cwe: "CWE-613" } as never), /CWE-613 \(Insufficient Session Expiration\) is deprecated.*CWE-1463 \(Insufficient Session Timeout Value\), CWE-1464/);
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "weak-cryptography", cwe: "CWE-310" } as never), /CWE-310 \(Cryptographic Issues\) is a category, not a weakness/);
		assert.throws(() => reportFinding(t.db, intentId, { ...base, category: "other", cwe: "CWE-1000" } as never), /is a view, not a weakness/);
		// Broad entries and a category that differs from the CWE's type are recorded with warnings.
		const broad = reportFinding(t.db, intentId, { ...base, category: "authentication-bypass", cwe: "CWE-287" } as never);
		assert.equal(broad.warnings?.length, 1);
		assert.match(broad.warnings![0]!, /CWE-287 \(Improper Authentication\) is a broad class entry that MITRE discourages.*CWE-1390.*CWE-306/);
		const differs = reportFinding(t.db, intentId, { ...base, category: "session-management", cwe: "CWE-347" } as never);
		assert.match(differs.warnings![0]!, /category session-management differs from weak-cryptography.*counts it as session-management/);
		const general = reportFinding(t.db, intentId, { ...base, category: "broken-access-control", cwe: "CWE-639" } as never);
		assert.match(general.warnings![0]!, /differs from idor.*a general or result type only when no specific type does/);
		const other = reportFinding(t.db, intentId, { ...base, category: "other", cwe: "CWE-787" } as never);
		assert.match(other.warnings![0]!, /counts this finding as buffer-overflow/);
	} finally {
		t.cleanup();
	}
});

test("CWE table: every mapped id exists in the catalog, is usable for mapping, and has one type", () => {
	assert.ok(cweCatalogSize() > 1000, `catalog entries: ${cweCatalogSize()}`);
	assert.equal(MAPPED_CWE_IDS.length, MAPPED_CWE_COUNT, "no id is listed twice");
	for (const id of MAPPED_CWE_IDS) {
		const e = lookupCwe(id);
		assert.ok(e, `CWE-${id} is not in the catalog`);
		assert.equal(checkCwe(`CWE-${id}`).error, undefined, `CWE-${id} (${e!.name}) cannot be recorded`);
	}
	// The 2024 and 2025 CWE Top 25 (views 1430 and 1435) are covered, including memory safety.
	const top25 = [
		[79, 787, 89, 352, 22, 125, 78, 416, 862, 434, 94, 20, 77, 287, 269, 502, 200, 863, 918, 119, 476, 798, 190, 400, 306],
		[79, 89, 352, 862, 787, 22, 416, 125, 78, 94, 120, 434, 476, 121, 502, 122, 863, 20, 284, 200, 306, 918, 77, 639, 770],
	].flat();
	for (const id of top25) assert.ok(familyFromCwe(`CWE-${id}`), `CWE-${id} has no family`);
	// Only the broad entries are left to the category or the model.
	assert.deepEqual(top25.filter((id) => !typeFromCwe(`CWE-${id}`)), [20, 20]);
	for (const t of FINDING_TYPES) assert.ok(FINDING_TYPE_HELP.includes(t), `the help names ${t}`);
});

// ── sentence and code checks ────────────────────────────────────

test("sentence checks: Korean formal endings, note style, plain endings, em dash; English periods", () => {
	assert.deepEqual(sentenceProblems("서버가 주문의 소유자를 확인하지 않습니다.", "ko", "x"), []);
	assert.deepEqual(sentenceProblems("`GET /orders/{id}`는 소유자를 확인하지 않습니다. 그래서 다른 주문을 볼 수 있습니다(1번).", "ko", "x"), []);
	assert.match(sentenceProblems("소유자 확인 없음.", "ko", "x")[0]!, /note style/);
	assert.match(sentenceProblems("서버가 소유자를 확인하지 않는다.", "ko", "x")[0]!, /plain -다/);
	assert.match(sentenceProblems("서버가 소유자를 확인하지 않아요.", "ko", "x")[0]!, /-요/);
	assert.match(sentenceProblems("토큰 서명 검증 부재", "ko", "x")[0]!, /not a complete sentence/);
	assert.ok(sentenceProblems("서버가 확인하지 않습니다 \u2014 그래서 볼 수 있습니다.", "ko", "x").some((p) => /em dash/.test(p)));
	assert.match(sentenceProblems("The server does not check the owner.", "ko", "x")[0]!, /not written in Korean/);
	assert.deepEqual(sentenceProblems("The server does not check the order owner.", "en", "x"), []);
	assert.match(sentenceProblems("Missing ownership check", "en", "x")[0]!, /period/);
});

test("code blocks must come from the records verbatim; only whitespace may differ", () => {
	const records = "Ran: curl -s -H 'Authorization: Bearer t-bob' http://127.0.0.1:8080/orders/1\nResponse: 200 {\"id\":1,\"owner\":1}";
	assert.deepEqual(inventedCodeLines("curl -s -H 'Authorization: Bearer t-bob' http://127.0.0.1:8080/orders/1", records), []);
	assert.equal(inventedCodeLines("curl -s -H 'Authorization: Bearer <token>' http://127.0.0.1:8080/orders/1", records).length, 1, "values are not replaced by placeholders");
	assert.deepEqual(inventedCodeLines("curl  -s -H 'Authorization: Bearer t-bob'   http://127.0.0.1:8080/orders/1\n200 {\"id\":1,\"owner\":1}", records), []);
	assert.deepEqual(inventedCodeLines("curl -s -X DELETE http://127.0.0.1:8080/orders/1", records), ["curl -s -X DELETE http://127.0.0.1:8080/orders/1"]);
});

// ── fixture: two completed runs, one aborted, legacy categories ──

function fixture(db: Db, dir: string, request1 = "Review the order API", request2 = "주문 API를 다시 점검해 주세요") {
	const finding = (intentId: number, f: Record<string, unknown>) =>
		reportFinding(db, intentId, {
			severity: "high",
			category: "idor",
			description: "GET /orders/:id returns any order without comparing its owner to the caller.",
			impact: "Any logged-in user can read other users' orders.",
			evidence: "curl -s -H 'Authorization: Bearer t-bob' http://127.0.0.1:8080/orders/1 returned 200 {\"id\":1,\"owner\":1}",
			verification: { status: "confirmed", method: "behavioral_observation", summary: "bob read alice's order 1" },
			remediation: "Compare order.owner with the caller before returning it.",
			...f,
		} as never).id;
	// Run 1 (completed): IDOR, token forgery, and a legacy free-form category.
	const r1 = activeRun(db, dir);
	recordFacts(db, r1.intentId, [{ title: "bob can read order 1", evidence: "curl -s -H 'Authorization: Bearer t-bob' http://127.0.0.1:8080/orders/1 -> 200", confidence: "observed" }]);
	const idor1 = finding(r1.intentId, { title: "IDOR on GET /orders/:id", cwe: "CWE-639" });
	const forge = finding(r1.intentId, {
		title: "Forgeable session tokens",
		severity: "critical",
		category: "session-management",
		cwe: "CWE-347",
		description: "Tokens are base64(id:timestamp) without a signature (src/auth.js:10).",
		impact: "Anyone can act as any user.",
		evidence: "src/auth.js:10 const token = Buffer.from(`${user.id}:${Date.now()}`).toString(\"base64\");",
		verification: { status: "likely", method: "source_review", summary: "traced issuance and validation" },
		remediation: "Sign tokens with an HMAC and check it.",
	});
	const legacy = finding(r1.intentId, { title: "Login has no attempt limit", severity: "low", category: "weak-authentication", cwe: "CWE-307", verification: { status: "likely", method: "source_review", summary: "s" } });
	db.prepare("UPDATE finding_attrs SET category = 'brute-force-protection' WHERE node_id = ?").run(legacy);
	const conflict = finding(r1.intentId, { title: "auth:true routes skip token checks", category: "broken-access-control", cwe: "CWE-306", severity: "high", verification: { status: "likely", method: "source_review", summary: "s" } });
	// An older free-form category that maps to broken-access-control while CWE-306 maps to authentication-bypass.
	db.prepare("UPDATE finding_attrs SET category = 'authorization-bypass' WHERE node_id = ?").run(conflict);
	const dup = finding(r1.intentId, { title: "IDOR again", cwe: "CWE-639" });
	setFindingState(db, r1.run.id, dup, { state: "duplicate", duplicate_of: idor1, reason: "same" });
	completeIntent(db, r1.intentId, { outcome: "done", summary: "s" });
	db.prepare("UPDATE runs SET request = ? WHERE id = ?").run(request1, r1.run.id);
	setRunStatus(db, r1.run.id, "completed", "system", "done");
	// Run 2 (aborted): left out.
	const r2 = activeRun(db, dir);
	finding(r2.intentId, { title: "Aborted-run finding" });
	setRunStatus(db, r2.run.id, "aborted", "user", "stop");
	// Run 3 (completed, later): restates the IDOR; a dismissed finding; an unmapped legacy category.
	const r3 = activeRun(db, dir);
	const idor3 = finding(r3.intentId, { title: "주문 조회 IDOR", cwe: "CWE-639", severity: "medium" });
	const unmapped = finding(r3.intentId, { title: "Odd behavior", severity: "info", category: "other", verification: { status: "likely", method: "configuration_review", summary: "s" } });
	db.prepare("UPDATE finding_attrs SET category = 'weird-stuff', cwe = NULL WHERE node_id = ?").run(unmapped);
	const rejected = finding(r3.intentId, { title: "Token forgery (not reproducible)", severity: "critical", category: "session-management" });
	setFindingState(db, r3.run.id, rejected, { state: "dismissed", reason: "tokens are signed in the deployed build" });
	completeIntent(db, r3.intentId, { outcome: "done", summary: "s" });
	db.prepare("UPDATE runs SET request = ? WHERE id = ?").run(request2, r3.run.id);
	setRunStatus(db, r3.run.id, "completed", "system", "done");
	return { runs: [r1.run.id, r2.run.id, r3.run.id], idor1, forge, legacy, conflict, idor3, unmapped, rejected };
}

test("collectReport: completed runs only, language from the latest completed request, exclusions counted", () => {
	const t = tempDb();
	try {
		const f = fixture(t.db, t.dir);
		const input = collectReport(t.db)!;
		assert.deepEqual(input.runs.map((r) => r.id), [f.runs[0], f.runs[2]]);
		assert.deepEqual(input.abortedRuns, [f.runs[1]]);
		assert.equal(input.language, "ko");
		assert.deepEqual(input.findings.map((x) => x.id).sort((a, b) => a - b), [f.idor1, f.forge, f.legacy, f.conflict, f.idor3, f.unmapped].sort((a, b) => a - b));
		assert.equal(input.duplicateCount, 1);
		assert.deepEqual(input.dismissed.map((d) => [d.id, d.reason]), [[f.rejected, "tokens are signed in the deployed build"]]);
		const byId = new Map(input.findings.map((x) => [x.id, x]));
		assert.deepEqual(byId.get(f.legacy)!.type, { type: "weak-authentication", source: "both" }, "legacy category mapped by keyword, agrees with CWE-307");
		assert.equal(byId.get(f.conflict)!.type.type, undefined);
		assert.equal((byId.get(f.unmapped)!.type as { reason: string }).reason, "unmapped");
		assert.ok(byId.get(f.idor1)!.facts.some((x) => x.title === "bob can read order 1"));
		assert.equal(detectLanguage("Review the API"), "en");
	} finally {
		t.cleanup();
	}
});

// ── consolidation with a scripted model ─────────────────────────

type Script = { grouping: unknown[]; writing: unknown[]; summary: unknown[] };

function scripted(script: Script) {
	const calls: Array<{ kind: string; system: string; user: string }> = [];
	const complete = async (system: string, user: string) => {
		const task = user.split("Task:").pop()!;
		const kind = task.startsWith(" group") ? "grouping" : task.startsWith(" write one report entry") ? "writing" : "summary";
		calls.push({ kind, system, user });
		const next = (script as Record<string, unknown[]>)[kind]!.shift();
		if (next instanceof Error) throw next;
		return typeof next === "string" ? next : JSON.stringify(next);
	};
	return { complete, calls };
}

const KO_ENTRY = (group: number, extra: Record<string, unknown> = {}) => ({
	group,
	title: "다른 사용자의 주문을 조회할 수 있습니다",
	problem: ["주문 조회 API가 요청한 사용자가 그 주문의 소유자인지 확인하지 않습니다."],
	impact: ["로그인한 사용자는 주문 번호만 바꿔서 다른 사용자의 주문 내용을 볼 수 있습니다."],
	evidence: ["bob의 토큰으로 alice의 주문 1번을 요청했을 때 200 응답과 주문 내용이 돌아왔습니다."],
	remediation: ["주문을 반환하기 전에 주문의 소유자와 요청한 사용자가 같은지 확인해야 합니다."],
	steps_kind: "reproduction",
	steps: [
		{ text: "bob의 토큰으로 alice의 주문인 1번을 요청합니다. 서버가 소유자를 확인한다면 403이나 404가 돌아와야 합니다.", code: "curl -s -H 'Authorization: Bearer t-bob' http://127.0.0.1:8080/orders/1", lang: "bash" },
		{ text: "실제로는 200 응답과 함께 alice의 주문 내용이 돌아왔습니다.", code: "200 {\"id\":1,\"owner\":1}" },
	],
	...extra,
});

test("consolidate: merges duplicates, types conflicts by model choice, retries invalid replies, falls back per entry, renders statistics", async () => {
	const t = tempDb();
	try {
		const f = fixture(t.db, t.dir);
		const input = collectReport(t.db)!;
		const groups = [
			{ finding_ids: [f.idor1, f.idor3], reason: "두 finding 모두 `GET /orders/{id}`의 소유자 확인 누락을 가리킵니다." },
			// session-management with CWE-347 (weak-cryptography): the recorded type decides; the model's type is ignored.
			{ finding_ids: [f.forge], contradicted_by: [f.rejected], type: "weak-cryptography" },
			{ finding_ids: [f.legacy] },
			{ finding_ids: [f.conflict], type: "authentication-bypass" },
			{ finding_ids: [f.unmapped], type: "security-misconfiguration" },
		];
		// Report order: forge (critical), IDOR (high, confirmed), conflict (high, likely), legacy (low), unmapped (info).
		const valid = (n: number, title: string) =>
			KO_ENTRY(n, { title, steps_kind: "identification", steps: [{ text: "소스에서 토큰을 만드는 코드를 확인합니다.", code: "const token = Buffer.from(`${user.id}:${Date.now()}`).toString(\"base64\");" }, { text: "이 토큰에는 서명이 없으므로 누구나 같은 값을 만들 수 있습니다." }] });
		const { complete, calls } = scripted({
			grouping: [
				// First reply forgets a finding and leaves a conflict untyped: retried.
				{ groups: groups.slice(0, 3).concat([{ finding_ids: [f.conflict] }]) },
				{ groups },
			],
			writing: [
				{
					entries: [
						valid(1, "세션 토큰을 위조할 수 있습니다"),
						KO_ENTRY(2, { steps: [{ text: "주문을 삭제합니다.", code: "curl -s -X DELETE http://127.0.0.1:8080/orders/1" }, { text: "삭제되었습니다." }] }),
						KO_ENTRY(3, { title: "인증 확인 없이 라우트에 접근합니다.", problem: ["토큰 검증 없음."], impact: [] }),
						KO_ENTRY(4, { title: "로그인 시도 횟수를 제한하지 않습니다", steps_kind: "identification", steps: [{ text: "로그인 처리 코드를 확인합니다." }, { text: "실패 횟수를 세는 코드가 없습니다." }] }),
						KO_ENTRY(5, { title: "설정이 예상과 다르게 동작합니다.", steps_kind: "identification", steps: [{ text: "설정 파일을 확인합니다." }, { text: "기록된 동작과 설정이 다릅니다." }] }),
					],
				},
				// Retry (only the groups with problems): fixes entry 2; entry 3 still lacks impact (structure) and
				// falls back to the recorded text; entry 5 still ends its title with a period (style) and is kept.
				{
					entries: [
						KO_ENTRY(2),
						KO_ENTRY(3, { title: "인증 확인 없이 라우트에 접근합니다.", problem: ["토큰 검증 없음."], impact: [] }),
						KO_ENTRY(5, { title: "설정이 예상과 다르게 동작합니다.", steps_kind: "identification", steps: [{ text: "설정 파일을 확인합니다." }, { text: "기록된 동작과 설정이 다릅니다." }] }),
					],
				},
			],
			summary: [{ summary: ["주문 서비스의 인증과 접근 통제를 점검했습니다.", "가장 심각한 문제는 세션 토큰을 위조할 수 있다는 점입니다(1번)."], priorities: ["1번을 가장 먼저 고쳐야 합니다."] }],
		});
		const result = await consolidate(input, complete);
		assert.deepEqual(result.notes.filter((n) => n.startsWith("grouping")), []);
		assert.equal(calls.length, 5, "grouping twice, writing twice, summary once");
		assert.match(calls[0]!.system, /## Writing Korean/);
		assert.match(calls[0]!.system, /사본의 문구는 작업의 상황을/, "the Korean guideline examples reach the model");
		assert.match(calls[1]!.user, /finding \d+ is in no group/);
		assert.match(calls[1]!.user, /needs "type", one of: authentication-bypass, broken-access-control/);
		assert.match(calls[0]!.user, /"type_definitions": \{[^}]*"authentication-bypass": "a request passes without proving identity/, "the candidates are defined for the model");
		assert.match(calls[3]!.user, /code has lines that are not in the records/);
		assert.match(calls[3]!.user, /title must not end with a period/);
		assert.match(calls[3]!.user, /problem\[0\] ends in note style/);
		assert.match(calls[3]!.user, /impact must be a list/);
		assert.doesNotMatch(calls[3]!.user.split("<input>").pop()!, /"group": 1,|"group": 4,/, "the retry asks only for the groups with problems");

		const e = result.entries;
		assert.deepEqual(e.map((x) => x.findings.map((y) => y.id)), [[f.forge], [f.idor1, f.idor3], [f.conflict], [f.legacy], [f.unmapped]]);
		assert.deepEqual(e.map((x) => x.severity), ["critical", "high", "high", "low", "info"]);
		assert.deepEqual(e.map((x) => x.group.type), ["session-management", "idor", "authentication-bypass", "weak-authentication", "security-misconfiguration"]);
		assert.deepEqual(e.map((x) => x.group.typeSource), ["records", "records", "model", "records", "model"]);
		assert.equal(e[1]!.verified, true);
		assert.deepEqual(e.map((x) => x.fallback), [false, false, true, false, false]);
		assert.equal(e[2]!.title, "auth:true routes skip token checks");
		assert.match(e[2]!.fallbackReason!, /impact must be a list/);
		assert.equal(e[4]!.title, "설정이 예상과 다르게 동작합니다.");
		assert.ok(e[4]!.styleIssues.some((x) => /must not end with a period/.test(x)));
		assert.deepEqual(e.slice(0, 4).map((x) => x.styleIssues.length), [0, 0, 0, 0]);
		assert.equal(result.summaryFallback, false);

		const md = renderConsolidatedReport(input, result, { cwd: "/work/order-service", version: "0.1.0", now: new Date("2026-11-19T07:40:00Z"), model: "test/model", thinking: "medium" });
		assert.ok(md.startsWith(REPORT_MARKER));
		assert.match(md, /- \*\*발견 사항:\*\* 5건 \(심각 1 · 높음 2 · 낮음 1 · 정보 1\)\. 기록된 finding 6건 가운데 같은 약점을 가리키는 1건을 합쳤습니다\./);
		assert.match(md, /\| 심각 \| 1 \| ████░{16} 20% \|/);
		assert.match(md, /\| 높음 \| 2 \| ████████░{12} 40% \|/);
		assert.match(md, /\| 중간 \| 0 \|  \|/);
		// Families with subtotals, then their types; a family of one type is one row.
		assert.ok(
			md.includes(
				[
					"| **인증** | 2 |  | 1 |  | 1 |  | CWE-306, CWE-307 |",
					"| └ 인증 우회 | 1 |  | 1 |  |  |  | CWE-306 |",
					"| └ 취약한 인증 | 1 |  |  |  | 1 |  | CWE-307 |",
					"| **세션 관리** | 1 | 1 |  |  |  |  | CWE-347 |",
					"| **접근 통제** | 1 |  | 1 |  |  |  | CWE-639 |",
					"| └ IDOR | 1 |  | 1 |  |  |  | CWE-639 |",
					"| **설정** | 1 |  |  |  |  | 1 |  |",
				].join("\n"),
			),
			md.split("**유형**")[1]?.slice(0, 900),
		);
		assert.match(md, /\| 확인됨\(동작 관찰\) \| 1 \|/);
		assert.match(md, /\| 가능성 높음\(소스 검토\) \| 3 \|/);
		assert.match(md, /### 2\. 다른 사용자의 주문을 조회할 수 있습니다/);
		// Each kind of content is its own section with plain bullets; no labels inside bullets.
		assert.doesNotMatch(md, /^- \*\*(문제|영향|근거|조치):\*\*/m);
		assert.match(md, /### 2\. .*\n\n\*\*심각도:\*\* 높음[^\n]*\n\n\*\*문제\*\*\n\n- 주문 조회 API가 요청한 사용자가 그 주문의 소유자인지 확인하지 않습니다\.\n\n\*\*영향\*\*\n\n- 로그인한 사용자는[^\n]*\n\n\*\*근거\*\*\n\n- bob의 토큰으로[^\n]*\n\n\*\*재현 절차\*\*/);
		assert.match(md, /```\n\n\*\*조치\*\*\n\n- 주문을 반환하기 전에/);
		assert.match(md, /\*\*재현 절차\*\*\n\n- bob의 토큰으로 alice의 주문인 1번을 요청합니다\. .*\n\n  ```bash\n  curl -s -H 'Authorization: Bearer t-bob' http:\/\/127\.0\.0\.1:8080\/orders\/1\n  ```/);
		assert.match(md, /\*\*확인 방법\*\*/);
		assert.match(md, /출처 finding의 심각도가 서로 다릅니다\(run #1 finding #1 높음, run #3 finding #1 중간\)/);
		assert.match(md, /이후 점검에서 같은 내용이 기각된 기록이 있습니다: run #\d+ finding #\d+ \(tokens are signed in the deployed build\)/);
		assert.match(md, /자동 정리에 실패해, 점검 중에 기록된 원문을 그대로 실었습니다/);
		assert.match(md, /중지된 점검\(run #\d+\)의 결과는 이 보고서에 포함하지 않았습니다/);
		assert.match(md, /## 부록 A\. 병합 내역/);
		assert.match(md, /제외한 finding: 점검 중에 중복으로 처리된 1건, 기각된 1건입니다/);
		assert.match(md, /유형은 3개 항목을 기록된 분류와 CWE로 정했고, 2개 항목은 모델이 골랐으며, 0개 항목은/);
		assert.match(md, /원문으로 표시한 항목: 3\./);
		assert.match(md, /그대로 실었습니다\. 실패 사유: entry for group 3\.impact must be a list/);
		assert.match(md, /문체 검사를 통과하지 못한 문장을 그대로 실은 항목: 5\./);
		assert.match(md, /자동 정리 중에 발생한 문제는 다음과 같습니다[^\n]*\n  - entry 3: /);
		assert.match(md, /사용한 모델은 test\/model \(thinking medium\)이며/);
		assert.doesNotMatch(md, /\u2014/);
	} finally {
		t.cleanup();
	}
});

test("consolidate without a usable model: every finding is its own entry with the recorded text; English when the latest request is English", async () => {
	const t = tempDb();
	try {
		fixture(t.db, t.dir, "주문 API를 점검해 주세요", "Review the order API again");
		const input = collectReport(t.db)!;
		assert.equal(input.language, "en");
		const failing = async () => {
			throw new Error("rate limited");
		};
		for (const complete of [undefined, failing]) {
			const result = await consolidate(input, complete);
			assert.equal(result.entries.length, 6);
			assert.ok(result.entries.every((e) => e.fallback));
			assert.equal(result.groupingFallback, true);
			const conflict = result.entries.find((e) => e.cwes.includes("CWE-306"))!;
			assert.equal(conflict.group.type, "authentication-bypass", "an undecided conflict takes the CWE's candidate");
			const md = renderConsolidatedReport(input, result, { cwd: "/w", version: "0.1.0", ...(complete ? { model: "m/x" } : {}) });
			assert.match(md, /# Security Review Report/);
			assert.match(md, /\| Critical \| 1 \|/);
			if (complete) {
				assert.match(md, /Grouping duplicates failed/);
				assert.ok(result.notes.some((n) => /rate limited/.test(n)));
			} else assert.match(md, /No model was available/);
		}
	} finally {
		t.cleanup();
	}
});

test("/security-review report writes ./security-review.md and asks before replacing a file it did not write", async () => {
	const { FakePi, fakeCtx } = await import("./support/fake-pi.ts");
	const { SecurityReviewController } = await import("../src/orchestrator/controller.ts");
	const t = tempDir();
	try {
		const db = openDb(join(t.dir, ".pi-security", "security.db"));
		fixture(db, t.dir);
		db.close();
		const pi = new FakePi();
		const controller = new SecurityReviewController(pi as any, {});
		controller.install();
		const { ctx, notes } = fakeCtx(t.dir);
		await pi.fire("session_start", {}, ctx);
		ctx.model = undefined;
		const run = (args: string) => pi.commands.get("security-review").handler(args, ctx);
		const target = join(ctx.cwd, "security-review.md");
		writeFileSync(target, "# my own notes\n");
		let asked = 0;
		ctx.ui.confirm = async () => {
			asked++;
			return false;
		};
		await run("report");
		assert.equal(asked, 1);
		assert.equal(readFileSync(target, "utf8"), "# my own notes\n", "declined: the file is kept");
		ctx.ui.confirm = async () => {
			asked++;
			return true;
		};
		await run("report");
		assert.ok(readFileSync(target, "utf8").startsWith(REPORT_MARKER));
		await run("report");
		assert.equal(asked, 2, "a file pi-security wrote is replaced without asking");
		assert.ok(notes.some((n) => /wrote .*security-review\.md \(6 entries from 6 findings, Korean/.test(n)), notes.join("\n"));
		assert.ok(existsSync(target));
		await pi.fire("session_shutdown", {}, ctx);
	} finally {
		t.cleanup();
	}
});

test("reportThinking: clamped to what the model supports, like pi does for sessions", async () => {
	const { clampReportThinking, supportedThinkingLevels } = await import("../src/report/thinking.ts");
	const sonnet = { reasoning: true, thinkingLevelMap: { off: null, minimal: null, low: "low", medium: "medium", high: "high", xhigh: "xhigh", max: "max" } };
	const haiku = { reasoning: true, thinkingLevelMap: { minimal: null, low: "low", medium: "medium", high: "high" } };
	assert.deepEqual(supportedThinkingLevels(sonnet), ["low", "medium", "high", "xhigh", "max"]);
	assert.equal(clampReportThinking(sonnet, "off"), "low", "a model that cannot turn thinking off gets the lowest level");
	assert.equal(clampReportThinking(sonnet, "medium"), "medium");
	assert.equal(clampReportThinking(haiku, "off"), "off");
	assert.equal(clampReportThinking(haiku, "xhigh"), "high");
	assert.equal(clampReportThinking({ reasoning: false }, "high"), "off");
	const { loadConfig } = await import("../src/config.ts");
	const t = tempDir();
	try {
		writeFileSync(join(t.dir, "pi-security.json"), JSON.stringify({ reportThinking: "low" }));
		assert.equal(loadConfig(t.dir, undefined).config.reportThinking, "low");
		writeFileSync(join(t.dir, "pi-security.json"), JSON.stringify({ reportThinking: "extreme" }));
		const bad = loadConfig(t.dir, undefined);
		assert.equal(bad.config.reportThinking, "medium");
		assert.match(bad.warnings.join("\n"), /reportThinking must be one of off, minimal, low, medium, high, xhigh, max/);
	} finally {
		t.cleanup();
	}
});
