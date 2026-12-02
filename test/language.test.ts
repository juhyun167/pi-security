// The language of a run's records and reports (docs/DESIGN.md §25).
import assert from "node:assert/strict";
import { test } from "node:test";
import { acceptTranslation, flattenLabels, inflateLabels, translationProblem } from "../src/core/labels.ts";
import { baseLanguage, detectLanguageName, languageIssues, languageName, notInLanguage } from "../src/core/language.ts";
import { renderReport } from "../src/core/report.ts";
import { completeIntent, createRun, defineRun, getRunLanguage, reportFinding, setPendingConfirmation, setRunStatus } from "../src/core/store.ts";
import { invokeTool, MAX_LANGUAGE_REFUSALS, PLANNER_TOOLS, type ToolContext, WORKER_TOOLS } from "../src/mcp/tools.ts";
import { frontPrompt, KOREAN_RECORD_STYLE, outputLanguageDirective, plannerPrompt, workerPrompt, workerTask } from "../src/prompts.ts";
import { collectReport } from "../src/report/collect.ts";
import { consolidate, sentenceProblems } from "../src/report/consolidate.ts";
import { builtInLabels, englishLabels, ensureLabels, labelPack } from "../src/report/label-pack.ts";
import { reportSystemPrompt } from "../src/report/prompts.ts";
import { renderConsolidatedReport } from "../src/report/render.ts";
import { activeRun, approvePolicy, tempDb } from "./helpers.ts";

const wtool = (name: string) => WORKER_TOOLS.find((x) => x.name === name)!;
const ptool = (name: string) => PLANNER_TOOLS.find((x) => x.name === name)!;

test("language names, detection from the request, and which built-in set applies", () => {
	assert.equal(languageName("ko"), "Korean");
	assert.equal(languageName("EN"), "English");
	assert.equal(languageName("japanese"), "Japanese");
	assert.equal(languageName("Brazilian Portuguese"), "Brazilian Portuguese");
	for (const bad of ["", "x", "한국어", "auto; rm -rf", 3, undefined, "a".repeat(60)]) assert.equal(languageName(bad), undefined, String(bad));
	assert.equal(detectLanguageName("CTF 문제로 보안 점검을 연습하려고 합니다. http://localhost:8585"), "Korean");
	assert.equal(detectLanguageName("このサービスの認証を点検してください"), "Japanese");
	assert.equal(detectLanguageName("请检查此服务的访问控制"), "Chinese");
	assert.equal(detectLanguageName("Проверьте контроль доступа"), "Russian");
	assert.equal(detectLanguageName("Vérifiez le contrôle d'accès de ce service"), "English", "Latin-script languages cannot be told apart by their letters");
	assert.equal(baseLanguage("Korean"), "ko");
	assert.equal(baseLanguage("ko"), "ko");
	for (const other of ["English", "Japanese", "French", undefined]) assert.equal(baseLanguage(other), "en");
});

test("text is judged against the run's language where the script tells; code and short text are not judged", () => {
	assert.match(notInLanguage("The filter compares the raw URI without decoding it.", "Korean")!, /is not written in Korean/);
	assert.equal(notInLanguage("필터가 원본 URI를 디코딩하지 않고 비교합니다.", "Korean"), undefined);
	assert.equal(notInLanguage("`GET /api/user/mypage` 요청이 200을 돌려줍니다.", "Korean"), undefined);
	assert.equal(notInLanguage("LogFilter", "Korean"), undefined, "a name alone is not judged");
	assert.equal(notInLanguage("```\ncurl --path-as-is http://localhost:8080/user/mypage\n```", "Korean"), undefined);
	assert.match(notInLanguage("필터가 원본 URI를 비교합니다.", "English")!, /contains Korean/);
	assert.match(notInLanguage("필터가 원본 URI를 비교합니다.", "French")!, /write it in French/);
	assert.equal(notInLanguage("Le filtre compare l'URI brute sans la décoder.", "French"), undefined);
	assert.equal(notInLanguage("The filter compares the raw URI.", "French"), undefined, "English in a French run cannot be detected");
	assert.equal(notInLanguage("フィルターは生のURIをデコードせずに比較します。", "Japanese"), undefined);
	assert.match(notInLanguage("The filter compares the raw URI without decoding it.", "Japanese")!, /is not written in Japanese/);
	assert.match(notInLanguage("The filter compares the raw URI without decoding it.", "Russian")!, /is not written in Russian/);

	// Kana and Chinese characters are refused except in the languages written with them.
	assert.match(languageIssues("サーバー가 확인하지 않습니다.", "Korean", "title")[0]!, /contains Japanese kana/);
	assert.match(languageIssues("서버가 確認하지 않습니다.", "ko", "title")[0]!, /contains Chinese characters/);
	assert.deepEqual(languageIssues("サーバーは所有者を確認しません。", "Japanese", "title", { required: true }), []);
	assert.deepEqual(languageIssues("服务器不检查所有者。", "Chinese", "title", { required: true }), []);
	assert.match(languageIssues("サーバーは確認しません。", "Chinese", "title")[0]!, /contains Japanese kana/);
	// Being in the language at all is asked for only with `required`.
	assert.deepEqual(languageIssues("The server does not check the owner.", "Korean", "title"), []);
	assert.match(languageIssues("The server does not check the owner.", "Korean", "title", { required: true })[0]!, /title is not written in Korean/);
});

test("a run gets its language at the start; define_run names it unless the setting fixed it", () => {
	const t = tempDb();
	try {
		const run = createRun(t.db, { request: "Vérifiez le contrôle d'accès", sessionId: "s", language: { name: "English", fixed: false } });
		assert.deepEqual(getRunLanguage(t.db, run.id), { name: "English", fixed: false });
		setPendingConfirmation(t.db, run.id, { tool_call_id: "x", questions: [], answers: "ok", at: new Date().toISOString() });
		approvePolicy(t.db, run.id);
		const scope = { targets: [{ kind: "web_app", locator: "http://localhost:8080" }], modes: ["behavioral_test"] };
		const goals = [{ text: "g", success_criteria: "c" }];
		assert.throws(() => defineRun(t.db, run.id, { scope, goals, language: "프랑스어" } as never), /language must be the English name of a language/);
		const defined = defineRun(t.db, run.id, { scope, goals, language: "french" } as never);
		assert.equal(defined.language, "French");
		assert.deepEqual(getRunLanguage(t.db, run.id), { name: "French", fixed: false });
		setRunStatus(t.db, run.id, "aborted", "user", "x");

		const fixed = createRun(t.db, { request: "Review it", sessionId: "s", language: { name: "Korean", fixed: true } });
		setPendingConfirmation(t.db, fixed.id, { tool_call_id: "x", questions: [], answers: "ok", at: new Date().toISOString() });
		approvePolicy(t.db, fixed.id);
		assert.equal(defineRun(t.db, fixed.id, { scope, goals, language: "English" } as never).language, "Korean");
		// The planner's tool takes the language.
		const ctx: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const again = invokeTool(ptool("define_run"), ctx, { scope, goals, language: "Japanese" });
		assert.equal(again.isError, false, again.text);
		assert.equal(getRunLanguage(t.db, fixed.id)!.name, "Korean");
		// Runs recorded before languages were stored have none.
		assert.equal(getRunLanguage(t.db, 999), undefined);
	} finally {
		t.cleanup();
	}
});

test("records in the wrong language are refused, then accepted and marked; runs without a language are not checked", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const ctx: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId };
		const english = { title: "Org handler lacks tenant check", evidence: "src/org.ts:42", confidence: "observed", detail: "The handler lists members of any organization." };
		// No language stored for this run: recorded as before.
		assert.equal(invokeTool(wtool("record_facts"), ctx, { facts: [english] }).isError, false);

		t.db.prepare("INSERT INTO meta(key, value) VALUES (?, ?)").run(`run_language:${run.id}`, JSON.stringify({ name: "Korean", fixed: false }));
		const refused = invokeTool(wtool("record_facts"), ctx, { facts: [english] });
		assert.equal(refused.isError, true);
		assert.match(refused.text, /write human-readable fields in Korean only \(refusal 1 of 3/);
		assert.match(refused.text, /facts\[0\]\.title is not written in Korean/);
		assert.match(refused.text, /facts\[0\]\.detail is not written in Korean/);
		assert.doesNotMatch(refused.text, /evidence/, "evidence may be commands and paths only");
		// Korean text with code and an English evidence line is recorded.
		const ok = invokeTool(wtool("record_facts"), ctx, { facts: [{ ...english, title: "org 핸들러에 tenant 검사가 없습니다", detail: "`GET /orgs/1/members`가 모든 조직의 구성원을 돌려줍니다." }] });
		assert.equal(ok.isError, false, ok.text);
		// A summary and leads are checked too.
		const done = invokeTool(wtool("complete_intent"), ctx, { outcome: "done", summary: "Checked every handler and found one missing tenant check.", leads: [] });
		assert.equal(done.isError, true);
		assert.match(done.text, /summary is not written in Korean/);
		// After the limit the record is accepted with the problems noted.
		const third = invokeTool(wtool("record_facts"), ctx, { facts: [english] });
		assert.equal(third.isError, true);
		assert.match(third.text, new RegExp(`refusal ${MAX_LANGUAGE_REFUSALS} of ${MAX_LANGUAGE_REFUSALS}`));
		const accepted = invokeTool(wtool("record_facts"), ctx, { facts: [english] });
		assert.equal(accepted.isError, false);
		assert.match(accepted.text, /Recorded with language problems/);

		// The planner's intents are held to the same language.
		const pctx: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const intent = { title: "Review the export endpoint for the same query pattern", objective: "Trace the tenant filter in the export handler", done_when: "the query is recorded", method: "source_review" };
		const planner = invokeTool(ptool("add_intents"), pctx, { intents: [intent] });
		assert.equal(planner.isError, true);
		assert.match(planner.text, /intents\[0\]\.title is not written in Korean/);
		assert.equal(invokeTool(ptool("add_intents"), pctx, { intents: [{ ...intent, title: "export 엔드포인트의 쿼리 검토", objective: "export 핸들러의 tenant 필터를 추적합니다", done_when: "쿼리를 기록합니다" }] }).isError, false);

		// A Japanese run takes kana and Chinese characters, which a Korean run refuses.
		t.db.prepare("UPDATE meta SET value = ? WHERE key = ?").run(JSON.stringify({ name: "Japanese", fixed: false }), `run_language:${run.id}`);
		const jctx: ToolContext = { db: t.db, role: "worker", cwd: t.dir, intentId };
		const ja = invokeTool(wtool("record_facts"), jctx, { facts: [{ title: "orgハンドラーにテナント確認がありません", evidence: "src/org.ts:42", confidence: "observed", detail: "ハンドラーはすべての組織のメンバーを返します。" }] });
		assert.equal(ja.isError, false, ja.text);
		assert.match(invokeTool(wtool("record_facts"), jctx, { facts: [english] }).text, /is not written in Japanese/);
	} finally {
		t.cleanup();
	}
});

test("prompts name the language: the front session follows the user until define_run, the planner is told it, the worker reads it in its task", () => {
	const auto = outputLanguageDirective(undefined);
	assert.match(auto, /in the language the user writes in, and pass that language's English name as language to define_run/);
	assert.match(outputLanguageDirective("Japanese"), /in Japanese, whatever language other text is in/);
	assert.match(outputLanguageDirective("English"), /in English/, "English runs are told too; before, they were told nothing");
	assert.ok(frontPrompt(undefined, "scoping").endsWith(auto));
	assert.match(frontPrompt("Korean", "attending"), /fields \(titles[^)]*\) in Korean/);
	assert.match(plannerPrompt("Korean"), /fields \(titles[^)]*\) in Korean/);
	// The worker's system prompt is the same for every run; the language comes with the task.
	assert.doesNotMatch(workerPrompt(), /Korean|English|Japanese/);
	assert.match(workerPrompt(), /in the output language your task names/);
	const task = workerTask({ runId: 1, intentId: 2, title: "t", objective: "o", method: "source_review", goals: "#1", language: "Japanese" });
	assert.match(task, /Output language: Japanese\. Write human-readable fields[^\n]* in Japanese/);
	assert.doesNotMatch(workerTask({ runId: 1, intentId: 2, title: "t", objective: "o", method: "source_review", goals: "#1" }), /Output language/);
	const ptoolText = JSON.stringify(Object.keys(ptool("define_run").input));
	assert.match(ptoolText, /"language"/);
});

test("Korean runs get the formal polite style rules in the front and planner prompts and the worker task, other runs do not", () => {
	const style = /Korean style: [\s\S]*합쇼체[\s\S]*Titles may be short noun phrases/;
	for (const lang of ["Korean", "ko"]) {
		assert.ok(outputLanguageDirective(lang).endsWith(KOREAN_RECORD_STYLE), lang);
		assert.match(plannerPrompt(lang), style);
		assert.match(frontPrompt(lang, "attending"), style);
		assert.match(frontPrompt(lang, "scoping"), style, "a fixed language applies in scoping too");
	}
	// Scoping with outputLanguage "auto": the language is not named yet, but a Korean request selects the rules.
	const scoping = frontPrompt(undefined, "scoping", { available: true }, false, "Korean");
	assert.match(scoping, /in the language the user writes in/);
	assert.match(scoping, style);
	assert.doesNotMatch(frontPrompt(undefined, "scoping", { available: true }, false, "English"), /Korean style/);
	assert.doesNotMatch(frontPrompt(undefined, "scoping"), /Korean style/);
	// A named language wins over the detected one.
	assert.doesNotMatch(frontPrompt("English", "attending", { available: true }, false, "Korean"), /Korean style/);
	for (const lang of ["English", "Japanese"]) assert.doesNotMatch(outputLanguageDirective(lang), /Korean style/, lang);
	// Workers read the rules in their task; the system prompt stays the same for every run.
	const task = workerTask({ runId: 1, intentId: 2, title: "t", objective: "o", method: "source_review", goals: "#1", language: "Korean" });
	assert.match(task, /Output language: Korean\. Write human-readable fields[^\n]* in Korean/);
	assert.match(task, style);
	assert.match(task, /\nStart by calling get_assignment\./);
	assert.doesNotMatch(workerPrompt(), /Korean style/);
	assert.doesNotMatch(KOREAN_RECORD_STYLE, /\u2014/, "no em dash");
});

test("fixed texts: flattened to templates, laid back over the table, and translations are checked one by one", () => {
	const table = {
		title: "Security review report",
		summary: "1. Summary",
		appendixB: "Appendix B. How this report was produced",
		cols: "| Run | Request |\n|---|---|",
		runs: (n: number, ids: string) => `${n} run(s) (${ids})`,
		note: "Replies are in `.pi-security/report-debug.json`.",
		severity: { critical: "Critical", high: "High" },
	};
	const flat = flattenLabels(table);
	assert.deepEqual(flat, {
		title: "Security review report",
		summary: "1. Summary",
		appendixB: "Appendix B. How this report was produced",
		cols: "| Run | Request |\n|---|---|",
		runs: "{0} run(s) ({1})",
		note: "Replies are in `.pi-security/report-debug.json`.",
		"severity.critical": "Critical",
		"severity.high": "High",
	});
	assert.equal(translationProblem(flat.runs!, "{0}回の点検（{1}）"), undefined);
	assert.match(translationProblem(flat.runs!, "{0}回の点検")!, /keep the placeholders/);
	assert.match(translationProblem(flat.summary!, "概要")!, /must start with "1\. "/);
	assert.match(translationProblem(flat.appendixB!, "付録 このレポートの作成方法")!, /must contain "B\."/);
	assert.match(translationProblem(flat.cols!, "| 点検 | 依頼 | 範囲 |\n|---|---|")!, /same table columns/);
	assert.match(translationProblem(flat.cols!, "| 点検 | 依頼 |\n|:--|--:|")!, /second line/);
	assert.match(translationProblem(flat.note!, "返答は .pi-security/report-debug.json にあります。")!, /code spans/);
	assert.match(translationProblem(flat.title!, "")!, /missing or empty/);
	assert.match(translationProblem(flat.title!, 3)!, /missing or empty/);

	const { labels, rejected } = acceptTranslation(flat, {
		title: "セキュリティ点検レポート",
		summary: "概要",
		appendixB: "付録 B. このレポートの作成方法",
		cols: "| 点検 | 依頼 |\n|---|---|",
		runs: "{0}回（{1}）",
		"severity.critical": "重大",
		extra: "ignored",
	});
	assert.deepEqual(rejected.map((r) => r.split(" ")[0]).sort(), ["note", "severity.high", "summary"]);
	const ja = inflateLabels(table, labels);
	assert.equal(ja.title, "セキュリティ点検レポート");
	assert.equal(ja.summary, "1. Summary", "a rejected text stays English");
	assert.equal(ja.runs(3, "#1, #2"), "3回（#1, #2）");
	assert.equal(ja.runs(3, ""), "3回", "a value left out does not leave empty brackets behind");
	assert.deepEqual(ja.severity, { critical: "重大", high: "High" });
	assert.equal(table.title, "Security review report", "the English table is untouched");
	// A value left out does not leave empty brackets behind.
	assert.equal(inflateLabels(table, { runs: "{0} Läufe ({1})" }).runs(2, ""), "2 Läufe");
});

/** A translator that marks every text, as a model would translate it. */
const fakeTranslator = (calls: string[]) => async (_system: string, user: string) => {
	calls.push(user);
	const source = JSON.parse(user.slice(user.indexOf("{\n"))) as Record<string, string>;
	return `Here it is:\n${JSON.stringify(Object.fromEntries(Object.entries(source).map(([k, v]) => [k, v.includes("|") ? v.replace(/^\| /, "| 訳") : /^\d+\. /.test(v) ? v.replace(/^(\d+\. )/, "$1訳") : `訳${v}`])))}`;
};

test("reports of a run in another language use translated headings, translated once and stored", async () => {
	const t = tempDb();
	try {
		assert.equal(builtInLabels("Korean"), true);
		assert.equal(builtInLabels("en"), true);
		assert.equal(builtInLabels(undefined), true);
		assert.equal(builtInLabels("Japanese"), false);
		assert.equal((await ensureLabels(t.db, "Korean", undefined)).status, "built-in");
		assert.equal(labelPack(t.db, "Japanese"), undefined, "nothing stored yet");
		assert.equal((await ensureLabels(t.db, "Japanese", undefined)).status, "failed");
		assert.equal((await ensureLabels(t.db, "Japanese", async () => "sorry, I cannot")).status, "failed");
		assert.equal(labelPack(t.db, "Japanese"), undefined, "an unusable reply is not kept");

		const calls: string[] = [];
		const first = await ensureLabels(t.db, "Japanese", fakeTranslator(calls));
		assert.equal(first.status, "translated");
		assert.deepEqual(first.rejected, []);
		assert.match(calls[0]!, /into Japanese/);
		assert.equal((await ensureLabels(t.db, "japanese", fakeTranslator(calls))).status, "stored");
		assert.equal(calls.length, 1, "one model call per language");
		assert.ok(Object.keys(englishLabels()).length > 100);
		// Texts added after the translation (new finding types) are translated in one more call; the rest is kept.
		const stored = JSON.parse((t.db.prepare("SELECT value FROM meta WHERE key LIKE '%Japanese%'").get() as { value: string }).value);
		delete stored.labels["types.idor"];
		delete stored.labels["families.access-control"];
		t.db.prepare("UPDATE meta SET value = ? WHERE key LIKE '%Japanese%'").run(JSON.stringify(stored));
		assert.equal((await ensureLabels(t.db, "Japanese", undefined)).status, "stored", "without a model the stored texts still serve");
		assert.equal((await ensureLabels(t.db, "Japanese", fakeTranslator(calls))).status, "translated");
		assert.deepEqual(Object.keys(JSON.parse(calls[1]!.slice(calls[1]!.indexOf("{\n")))).sort(), ["families.access-control", "types.idor"]);
		assert.equal((await ensureLabels(t.db, "Japanese", fakeTranslator(calls))).status, "stored");
		assert.equal(calls.length, 2);

		const { run, intentId } = activeRun(t.db, t.dir);
		t.db.prepare("INSERT INTO meta(key, value) VALUES (?, ?)").run(`run_language:${run.id}`, JSON.stringify({ name: "Japanese", fixed: false }));
		reportFinding(t.db, intentId, {
			title: "テナント確認がありません",
			severity: "high",
			category: "broken-access-control",
			description: "どの組織のメンバーも一覧できます。",
			impact: "テナント間でデータが漏れます。",
			evidence: "src/org.ts:42",
			verification: { status: "confirmed", method: "source_review", summary: "リクエストからクエリまで追跡しました。" },
			remediation: "呼び出し元の組織で絞り込みます。",
		} as never);
		completeIntent(t.db, intentId, { outcome: "done", summary: "確認しました。", leads: [] });
		setRunStatus(t.db, run.id, "completed", "system", "done");

		const pack = labelPack(t.db, "Japanese")!;
		const report = renderReport(t.db, run.id, { runDir: t.dir, labels: pack });
		assert.match(report, /## 1\. 訳Executive summary/);
		assert.match(report, /\*\*訳Remediation\*\*/);
		assert.match(report, /訳High/);
		assert.match(report, /\| 訳Broken Access Control \| -/, "the run report names the type");
		// Without the pack (translation failed) the headings are the English ones; Korean runs use the built-in set.
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /## 1\. Executive summary/);
		t.db.prepare("UPDATE meta SET value = ? WHERE key = ?").run(JSON.stringify({ name: "Korean", fixed: false }), `run_language:${run.id}`);
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /## 1\. 요약/);
		assert.match(renderReport(t.db, run.id, { runDir: t.dir }), /\| 접근 통제 결함 \| -/);
		t.db.prepare("UPDATE meta SET value = ? WHERE key = ?").run(JSON.stringify({ name: "Japanese", fixed: false }), `run_language:${run.id}`);

		// The consolidated report: the run's language by name, English sentence rules, translated headings.
		const input = collectReport(t.db)!;
		assert.equal(input.languageName, "Japanese");
		assert.equal(input.language, "en");
		input.labels = pack;
		const result = await consolidate(input, undefined);
		const md = renderConsolidatedReport(input, result, { cwd: "/work/app", version: "0.1.0", now: new Date("2026-11-20T07:40:00Z") });
		assert.match(md, /^# 訳Security Review Report$/m);
		assert.match(md, /## 2\. 訳Findings/);
		assert.match(md, /\| 訳Severity \| Count \| Share \|/);
		assert.match(md, /\*\*訳Access control\*\*/);
		assert.match(md, /└ 訳Broken Access Control/);
		assert.match(md, /訳run #\d+ finding #\d+/);
		assert.match(reportSystemPrompt("Japanese"), /Write every human-readable string in Japanese/);
		assert.doesNotMatch(reportSystemPrompt("Japanese"), /Korean written by language models/);
		assert.match(reportSystemPrompt("ko"), /Korean written by language models/);
	} finally {
		t.cleanup();
	}
});

test("report sentences are checked in the report's language", () => {
	assert.deepEqual(sentenceProblems("サーバーは所有者を確認しません。", "Japanese", "problem[0]"), []);
	assert.match(sentenceProblems("The server does not check the owner of the order.", "Japanese", "problem[0]")[0]!, /is not written in Japanese/);
	assert.match(sentenceProblems("서버가 소유자를 확인하지 않습니다.", "English", "problem[0]")[0]!, /is not written in English/);
	assert.deepEqual(sentenceProblems("Le serveur ne vérifie pas le propriétaire.", "French", "problem[0]"), []);
	assert.deepEqual(sentenceProblems("서버가 소유자를 확인하지 않습니다.", "ko", "problem[0]"), []);
	assert.match(sentenceProblems("서버가 소유자를 확인하지 않음.", "Korean", "problem[0]")[0]!, /note style/);
});
