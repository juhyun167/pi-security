// Settled work in the round message: ended intents one line each, findings with how far each is
// established, new intents compared with ended ones, and older settled work folded into digests.
import assert from "node:assert/strict";
import { test } from "node:test";
import type { Db } from "../src/core/db.ts";
import {
	activeDigests,
	checkBody,
	type DigestComplete,
	digestLines,
	expandDigest,
	fallbackBody,
	FoldScheduler,
	foldSettledWork,
	groupBlocks,
	hotSet,
	loadGraph,
	maintainFolds,
	parseDigestRef,
	settledLines,
} from "../src/core/digest.ts";
import { renderOverviewText } from "../src/core/overview.ts";
import { beginRound, dismissLead } from "../src/core/rounds.ts";
import { seqOf } from "../src/core/refs.ts";
import {
	addIntents,
	claimNextQueued,
	completeIntent,
	finalizeIntent,
	getNodeRow,
	judgeRecord,
	type LeadInput,
	queueIntents,
	recordFacts,
	reportFinding,
} from "../src/core/store.ts";
import { invokeTool, PLANNER_TOOLS, type ToolContext } from "../src/mcp/tools.ts";
import { digestSystemPrompt } from "../src/prompts.ts";
import { activeRun, tempDb } from "./helpers.ts";

const finding = (title: string, over: Record<string, unknown> = {}) => ({
	title,
	severity: "high" as const,
	category: "idor",
	description: "d",
	impact: "i",
	evidence: "e",
	verification: { status: "likely" as const, method: "source_review" as const, summary: "traced" },
	remediation: "Check the owner.",
	...over,
});

function start(db: Db, runId: number, title: string, parents: number[] = []): number {
	const { ids } = addIntents(db, runId, [{ title, objective: `Find out ${title.toLowerCase()}`, done_when: "recorded", method: "source_review", parent_ids: parents }]);
	queueIntents(db, runId, ids);
	return claimNextQueued(db, runId)!.id;
}

function end(db: Db, intentId: number, outcome: "done" | "exhausted" = "done", leads: LeadInput[] = []): void {
	completeIntent(db, intentId, { outcome, summary: `summary of ${intentId}`, leads });
	finalizeIntent(db, intentId, outcome, {}, "system", "ok");
}

/** An intent that ran, recorded facts, and ended. Returns the intent and its facts. */
function work(db: Db, runId: number, title: string, facts: string[], parents: number[] = [], outcome: "done" | "exhausted" = "done"): { intent: number; facts: number[] } {
	const intent = start(db, runId, title, parents);
	const ids = facts.length ? recordFacts(db, intent, facts.map((f) => ({ title: f, evidence: "e", confidence: "observed" as const }))).ids : [];
	end(db, intent, outcome);
	return { intent, facts: ids };
}

const rounds = (db: Db, runId: number, n: number) => {
	let last = 0;
	for (let i = 0; i < n; i++) last = beginRound(db, runId, {}).round;
	return last;
};

/** Rounds pass as they do in a run: each starts by updating which records are cold. */
const age = (db: Db, runId: number, n: number) => {
	for (let i = 0; i < n; i++) maintainFolds(db, runId, beginRound(db, runId, {}).round);
};

// ── stage 0: what the round message shows without folding ───────

test("ended intents are listed one line each with what they recorded, the newest first", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const f = recordFacts(t.db, intentId, [{ title: "Org handlers check the tenant", evidence: "e", confidence: "observed" }]).ids[0]!;
		end(t.db, intentId);
		const second = work(t.db, run.id, "Probe the export route", []);
		void second;
		const third = work(t.db, run.id, "Fuzz the search parameter", ["The search escapes quotes"], [], "exhausted");
		void third;
		const text = renderOverviewText(t.db, run.id);
		assert.match(text, /Settled work \(intents that ended, newest first; -> what each recorded\):\n {2}intent #3 \[exhausted\] Fuzz the search parameter -> fact #2\n {2}intent #2 \[done\] Probe the export route -> nothing recorded\n {2}intent #1 \[done\] Review tenant checks in org handlers -> fact #1/);
		assert.equal(seqOf(t.db, f), 1);
		// Beyond the limit the oldest are named.
		const lines = settledLines(t.db, run.id, 2);
		assert.equal(lines.length, 3);
		assert.match(lines[2]!, /\(\+1 older: #1; read them with get_node\)/);
	} finally {
		t.cleanup();
	}
	// A run with nothing ended has no such section.
	const u = tempDb();
	try {
		assert.doesNotMatch(renderOverviewText(u.db, activeRun(u.db, u.dir).run.id), /Settled work/);
	} finally {
		u.cleanup();
	}
});

test("reported findings are listed most severe first, with whether an intent checks a likely one", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const a = reportFinding(t.db, intentId, finding("Order lookup has no owner check", { severity: "critical", verification: { status: "confirmed", method: "source_review", summary: "traced to the query" } })).id;
		const b = reportFinding(t.db, intentId, finding("Export filter builds SQL from input")).id;
		const c = reportFinding(t.db, intentId, finding("Session token is not signed", { category: "session-management" })).id;
		reportFinding(t.db, intentId, finding("Verbose stack traces", { severity: "low", category: "data-leakage" }));
		end(t.db, intentId);
		const check = start(t.db, run.id, "Prove the export injection", [b]);
		const old = start(t.db, run.id, "Prove the unsigned token", [c]);
		end(t.db, old, "exhausted");
		void a;
		void check;
		const text = renderOverviewText(t.db, run.id);
		assert.match(
			text,
			/Findings \(4 reported: critical 1 · high 2 · medium 0 · low 1 · info 0; most severe first\):\n {2}finding #1 critical confirmed · Order lookup has no owner check\n {2}finding #2 high likely · intent #2 running · Export filter builds SQL from input\n {2}finding #3 high likely · intent #3 exhausted, still likely · Session token is not signed\n {2}finding #4 low likely · no intent checks it yet · Verbose stack traces/,
		);
	} finally {
		t.cleanup();
	}
	const u = tempDb();
	try {
		assert.match(renderOverviewText(u.db, activeRun(u.db, u.dir).run.id), /Findings: none reported/);
	} finally {
		u.cleanup();
	}
});

test("a new intent like one that ended is named in similar_ended", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId, "exhausted");
		const r = addIntents(t.db, run.id, [
			{ title: "Review tenant checks in org handlers", objective: "Trace tenant id checks", done_when: "d", method: "source_review" },
			{ title: "Map the billing service", objective: "List its routes", done_when: "d", method: "source_review" },
		]);
		assert.deepEqual(r.similar_ended, { "0": [intentId] });
		assert.deepEqual(r.possible_duplicates, {});
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const out = JSON.parse(
			invokeTool(PLANNER_TOOLS.find((x) => x.name === "add_intents")!, planner, { intents: [{ title: "Review tenant checks in org handlers", objective: "Trace tenant id checks", done_when: "d", method: "source_review" }] }).text,
		);
		assert.deepEqual(out.similar_ended, { "0": ["intent #1 (exhausted)"] });
		assert.match(out.note, /materially different mechanism.*stop_intent/);
	} finally {
		t.cleanup();
	}
});

// ── hot and cold ────────────────────────────────────────────────

test("what work in progress builds on, open leads, and disputed records stay hot", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		const [survey] = recordFacts(t.db, intentId, [{ title: "Routes are in routes.js", evidence: "e", confidence: "observed" }]).ids as [number];
		end(t.db, intentId);
		const settled = work(t.db, run.id, "Check the health route", ["The health route needs no login"]);
		const withLead = start(t.db, run.id, "Check the admin route");
		end(t.db, withLead, "done", [{ title: "The admin route has a debug flag", evidence: "admin.js:3" }]);
		const live = start(t.db, run.id, "Follow the survey", [survey]);
		const [fresh] = recordFacts(t.db, live, [{ title: "routes.js lists 12 routes", evidence: "e", confidence: "observed", contradicts: [settled.facts[0]!] }]).ids as [number];

		const hot = hotSet(t.db, loadGraph(t.db, run.id));
		for (const id of [live, survey, intentId, fresh, withLead, settled.facts[0]!]) assert.ok(hot.has(id), `${id} is hot`);
		assert.ok(!hot.has(settled.intent), "the intent whose fact is disputed is not hot itself");
		// The lead answered and the dispute judged: they cool down.
		dismissLead(t.db, run.id, withLead, 1, "out of scope");
		judgeRecord(t.db, run.id, settled.facts[0]!, { decision: "upheld", reason: "the health route is public by design" });
		const later = hotSet(t.db, loadGraph(t.db, run.id));
		assert.ok(!later.has(withLead) && !later.has(settled.facts[0]!));
	} finally {
		t.cleanup();
	}
});

test("records are folded only after they stayed cold for some rounds; a change makes them cold anew", () => {
	const t = tempDb();
	try {
		const { run, intentId } = activeRun(t.db, t.dir);
		end(t.db, intentId);
		const a = work(t.db, run.id, "Check the health route", ["The health route needs no login"]);
		let round = rounds(t.db, run.id, 1);
		assert.deepEqual(maintainFolds(t.db, run.id, round, { delayRounds: 2, minBlock: 2 }).unfolded, []);
		round = rounds(t.db, run.id, 1);
		assert.deepEqual(maintainFolds(t.db, run.id, round, { delayRounds: 2, minBlock: 2 }).unfolded, []);
		round = rounds(t.db, run.id, 1);
		assert.deepEqual(maintainFolds(t.db, run.id, round, { delayRounds: 2, minBlock: 2 }).unfolded, [intentId, a.intent, a.facts[0]].sort((x, y) => x - y));
		// The fact changes (a later fact confirms it): it is cold anew from this round.
		t.db.prepare("UPDATE nodes SET updated_at = ? WHERE id = ?").run(new Date(Date.now() + 5000).toISOString(), a.facts[0]);
		round = rounds(t.db, run.id, 1);
		assert.deepEqual(maintainFolds(t.db, run.id, round, { delayRounds: 2, minBlock: 2 }).unfolded, [intentId, a.intent]);
	} finally {
		t.cleanup();
	}
});

test("connected cold records form a block, lone ones join their siblings, and large blocks are cut between intents", () => {
	const t = tempDb();
	try {
		const { run, intentId: survey } = activeRun(t.db, t.dir);
		const [routes] = recordFacts(t.db, survey, [{ title: "Routes are in routes.js", evidence: "e", confidence: "observed" }]).ids as [number];
		end(t.db, survey);
		// Two follow-ups of the survey's fact, and an unrelated intent with its fact.
		const x = work(t.db, run.id, "Check route one", ["Route one checks the owner"], [routes]);
		const y = work(t.db, run.id, "Check route two", ["Route two checks the owner"], [routes]);
		const z = work(t.db, run.id, "Map the billing service", ["Billing has four routes"]);
		const g = loadGraph(t.db, run.id);
		const all = [survey, routes, x.intent, ...x.facts, y.intent, ...y.facts, z.intent, ...z.facts].sort((a, b) => a - b);
		const blocks = groupBlocks(g, all, { minBlock: 2, maxBlock: 30 });
		assert.deepEqual(
			blocks.map((b) => b.members),
			[[survey, routes, x.intent, ...x.facts, y.intent, ...y.facts].sort((a, b) => a - b), [z.intent, ...z.facts]],
		);
		assert.deepEqual(blocks[0]!.anchors, [], "the survey is inside the block");
		// Without the survey and its fact, the two follow-ups are siblings under the fact, which anchors them.
		const siblings = groupBlocks(g, [x.intent, y.intent], { minBlock: 2, maxBlock: 30 });
		assert.deepEqual(siblings.map((b) => [b.members, b.anchors]), [[[x.intent, y.intent], [routes]]]);
		// A lone record is not folded.
		assert.deepEqual(groupBlocks(g, [z.facts[0]!], { minBlock: 2, maxBlock: 30 }), []);
		// Cut at four: each intent stays with its fact.
		const cut = groupBlocks(g, all, { minBlock: 2, maxBlock: 4 });
		for (const b of cut) assert.ok(b.members.length <= 4);
		assert.ok(cut.some((b) => b.members.includes(x.intent) && b.members.includes(x.facts[0]!)));
		assert.ok(cut.some((b) => b.members.includes(y.intent) && b.members.includes(y.facts[0]!)));
	} finally {
		t.cleanup();
	}
});

// ── folding ─────────────────────────────────────────────────────

/** A run with three settled pieces of work after enough rounds. */
function settledRun(db: Db, dir: string) {
	const { run, intentId: survey } = activeRun(db, dir);
	const [routes] = recordFacts(db, survey, [{ title: "Routes are in routes.js", evidence: "e", confidence: "observed" }]).ids as [number];
	end(db, survey);
	const x = work(db, run.id, "Check route one", ["Route one checks the owner"], [routes]);
	const y = work(db, run.id, "Fuzz route two", ["Route two escapes quotes"], [routes], "exhausted");
	const z = work(db, run.id, "Map the billing service", ["Billing has four routes", "Billing uses the same session"]);
	const finding2 = reportFinding(db, start(db, run.id, "Read the invoice export"), finding("Invoice export leaks other tenants")).id;
	return { run, survey, routes, x, y, z, finding2 };
}

const params = { delayRounds: 1, minUnfolded: 2 };

test("a model writes the bodies; a body is checked, asked for again, and replaced by the records when it fails", async () => {
	const t = tempDb();
	try {
		const s = settledRun(t.db, t.dir);
		age(t.db, s.run.id, 2);
		const asked: string[] = [];
		const used: unknown[] = [];
		// The first block gets a good body; the second names a record it was not given, twice.
		const complete: DigestComplete = async (system, user) => {
			asked.push(user);
			assert.match(system, /Established:[\s\S]*Ruled out:/);
			if (user.includes("Map the billing service")) return { text: "Established:\n- Billing reuses the session of the shop (fact #99)", usage: { cost: 1 } };
			return { text: "Established:\n- Both routes check the owner of an order (fact #2, intent #2)\nRuled out:\n- [observed] Quotes in route two are escaped (fact #3, intent #3)", usage: { cost: 2 }, model: "p/m" };
		};
		const r = await foldSettledWork(t.db, s.run.id, { complete, system: digestSystemPrompt(), usage: (u) => used.push(u), params });
		assert.equal(r.digests.length, 2);
		assert.equal(r.fallback, 1);
		assert.equal(asked.length, 3, "the failed block was asked once more");
		assert.match(asked[2]!, /could not be used: it names records that are not among those given: fact #99/);
		assert.equal(used.length, 3, "every call's cost is counted");

		const digests = activeDigests(t.db, s.run.id);
		assert.deepEqual(digests.map((d) => d.source).sort(), ["fallback", "model"]);
		const model = digests.find((d) => d.source === "model")!;
		assert.match(model.head, /^6 records · intents #1, #2, #3 \(2 done, 1 exhausted\) · facts 3/);
		const listed = digests.find((d) => d.source === "fallback")!;
		assert.match(listed.body, /^intent #4 \[done\] Map the billing service -> fact #4, fact #5/);

		// The round message shows the digests instead of their intents, and names what is in them.
		const text = renderOverviewText(t.db, s.run.id);
		assert.match(text, /Folded settled work \(digests summarize older ended intents and their facts; a digest is not evidence: expand_digest lists its records, get_node reads one\):/);
		assert.match(text, /digest #\d · 6 records · intents #1, #2, #3 \(2 done, 1 exhausted\)/);
		assert.match(text, / {4}- Both routes check the owner of an order \(fact #2, intent #2\)/);
		assert.doesNotMatch(text, /intent #2 \[done\] Check route one/, "a folded intent is not listed again");

		// expand_digest lists the records; the digest number can be given in words.
		const planner: ToolContext = { db: t.db, role: "planner", cwd: t.dir };
		const seq = model.seq;
		const out = JSON.parse(invokeTool(PLANNER_TOOLS.find((x) => x.name === "expand_digest")!, planner, { digest: `digest #${seq}` }).text);
		assert.deepEqual(out.records.map((x: { record: string }) => x.record), ["intent #1", "fact #1", "intent #2", "fact #2", "intent #3", "fact #3"]);
		assert.equal(out.records[4].state, "exhausted");
		assert.equal(out.records[4].worker_summary, `summary of ${s.y.intent}`);
		assert.match(out.note, /not evidence/);
		assert.match(invokeTool(PLANNER_TOOLS.find((x) => x.name === "expand_digest")!, planner, { digest: 99 }).text, /digest #99 does not exist/);
		assert.equal(parseDigestRef("Digest #4"), 4);
		assert.throws(() => parseDigestRef("fact #4"), /digest's number/);
	} finally {
		t.cleanup();
	}
});

test("without a model the bodies list the records; a record in use again leaves its digest, and a digest left with one record is dropped", async () => {
	const t = tempDb();
	try {
		const s = settledRun(t.db, t.dir);
		age(t.db, s.run.id, 2);
		const r = await foldSettledWork(t.db, s.run.id, { params });
		assert.equal(r.digests.length, 2);
		assert.equal(r.fallback, 2);
		const billing = activeDigests(t.db, s.run.id).find((d) => d.members.includes(s.z.intent))!;
		assert.equal(billing.source, "fallback");
		assert.doesNotMatch(renderOverviewText(t.db, s.run.id), /\n {2}intent #4 \[done\] Map the billing/);

		// A new intent builds on the billing fact: that fact and its intent are in use again and leave the digest.
		start(t.db, s.run.id, "Reuse the billing session", [s.z.facts[1]!]);
		const round = rounds(t.db, s.run.id, 1);
		maintainFolds(t.db, s.run.id, round);
		assert.equal(activeDigests(t.db, s.run.id).some((d) => d.seq === billing.seq), false, "one record left: the digest is dropped");
		const text = renderOverviewText(t.db, s.run.id);
		assert.match(text, /\n {2}intent #4 \[done\] Map the billing service -> fact #4, fact #5/, "its intent is listed again");

		// The other digest keeps its records; one that changes leaves it and is shown with its work.
		const other = activeDigests(t.db, s.run.id)[0]!;
		t.db.prepare("UPDATE nodes SET updated_at = ? WHERE id = ?").run(new Date(Date.now() + 5000).toISOString(), s.y.intent);
		maintainFolds(t.db, s.run.id, rounds(t.db, s.run.id, 1));
		const after = activeDigests(t.db, s.run.id).find((d) => d.seq === other.seq)!;
		assert.deepEqual(after.left, [s.y.intent]);
		assert.match(digestLines(t.db, s.run.id).join("\n"), /1 of its records left it since/);
		assert.match(renderOverviewText(t.db, s.run.id), /\n {2}intent #3 \[exhausted\] Fuzz route two/);
	} finally {
		t.cleanup();
	}
});

test("nothing is folded below the threshold, and a record that turned hot meanwhile is left out of its digest", async () => {
	const t = tempDb();
	try {
		const s = settledRun(t.db, t.dir);
		age(t.db, s.run.id, 2);
		assert.deepEqual(await foldSettledWork(t.db, s.run.id, { params: { delayRounds: 1, minUnfolded: 50 } }), { digests: [], fallback: 0, skipped: 0 });
		// While the model writes, a new intent builds on the billing work.
		const complete: DigestComplete = async (_system, user) => {
			if (user.includes("Map the billing service")) start(t.db, s.run.id, "Reuse the billing session", [s.z.facts[1]!]);
			return { text: "Established:\n- Billing has four routes (fact #5)" };
		};
		const r = await foldSettledWork(t.db, s.run.id, { complete, system: "s", params });
		assert.equal(r.skipped, 1, "the billing block lost its records before it was stored");
		assert.ok(activeDigests(t.db, s.run.id).every((d) => !d.members.includes(s.z.intent)));
	} finally {
		t.cleanup();
	}
});

test("bodies are checked for citations, length, and language; the fallback stays within its length", () => {
	const t = tempDb();
	try {
		const s = settledRun(t.db, t.dir);
		const g = loadGraph(t.db, s.run.id);
		const block = { members: [s.z.intent, ...s.z.facts], anchors: [] };
		assert.deepEqual(checkBody(g, block, "Established:\n- Billing has four routes (fact #5, intent #4)"), []);
		assert.match(checkBody(g, block, "Billing has four routes.").join(), /no conclusion names its records/);
		assert.match(checkBody(g, block, `x (fact #5) ${"y".repeat(1000)}`).join(), /keep it under 900/);
		assert.match(checkBody(g, block, "請求 (fact #5)", { language: "Korean" }).join(), /Chinese characters/);
		assert.equal(checkBody(g, block, "").join(), "the body is empty");
		const long = fallbackBody(g, { members: [s.survey, s.routes, s.x.intent, ...s.x.facts, s.y.intent, ...s.y.facts, s.z.intent, ...s.z.facts], anchors: [] }, 200);
		assert.ok(long.length <= 200, `${long.length}`);
		assert.match(long, /more \(expand_digest\)$/);
		assert.equal(getNodeRow(t.db, s.finding2)!.kind, "finding");
	} finally {
		t.cleanup();
	}
});

test("one fold at a time per run, and not again within the cooldown", async () => {
	let calls = 0;
	let now = 0;
	const release = new Map<number, (folded: boolean) => void>();
	const scheduler = new FoldScheduler(
		(runId) => {
			calls++;
			return new Promise<boolean>((r) => release.set(runId, r));
		},
		{ cooldownMs: 1000, now: () => now },
	);
	// A pass that found too little is followed by the next at once.
	let pass = scheduler.kick(1);
	assert.ok(pass);
	assert.equal(scheduler.kick(1), undefined, "one runs");
	release.get(1)!(false);
	await pass;
	pass = scheduler.kick(1);
	assert.ok(pass, "nothing was folded: no cooldown");
	assert.ok(scheduler.kick(2), "another run is independent");
	assert.ok(scheduler.busy(1));
	release.get(1)!(true);
	await pass;
	assert.equal(scheduler.busy(1), false);
	release.get(2)!(true);
	now = 500;
	assert.equal(scheduler.kick(1), undefined, "within the cooldown after a pass that folded");
	now = 2000;
	assert.ok(scheduler.kick(1));
	assert.equal(calls, 4);
	let told = "";
	const failing = new FoldScheduler(() => Promise.reject(new Error("model down")), { onError: (_r, e) => (told = (e as Error).message) });
	await failing.kick(1);
	assert.equal(told, "model down");
	assert.equal(failing.kick(1), undefined, "a failed pass waits for the cooldown too");
});
