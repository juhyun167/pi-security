// The Constraints view's API (src/web/api.ts): the rules in force, their versions, and the requests they refused.
import assert from "node:assert/strict";
import { test } from "node:test";
import { insertActivity } from "../src/core/activity.ts";
import { getPolicy, recordBlock, savePolicy } from "../src/core/policy-store.ts";
import { validatePolicy } from "../src/policy/policy.ts";
import { ApiError, constraints, refusal } from "../src/web/api.ts";
import { activeRun, tempDb } from "./helpers.ts";

const approval = () => ({ method: "dialog", at: new Date().toISOString(), digest: "t" });
const rules = [
	{ effect: "allow" as const, action: "net.connect" as const, host: "127.0.0.1", ports: "8080" },
	{ effect: "deny" as const, action: "http.request" as const, host: "127.0.0.1", ports: "8080", methods: ["DELETE"], note: "no deletes" },
	{ effect: "allow" as const, action: "net.connect" as const, host: "*.shop.test", ports: "443", disabled: true },
];

function setup() {
	const t = tempDb();
	const { run, intentId } = activeRun(t.db, t.dir);
	const base = getPolicy(t.db, run.id);
	const v1 = savePolicy(t.db, run.id, validatePolicy({ rules, advisories: ["Go slow.", "Stay out of payments."], advisories_off: ["Stay out of payments."] }), "approved with the scope", approval());
	const del = recordBlock(t.db, { runId: run.id, intentId, actor: "worker", action: "http.request", target: "DELETE 127.0.0.1:8080/api/users/3", ruleId: "R2", policyVersion: v1, reason: "denied by rule R2" }).id;
	const v2 = savePolicy(
		t.db,
		run.id,
		validatePolicy({ rules: [...rules, { effect: "allow", action: "net.connect", host: "registry.npmjs.org", ports: "443" }], advisories: ["Go slow.", "Stay out of payments."], advisories_off: ["Stay out of payments."] }),
		"the planner asked for the registry",
		approval(),
	);
	insertActivity(t.db, { run_id: run.id, intent_id: intentId, actor: "worker", kind: "tool", tool: "bash", summary: "curl -s http://127.0.0.1:9090/a.png", detail: "connection to 127.0.0.1:9090 refused by the approved rules", state: "error" });
	insertActivity(t.db, { run_id: run.id, intent_id: intentId, actor: "worker", kind: "tool", tool: "bash", summary: "curl -s http://127.0.0.1:8080/ok", detail: "ok", state: "ok" });
	insertActivity(t.db, { run_id: run.id, intent_id: intentId, actor: "worker", kind: "tool", tool: "bash", summary: "curl -s http://169.254.169.254/", detail: "refused", state: "error" });
	let other = 0;
	for (let i = 0; i < 3; i++) other = recordBlock(t.db, { runId: run.id, intentId, actor: "worker", action: "net.connect", target: "127.0.0.1:9090", policyVersion: v2, reason: "not covered by any allow rule (default deny)" }).id;
	return { t, run, intentId, del, other, base };
}

test("constraints: the rules in force with what each refused, the default deny, versions, advisories, refusals newest first", () => {
	const { t, run, del, other, base } = setup();
	try {
		const c = constraints(t.db, run.id);
		assert.deepEqual(Object.keys(c.enforcement).sort(), ["reason", "sandbox", "upstream"]);
		const p = c.policy!;
		assert.equal(p.version, (base?.version ?? 0) + 2);
		assert.deepEqual(
			p.rules.map((r) => [r.id, r.effect, r.disabled, r.added, r.refused]),
			[
				["R1", "allow", false, false, 0],
				["R2", "deny", false, false, 1],
				["R3", "allow", true, false, 0],
				["R4", "allow", false, true, 0],
			],
			"a refusal under v1 still counts for the same rule in v2; the registry rule is new",
		);
		assert.equal(c.default_refused, 3);
		assert.deepEqual(p.advisories, [
			{ text: "Go slow.", on: true },
			{ text: "Stay out of payments.", on: false },
		]);
		assert.equal(c.versions[0]!.version, p.version);
		assert.deepEqual(c.versions[0]!.changes, ["Added R4: allow registry.npmjs.org:443"]);
		assert.match(c.versions[1]!.changes[0]!, /^First policy|^Added|switched/);
		assert.deepEqual(
			c.refused.map((b) => [b.id, b.count]),
			[
				[other, 3],
				[del, 1],
			],
		);
		assert.ok(c.inspection_notes.length >= 3);
	} finally {
		t.cleanup();
	}
});

test("a refusal: the commands that ran into it, the closest rules, and the rule that would let it through", () => {
	const { t, run, del, other } = setup();
	try {
		const r = refusal(t.db, run.id, other);
		assert.deepEqual(r.parts, { host: "127.0.0.1", port: 9090 });
		assert.equal(r.decided_by, null);
		assert.deepEqual(
			r.closest.map((x) => [x.id, x.why]),
			[["R1", "Same host, another port"]],
		);
		assert.equal(r.suggestion, "allow  net.connect  host 127.0.0.1  ports 9090");
		assert.deepEqual(
			r.commands.map((x) => x.summary),
			["curl -s http://127.0.0.1:9090/a.png"],
			"only the failed command that names the target",
		);
		const d = refusal(t.db, run.id, del);
		assert.equal(d.decided_by?.id, "R2");
		assert.equal(d.suggestion, null, "a deny rule refused it on purpose");
		assert.deepEqual(d.parts, { method: "DELETE", host: "127.0.0.1", port: 8080, path: "/api/users/3" });
		assert.throws(() => refusal(t.db, run.id, 99999), (e: unknown) => e instanceof ApiError && e.status === 404);
	} finally {
		t.cleanup();
	}
});
