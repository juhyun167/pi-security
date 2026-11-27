// The Overview's flow diagram (web/src/sankey-layout.ts): where nodes and ribbons stand.
import assert from "node:assert/strict";
import { test } from "node:test";
import { bandId, layout, nodeId, type SankeyNode, type SankeyPath } from "../web/src/sankey-layout.ts";

const nodes = (...keys: string[]): SankeyNode[] => keys.map((key) => ({ key, name: key }));
const SEVERITY = nodes("critical", "high", "medium");
const FAMILY = nodes("authentication", "access-control", "injection");
const TYPE = nodes("weak-authentication", "idor", "privilege-escalation", "database-injection");

const PATHS: SankeyPath[] = [
	{ keys: ["critical", "injection", "database-injection"], n: 1 },
	{ keys: ["high", "access-control", "idor"], n: 2 },
	{ keys: ["high", "access-control", "privilege-escalation"], n: 1 },
	{ keys: ["medium", "access-control", "idor"], n: 1 },
	{ keys: ["medium", "authentication", "weak-authentication"], n: 1 },
	{ keys: ["high", "injection", "database-injection"], n: 0 },
];

const at = (v: Record<string, number>, c: number, key: string) => ({ y: v[`${nodeId(c, key)}\ny`]!, h: v[`${nodeId(c, key)}\nh`]! });
const near = (a: number, b: number) => assert.ok(Math.abs(a - b) < 1e-6, `${a} is not ${b}`);

test("the diagram orders each column after the first by what feeds it, so ribbons cross as little as they can", () => {
	const v = layout([SEVERITY, FAMILY, TYPE], PATHS);
	const order = (c: number, keys: string[]) => keys.sort((a, b) => at(v, c, a).y - at(v, c, b).y);
	// Injection is fed by critical only, access control mostly by high, authentication by medium.
	assert.deepEqual(order(1, ["authentication", "access-control", "injection"]), ["injection", "access-control", "authentication"]);
	// Types stay under their family, and within it follow the severity that feeds them.
	assert.deepEqual(order(2, ["weak-authentication", "idor", "privilege-escalation", "database-injection"]), ["database-injection", "privilege-escalation", "idor", "weak-authentication"]);
	// The first column keeps the order it was given.
	assert.ok(at(v, 0, "critical").y < at(v, 0, "high").y && at(v, 0, "high").y < at(v, 0, "medium").y);
});

test("a node's ribbons fill it exactly on both sides, and only what has findings is placed", () => {
	const v = layout([SEVERITY, FAMILY, TYPE], PATHS);
	const ends = (s: number, side: "0" | "1", pick: (id: [string, number, string, string, string]) => boolean) =>
		Object.keys(v)
			.filter((k) => k.endsWith(`\nh${side}`))
			.filter((k) => {
				const id = JSON.parse(k.slice(0, -3)) as [string, number, string, string, string];
				return id[0] === "b" && id[1] === s && pick(id);
			})
			.reduce((n, k) => n + v[k]!, 0);
	near(ends(0, "0", (id) => id[3] === "high"), at(v, 0, "high").h);
	near(ends(0, "1", (id) => id[4] === "access-control"), at(v, 1, "access-control").h);
	near(ends(1, "0", (id) => id[3] === "access-control"), at(v, 1, "access-control").h);
	near(ends(1, "1", (id) => id[4] === "idor"), at(v, 2, "idor").h);
	// A ribbon after the second column still knows the severity it started from.
	assert.ok(`${bandId(1, "medium", "access-control", "idor")}\ny0` in v);
	// A path without findings places nothing.
	assert.equal(`${bandId(0, "high", "high", "injection")}\ny0` in v, false);
	// Every column uses one scale: four findings are four times as high as one, unless the one is at the least height.
	assert.ok(at(v, 1, "access-control").h >= at(v, 1, "injection").h * 2);
	assert.ok(Object.values(v).every((n) => Number.isFinite(n) && n >= 0));
});

test("a run without findings has an empty diagram, and one finding makes a low one", () => {
	assert.deepEqual(layout([SEVERITY, FAMILY, TYPE], []), { H: 0 });
	const one = layout([SEVERITY, FAMILY], [{ keys: ["high", "injection"], n: 1 }]);
	assert.ok(one.H! > 0 && one.H! <= 28, `height ${one.H}`);
	near(at(one, 0, "high").h, at(one, 1, "injection").h);
});

test("many nodes make the diagram taller instead of crowding their labels", () => {
	const types = nodes(...Array.from({ length: 20 }, (_, i) => `t${i}`));
	const v = layout([SEVERITY, nodes("f"), types], types.map((t) => ({ keys: ["high", "f", t.key], n: 1 })));
	for (const t of types) assert.ok(at(v, 2, t.key).h >= 24 - 1e-6);
	assert.ok(v.H! >= 20 * 24);
});
