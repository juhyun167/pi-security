import assert from "node:assert/strict";
import { test } from "node:test";
import { arcAxis, ringArcs } from "../web/src/ring.ts";

test("the shade of an arc runs from its start to its end, and across the ring for a long one", () => {
	const near = (a: number, b: number) => assert.ok(Math.abs(a - b) < 1e-9, `${a} is ${b}`);
	const quarter = arcAxis({ i: 0, at: 0, len: 25 * Math.PI }, 50, 60);
	near(quarter.x1, 110), near(quarter.y1, 60), near(quarter.x2, 60), near(quarter.y2, 110);
	const whole = arcAxis({ i: 0, at: 0, len: 100 * Math.PI }, 50, 60);
	near(Math.hypot(whole.x2 - whole.x1, whole.y2 - whole.y1), 100);
});

test("the findings ring: arcs in proportion, a dot for the smallest, round ends that never touch", () => {
	const [L, W, G] = [300, 11, 4];
	assert.deepEqual(ringArcs([0, 0, 0], L, W, G), []);
	assert.deepEqual(ringArcs([0, 6, 0], L, W, G), [{ i: 1, at: 0, len: L }], "one kind closes the ring");
	const even = ringArcs([1, 0, 1, 2], L, W, G);
	assert.deepEqual(even.map((a) => [a.i, a.len + W + G]), [[0, 75], [2, 75], [3, 150]]);
	for (const values of [[1, 1, 42, 2, 1], [1, 0, 0, 0, 5000], [4, 18, 57, 31, 16]]) {
		const arcs = ringArcs(values, L, W, G);
		assert.equal(arcs.length, values.filter(Boolean).length);
		arcs.forEach((a, k) => {
			assert.ok(a.len > 0);
			const next = arcs[k + 1]?.at ?? arcs[0]!.at + L;
			assert.ok(Math.abs(next - W / 2 - (a.at + a.len + W / 2) - G) < 1e-6, "the same gap everywhere");
		});
	}
});
