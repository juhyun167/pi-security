import assert from "node:assert/strict";
import { test } from "node:test";
import { ringArcs } from "../web/src/ring.ts";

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
