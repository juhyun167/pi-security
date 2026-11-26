// Test-only module resolution: map pi packages to the installed pi (the extension does not bundle pi;
// at runtime pi provides these modules). Used via `node --import ./test/support/register.mjs`.
// Where pi is looked for: scripts/pi-packages.mjs.
import { pathToFileURL } from "node:url";
import { piPackageEntry } from "../../scripts/pi-packages.mjs";

const entries = new Map(["@earendil-works/pi-coding-agent", "@earendil-works/pi-tui"].map((name) => [name, piPackageEntry(name)]));

export async function resolve(specifier, context, next) {
	const entry = entries.get(specifier);
	return next(entry ? pathToFileURL(entry).href : specifier, context);
}
