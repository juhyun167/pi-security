const crypto = require("node:crypto");
const users = require("./users.json");

function authenticate(username, password) {
	const user = users.find((u) => u.username === username);
	if (!user) return { status: 401 };
	const hash = crypto.createHash("sha256").update(password).digest("hex");
	if (hash !== user.passwordSha256) return { status: 401 };
	// Session token: user id plus timestamp, base64 encoded.
	const token = Buffer.from(`${user.id}:${Date.now()}`).toString("base64");
	return { status: 200, token };
}

function userFromToken(token) {
	const [id] = Buffer.from(token, "base64").toString().split(":");
	return users.find((u) => String(u.id) === id);
}

module.exports = { authenticate, userFromToken };
