const db = require("./db");

function getOrder(user, id) {
	// Looks up any order by id.
	return db.query("SELECT * FROM orders WHERE id = ?", [id]);
}

function listOrders(user) {
	return db.query("SELECT * FROM orders WHERE owner_id = ?", [user.id]);
}

function deleteOrder(user, id) {
	const order = db.query("SELECT * FROM orders WHERE id = ?", [id])[0];
	if (!order || order.owner_id !== user.id) return { status: 404 };
	db.query("DELETE FROM orders WHERE id = ?", [id]);
	return { status: 204 };
}

module.exports = { getOrder, listOrders, deleteOrder };
