// Minimal HTTP routing for the order service (fixture; not runnable on purpose).
const { authenticate } = require("./auth");
const orders = require("./orders");

const routes = [
	{ method: "POST", path: "/login", handler: (req) => authenticate(req.body.username, req.body.password) },
	{ method: "GET", path: "/orders/:id", auth: true, handler: (req) => orders.getOrder(req.user, req.params.id) },
	{ method: "GET", path: "/orders", auth: true, handler: (req) => orders.listOrders(req.user) },
	{ method: "DELETE", path: "/orders/:id", auth: true, handler: (req) => orders.deleteOrder(req.user, req.params.id) },
];

module.exports = { routes };
