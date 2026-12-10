const express = require("express");

const app = express();
const PAGES = { home: "/", account: "/account", orders: "/orders" };

app.get("/login/done", (req, res) => {
  res.redirect(PAGES[req.query.next] || "/");
});

module.exports = app;
