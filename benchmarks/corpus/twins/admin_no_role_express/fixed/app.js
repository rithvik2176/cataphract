const express = require("express");
const { requireLogin } = require("./session");

const app = express();
const accounts = new Map();

app.delete("/admin/accounts/:id", requireLogin, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).end();
  accounts.delete(req.params.id);
  res.json({ ok: true });
});
