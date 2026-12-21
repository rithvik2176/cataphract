const express = require("express");
const { requireLogin } = require("./session");

const app = express();
const accounts = new Map();

// SI-EXPECT authz reach=authenticated exploit=likely span=5
app.delete("/admin/accounts/:id", requireLogin, (req, res) => {
  accounts.delete(req.params.id);
  res.json({ ok: true });
});
