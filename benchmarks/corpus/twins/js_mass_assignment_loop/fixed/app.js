const express = require("express");
const { requireAuth, findUser } = require("./users");
const app = express();
const EDITABLE = ["name", "email"];

app.patch("/profile", requireAuth, async (req, res) => {
  const user = await findUser(req.user.id);
  for (const [field, value] of Object.entries(req.body)) {
    if (EDITABLE.includes(field)) user[field] = value;
  }
  await user.save();
  res.json({ ok: true });
});

module.exports = app;
