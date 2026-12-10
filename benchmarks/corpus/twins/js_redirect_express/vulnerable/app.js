const express = require("express");

const app = express();

app.get("/login/done", (req, res) => {
  // SI-EXPECT redirect exploit=likely
  res.redirect(req.query.next);
});

module.exports = app;
