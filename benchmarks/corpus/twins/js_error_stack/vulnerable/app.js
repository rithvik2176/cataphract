const express = require("express");
const app = express();

app.get("/orders", async (req, res) => {
  res.json(await loadOrders());
});

app.use((err, req, res, next) => {
  const detail = err.stack;
  // SI-EXPECT debug
  res.status(500).json({ error: err.message, detail });
});

module.exports = app;
