const express = require("express");
const axios = require("axios");

const app = express();

app.get("/preview", async (req, res) => {
  const target = req.query.url;
  // SI-EXPECT ssrf exploit=likely
  const page = await axios.get(target);
  res.json({ status: page.status, length: String(page.data).length });
});

module.exports = app;
