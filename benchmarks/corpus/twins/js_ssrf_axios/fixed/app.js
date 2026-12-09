const express = require("express");
const axios = require("axios");

const app = express();
const FEEDS = { news: "https://feeds.example.com/news.json", status: "https://status.example.com/api.json" };

app.get("/preview", async (req, res) => {
  const target = FEEDS[req.query.feed];
  if (!target) return res.status(400).json({ error: "unknown feed" });
  const page = await axios.get(target);
  res.json({ status: page.status, length: String(page.data).length });
});

module.exports = app;
