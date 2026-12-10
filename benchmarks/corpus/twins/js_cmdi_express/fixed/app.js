const express = require("express");
const { execFile } = require("child_process");

const app = express();

app.post("/ping", (req, res) => {
  const host = req.body.host;
  execFile("ping", ["-c", "1", host], (err, out) => res.json({ ok: !err, lines: String(out).split("\n").length }));
});

module.exports = app;
