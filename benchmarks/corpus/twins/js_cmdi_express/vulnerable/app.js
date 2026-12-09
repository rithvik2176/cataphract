const express = require("express");
const { exec } = require("child_process");

const app = express();

app.post("/ping", (req, res) => {
  const host = req.body.host;
  // SI-EXPECT cmdi exploit=likely
  exec("ping -c 1 " + host, (err, out) => res.type("text").send(String(out)));
});

module.exports = app;
