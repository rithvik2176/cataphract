const express = require("express");
const escapeHtml = require("escape-html");

const app = express();

app.get("/hello", (req, res) => {
  const who = req.query.name || "guest";
  res.send("<h1>Hello " + escapeHtml(who) + "</h1>");
});

module.exports = app;
