const express = require("express");

const app = express();

app.get("/hello", (req, res) => {
  const who = req.query.name || "guest";
  // SI-EXPECT xss exploit=likely
  res.send("<h1>Hello " + who + "</h1>");
});

module.exports = app;
