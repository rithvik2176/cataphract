const express = require("express");
const app = express();
const ALLOWED = new Set(["https://app.example.com"]);

app.use((req, res, next) => {
  const origin = req.get("Origin");
  if (origin) {
    // SI-EXPECT cors
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Access-Control-Allow-Credentials", "true");
  }
  next();
});

module.exports = app;
