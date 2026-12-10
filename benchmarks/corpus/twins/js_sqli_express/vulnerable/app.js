const express = require("express");
const db = require("./db");

const app = express();

app.get("/users", (req, res) => {
  const { name } = req.query;
  // SI-EXPECT sqli exploit=likely
  db.query(`SELECT * FROM users WHERE name = '${name}'`).then((rows) => res.json(rows));
});

module.exports = app;
