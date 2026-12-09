const express = require("express");
const pool = require("./db");

const app = express();

function findOrders(customer) {
  // SI-EXPECT sqli exploit=likely
  return pool.query("SELECT * FROM orders WHERE customer = '" + customer + "'");
}

app.get("/orders", async (req, res) => {
  const rows = await findOrders(req.query.customer);
  res.json(rows);
});

module.exports = app;
