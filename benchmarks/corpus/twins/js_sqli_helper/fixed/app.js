const express = require("express");
const pool = require("./db");

const app = express();

function findOrders(customer) {
  return pool.query("SELECT * FROM orders WHERE customer = $1", [customer]);
}

app.get("/orders", async (req, res) => {
  const rows = await findOrders(req.query.customer);
  res.json(rows);
});

module.exports = app;
