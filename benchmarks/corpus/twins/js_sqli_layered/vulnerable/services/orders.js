const pool = require("../db");

exports.findOrders = (customer) => {
  // SI-EXPECT sqli exploit=likely
  return pool.query("SELECT * FROM orders WHERE customer = '" + customer + "'");
};
