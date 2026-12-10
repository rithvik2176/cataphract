const pool = require("../db");

exports.findOrders = (customer) => {
  return pool.query("SELECT * FROM orders WHERE customer = $1", [customer]);
};
