const pool = require("./db");

const store = {
  byNumber(number) {
    return pool.query("SELECT * FROM invoices WHERE number = $1", [number]);
  },
};

module.exports = store;
