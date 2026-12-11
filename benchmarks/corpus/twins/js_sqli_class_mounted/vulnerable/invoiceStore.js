const pool = require("./db");

const store = {
  byNumber(number) {
    // SI-EXPECT sqli exploit=possible
    return pool.query(`SELECT * FROM invoices WHERE number = '${number}'`);
  },
};

module.exports = store;
