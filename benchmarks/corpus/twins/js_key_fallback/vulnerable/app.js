const jwt = require("jsonwebtoken");

// SI-EXPECT session|jwt|secrets
const KEY = process.env.JWT_KEY || "orchard-dev";

function verify(token) {
  return jwt.verify(token, KEY, { algorithms: ["HS256"] });
}

module.exports = { verify };
