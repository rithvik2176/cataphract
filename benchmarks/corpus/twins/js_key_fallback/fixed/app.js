const jwt = require("jsonwebtoken");

const KEY = process.env.JWT_KEY;
if (!KEY) throw new Error("JWT_KEY is not set");

function verify(token) {
  return jwt.verify(token, KEY, { algorithms: ["HS256"] });
}

module.exports = { verify };
