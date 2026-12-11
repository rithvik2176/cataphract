const express = require("express");
const { requireAuth } = require("./auth");

const app = express();
app.use("/api", requireAuth, require("./routes/invoices"));

module.exports = app;
