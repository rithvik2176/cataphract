const express = require("express");
const orders = require("./routes/orders");

const app = express();
app.use("/api", orders);

module.exports = app;
