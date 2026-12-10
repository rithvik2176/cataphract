const express = require("express");
const path = require("path");

const app = express();
const FILES = path.join(__dirname, "files");

app.get("/download", (req, res) => {
  // SI-EXPECT path exploit=likely
  res.sendFile(path.join(FILES, req.query.file));
});

module.exports = app;
