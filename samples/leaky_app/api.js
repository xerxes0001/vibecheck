// Deliberately leaky sample.
const express = require("express");
const cors = require("cors");
const child_process = require("child_process");

const app = express();
app.use(cors());

app.get("/run", (req, res) => {
  const output = child_process.exec("ls " + req.query.dir);
  res.send(output);
});

module.exports = app;
