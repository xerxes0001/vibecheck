const childProcess = require("child_process");

app.post("/safe", async (req, res) => {
  childProcess.execFile("convert", [req.body.name]);
  await db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);
  res.json({ ok: true });
});
