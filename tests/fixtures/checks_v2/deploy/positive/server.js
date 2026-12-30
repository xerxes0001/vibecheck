const path = require("path");
const { exec } = require("child_process");

app.post("/run", async (req, res) => {
  exec(req.body.command);
  await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);
  const file = path.join("/srv/data", req.query.file);
  res.sendFile(file);
});
