// exec(req.body.command);
const message = "eval(req.body.code); db.query(`SELECT ${req.body.id}`)";
childProcess.execFile("convert", ["fixed"]);
