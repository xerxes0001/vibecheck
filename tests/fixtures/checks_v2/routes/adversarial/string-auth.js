const app = express();

app.post("/api/items", async (req, res) => {
  const note = "auth required";
  await items.insert(req.body);
  res.status(201).json({ note });
});
