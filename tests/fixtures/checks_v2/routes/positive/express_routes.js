const app = express();

app.post("/api/generate", async (req, res) => {
  const result = await openai.responses.create({ input: req.body.prompt });
  res.json(result);
});

app.delete("/api/items/:id", async (req, res) => {
  await items.remove(req.params.id);
  res.status(204).end();
});
