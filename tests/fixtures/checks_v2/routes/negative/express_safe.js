const app = express();

app.post("/api/chat", requireAuth, rateLimiter, async (req, res) => {
  const result = await openai.responses.create({ input: req.body.prompt });
  res.json(result);
});
