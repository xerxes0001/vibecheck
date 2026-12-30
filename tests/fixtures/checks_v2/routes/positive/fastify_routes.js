const fastify = Fastify();

fastify.post("/api/write", async (request, reply) => {
  await saveRecord(request.body);
  return { ok: true };
});
