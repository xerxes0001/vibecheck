export async function POST(request: Request) {
  const session = await getServerSession();
  if (!session) {
    return new Response("Unauthorized", { status: 401 });
  }
  await save(request);
  return Response.json({ ok: true });
}
