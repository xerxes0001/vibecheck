export async function POST(request: Request) {
  const body = await request.json();
  await storeUpload(body);
  return Response.json({ ok: true });
}
