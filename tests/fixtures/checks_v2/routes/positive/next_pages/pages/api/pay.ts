export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).end();
  }
  const session = await stripe.checkout.sessions.create({ mode: "payment" });
  res.json(session);
}
