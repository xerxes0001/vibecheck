import OpenAI from "openai";

const serverKey = process.env.OPENAI_API_KEY;
const client = new OpenAI({ apiKey: serverKey });
const publicName = process.env.NEXT_PUBLIC_APP_NAME;
