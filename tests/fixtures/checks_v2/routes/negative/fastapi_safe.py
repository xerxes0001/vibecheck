from fastapi import Depends, FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI()

@app.post("/api/chat")
async def chat(user=Depends(get_current_user)):
    return await client.responses.create(model="gpt", input="hello")
