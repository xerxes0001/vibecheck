from fastapi import FastAPI
import openai

app = FastAPI()

@app.post("/api/chat")
def chat():
    return openai.responses.create(model="gpt", input="hello")

@app.delete("/api/items/{item_id}")
def delete_item(item_id):
    return items.delete(item_id)
