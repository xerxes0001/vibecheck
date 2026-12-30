from fastapi import FastAPI

app = FastAPI()

# @login_required
@app.post("/api/items")
def create_item():
    label = "auth required"
    return save(label)
