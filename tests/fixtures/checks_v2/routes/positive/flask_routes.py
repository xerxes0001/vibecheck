from flask import Flask

app = Flask(__name__)

@app.delete("/items/<int:item_id>")
def remove_item(item_id):
    return items.delete(item_id)
