# subprocess.run(request.args["cmd"], shell=True)
text = f"SELECT * FROM users WHERE id = {request.args['id']}"
subprocess.run(["echo", "ready"], shell=False)
database.execute("SELECT * FROM users WHERE id = ?", (user_id,))
