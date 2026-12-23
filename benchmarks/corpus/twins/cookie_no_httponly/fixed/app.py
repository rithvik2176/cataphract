import secrets

from fastapi import FastAPI, Response

app = FastAPI()


@app.post("/login")
def login(response: Response):
    response.set_cookie("session_id", secrets.token_urlsafe(32), secure=True, samesite="lax", httponly=True)
    response.set_cookie("theme", "dark")
    return {"ok": True}
