import secrets

from fastapi import FastAPI, Response

app = FastAPI()


@app.post("/login")
def login(response: Response):
    # SI-EXPECT session reach=public exploit=possible
    response.set_cookie("session_id", secrets.token_urlsafe(32), secure=True, samesite="lax")
    response.set_cookie("theme", "dark")
    return {"ok": True}
