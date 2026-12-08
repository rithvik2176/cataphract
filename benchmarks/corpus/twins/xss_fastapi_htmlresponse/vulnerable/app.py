from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/greet")
def greet(q: str = ""):
    # SI-EXPECT xss reach=public exploit=likely
    return HTMLResponse(f"<p>You searched for {q}</p>")
