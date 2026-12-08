import html

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI()


@app.get("/greet")
def greet(q: str = ""):
    return HTMLResponse(f"<p>You searched for {html.escape(q)}</p>")
