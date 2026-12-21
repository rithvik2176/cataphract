from fastapi import FastAPI

import accounts

app = FastAPI()
app.include_router(accounts.router, prefix="/admin")
