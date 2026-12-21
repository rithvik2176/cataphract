from fastapi import APIRouter, Depends

from deps import staff_member

router = APIRouter()
ACCOUNTS = {1: {"email": "alice@example.com"}}


@router.get("/accounts")
def accounts(user=Depends(staff_member)):
    return list(ACCOUNTS.values())


@router.post("/accounts/{account_id}/suspend")
def suspend(account_id: int, user=Depends(staff_member)):
    ACCOUNTS[account_id]["suspended"] = True
    return {"ok": True}
