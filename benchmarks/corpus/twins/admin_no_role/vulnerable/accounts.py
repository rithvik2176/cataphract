from fastapi import APIRouter, Depends

from deps import current_user, staff_member

router = APIRouter()
ACCOUNTS = {1: {"email": "alice@example.com"}}


@router.get("/accounts")
def accounts(user=Depends(staff_member)):
    return list(ACCOUNTS.values())


# SI-EXPECT authz reach=authenticated exploit=likely span=4
@router.post("/accounts/{account_id}/suspend")
def suspend(account_id: int, user=Depends(current_user)):
    ACCOUNTS[account_id]["suspended"] = True
    return {"ok": True}
