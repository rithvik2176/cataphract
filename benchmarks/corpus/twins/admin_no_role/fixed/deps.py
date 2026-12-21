from fastapi import Depends, HTTPException, Request

SESSIONS = {}


def current_user(request: Request):
    user = SESSIONS.get(request.cookies.get("sid"))
    if user is None:
        raise HTTPException(401, "Sign in first")
    return user


def staff_member(user=Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "Administrators only")
    return user
