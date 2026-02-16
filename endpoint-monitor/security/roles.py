ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"

PERMISSIONS = {
    ROLE_ADMIN: {"view", "decrypt", "report"},
    ROLE_ANALYST: {"view", "report"},
}
