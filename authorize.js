// Express middleware factory for role-based authorization
// Usage: app.use('/protected', authorize(['ADMIN']))

function authorize(requiredRoles = []) {
  return (req, res, next) => {
    const authService = req.services?.auth;
    if (!authService) {
      return res
        .status(500)
        .json({ success: false, message: "AuthService not available" });
    }
    const header = req.headers["authorization"];
    if (!header || !header.startsWith("Bearer ")) {
      return res
        .status(401)
        .json({
          success: false,
          message: "Missing or invalid Authorization header",
        });
    }
    const token = header.slice(7);
    try {
      // Validate token and required roles
      const claims = authService.validateAndAuthorize(token, requiredRoles);
      req.user = { id: claims.sub, roles: claims.roles };
      next();
    } catch (err) {
      if (err.status === 401) {
        return res
          .status(401)
          .json({ success: false, message: err.message || "Unauthorized" });
      }
      if (err.status === 403) {
        return res
          .status(403)
          .json({ success: false, message: err.message || "Forbidden" });
      }
      // Unexpected error
      next(err);
    }
  };
}

module.exports = authorize;
