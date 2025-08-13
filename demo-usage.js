// Demo usage of AuthService and TokenService
const AuthService = require("./AuthService");
const TokenService = require("./TokenService");
const {
  ForbiddenError,
  InvalidCredentialsError,
  TokenInvalidError,
  TokenExpiredError,
} = require("./authErrors");

// Demo secrets (use strong secrets in production)
const accessSecret = "access-secret-key";
const refreshSecret = "refresh-secret-key";
const tokenService = new TokenService(accessSecret, refreshSecret, "1m", "7d");
const authService = new AuthService(tokenService);

async function main() {
  try {
    // 1. Login as admin
    console.log("Logging in as admin...");
    const { user, accessToken, refreshToken } = await authService.login(
      "admin",
      "adminpass"
    );
    console.log("User:", user);
    console.log("Access Token (truncated):", accessToken.slice(0, 32) + "...");
    console.log(
      "Refresh Token (truncated):",
      refreshToken.slice(0, 32) + "..."
    );

    // 2. Validate access token
    console.log("\nValidating access token...");
    const claims = authService.validateToken(accessToken);
    console.log("Claims:", claims);

    // 3. Role-based authorization for ["ADMIN"]
    console.log('\nAuthorizing for role ["ADMIN"]...');
    try {
      authService.authorizeClaims(claims, ["ADMIN"]);
      console.log("Authorization successful.");
    } catch (err) {
      if (err instanceof ForbiddenError) {
        console.log("Authorization failed:", err.message);
      } else {
        throw err;
      }
    }

    // 4. Logout (blacklist token)
    console.log("\nLogging out...");
    authService.logout(accessToken);
    console.log("Token revoked.");

    // 5. Try to validate logged-out token (should fail)
    console.log("\nValidating logged-out token...");
    try {
      authService.validateToken(accessToken);
      console.log("Token still valid (unexpected).");
    } catch (err) {
      if (
        err instanceof TokenInvalidError ||
        err instanceof TokenExpiredError
      ) {
        console.log("Token validation failed as expected:", err.message);
      } else {
        throw err;
      }
    }

    // 6. Rotate access token using refresh token
    console.log("\nRotating access token...");
    const newAccessToken = authService.rotateAccess(refreshToken);
    const newClaims = authService.validateToken(newAccessToken);
    console.log(
      "New Access Token (truncated):",
      newAccessToken.slice(0, 32) + "..."
    );
    console.log("New jti:", newClaims.jti);
  } catch (err) {
    if (
      err instanceof InvalidCredentialsError ||
      err instanceof ForbiddenError ||
      err instanceof TokenInvalidError ||
      err instanceof TokenExpiredError
    ) {
      console.log("Error:", err.message);
    } else {
      console.error("Unexpected error:", err);
    }
  }
}

main();
