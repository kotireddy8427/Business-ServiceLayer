// AuthService: Handles authentication and authorization logic
const bcrypt = require("bcrypt");
const UserRepository = require("./UserRepository");
const { InvalidCredentialsError, ForbiddenError } = require("./authErrors");

class AuthService {
  /**
   * @param {TokenService} tokenService - Handles JWT issuing/verification
   * @param {Function} [passwordPolicy] - Optional password policy function (password => boolean)
   */
  constructor(tokenService, passwordPolicy) {
    this.tokenService = tokenService;
    this.passwordPolicy = passwordPolicy;
  }

  /**
   * Login: verify user, check password, enforce policy, issue tokens
   * @param {string} username
   * @param {string} password
   * @returns {Promise<{ user: Object, accessToken: string, refreshToken: string }>}
   */
  async login(username, password) {
    const user = await UserRepository.findByUsername(username);
    if (!user) throw new InvalidCredentialsError("User not found");
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) throw new InvalidCredentialsError("Invalid password");
    if (this.passwordPolicy && !this.passwordPolicy(password)) {
      throw new InvalidCredentialsError("Password does not meet policy");
    }
    // Issue tokens
    const { accessToken, refreshToken } = this.tokenService.issueTokens({
      sub: user.id,
      roles: user.roles,
    });
    // Return safe user object (no password)
    const safeUser = {
      id: user.id,
      username: user.username,
      roles: user.roles,
    };
    return { user: safeUser, accessToken, refreshToken };
  }

  /**
   * Logout: revoke access token by jti
   * @param {string} accessToken
   */
  logout(accessToken) {
    const claims = this.tokenService.verifyAccess(accessToken);
    this.tokenService.revokeByJti(claims.jti);
  }

  /**
   * Validate access token and return claims
   * @param {string} accessToken
   * @returns {Object} claims
   */
  validateToken(accessToken) {
    return this.tokenService.verifyAccess(accessToken);
  }

  /**
   * Check if claims include all required roles
   * @param {Object} claims
   * @param {string[]} requiredRoles
   * @throws {ForbiddenError}
   */
  authorizeClaims(claims, requiredRoles) {
    if (!requiredRoles || requiredRoles.length === 0) return;
    const userRoles = claims.roles || [];
    const missing = requiredRoles.filter((r) => !userRoles.includes(r));
    if (missing.length) throw new ForbiddenError("Missing required roles");
  }

  /**
   * Validate token and authorize required roles
   * @param {string} accessToken
   * @param {string[]} requiredRoles
   * @returns {Object} claims
   * @throws {ForbiddenError|InvalidCredentialsError}
   */
  validateAndAuthorize(accessToken, requiredRoles) {
    const claims = this.validateToken(accessToken);
    this.authorizeClaims(claims, requiredRoles);
    return claims;
  }

  /**
   * Rotate access token using a valid refresh token
   * @param {string} refreshToken
   * @returns {string} new access token
   */
  rotateAccess(refreshToken) {
    return this.tokenService.rotateAccess(refreshToken);
  }
}

module.exports = AuthService;
