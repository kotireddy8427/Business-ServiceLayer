// TokenService: Handles JWT issuing, verification, rotation, and revocation
const jwt = require("jsonwebtoken");
const { v4: uuidv4 } = require("uuid");
const { TokenInvalidError, TokenExpiredError } = require("./authErrors");

class TokenService {
  /**
   * @param {string} accessSecret - Secret for access tokens
   * @param {string} refreshSecret - Secret for refresh tokens
   * @param {string|number} accessTtl - Access token TTL (e.g., '15m')
   * @param {string|number} refreshTtl - Refresh token TTL (e.g., '7d')
   */
  constructor(
    accessSecret,
    refreshSecret,
    accessTtl = "15m",
    refreshTtl = "7d"
  ) {
    this.accessSecret = accessSecret;
    this.refreshSecret = refreshSecret;
    this.accessTtl = accessTtl;
    this.refreshTtl = refreshTtl;
    // In-memory blacklist for revoked tokens (by jti)
    this.blacklist = new Set();
  }

  /**
   * Issue access and refresh tokens for a user payload
   * @param {Object} payload - Must include sub (user ID) and roles (array)
   * @returns {Object} { accessToken, refreshToken }
   */
  issueTokens(payload) {
    const accessJti = uuidv4();
    const refreshJti = uuidv4();
    const accessToken = jwt.sign(
      { ...payload, jti: accessJti },
      this.accessSecret,
      { expiresIn: this.accessTtl }
    );
    const refreshToken = jwt.sign(
      { ...payload, jti: refreshJti },
      this.refreshSecret,
      { expiresIn: this.refreshTtl }
    );
    return { accessToken, refreshToken };
  }

  /**
   * Verify access token, check expiration and blacklist
   * @param {string} token
   * @returns {Object} Decoded payload
   * @throws {TokenInvalidError|TokenExpiredError}
   */
  verifyAccess(token) {
    try {
      const payload = jwt.verify(token, this.accessSecret);
      if (this.blacklist.has(payload.jti))
        throw new TokenInvalidError("Token revoked");
      return payload;
    } catch (err) {
      if (err.name === "TokenExpiredError") throw new TokenExpiredError();
      throw new TokenInvalidError();
    }
  }

  /**
   * Verify refresh token, check expiration and blacklist
   * @param {string} token
   * @returns {Object} Decoded payload
   * @throws {TokenInvalidError|TokenExpiredError}
   */
  verifyRefresh(token) {
    try {
      const payload = jwt.verify(token, this.refreshSecret);
      if (this.blacklist.has(payload.jti))
        throw new TokenInvalidError("Token revoked");
      return payload;
    } catch (err) {
      if (err.name === "TokenExpiredError") throw new TokenExpiredError();
      throw new TokenInvalidError();
    }
  }

  /**
   * Revoke a token by its jti (add to blacklist)
   * @param {string} jti
   */
  revokeByJti(jti) {
    this.blacklist.add(jti);
  }

  /**
   * Rotate access token using a valid refresh token
   * @param {string} refreshToken
   * @returns {string} New access token
   * @throws {TokenInvalidError|TokenExpiredError}
   */
  rotateAccess(refreshToken) {
    const payload = this.verifyRefresh(refreshToken);
    // Issue new access token with new jti
    const newJti = uuidv4();
    const accessToken = jwt.sign(
      { sub: payload.sub, roles: payload.roles, jti: newJti },
      this.accessSecret,
      { expiresIn: this.accessTtl }
    );
    return accessToken;
  }
}

module.exports = TokenService;
