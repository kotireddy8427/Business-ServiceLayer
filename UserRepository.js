// UserRepository: In-memory demo user store
// In production, replace this with a real database integration (e.g., MongoDB, PostgreSQL)
const bcrypt = require("bcrypt");

// Demo users (plain passwords, will be hashed on first use)
const demoUsers = [
  {
    id: 1,
    username: "user1",
    password: "password1", // will be hashed
    roles: ["USER"],
  },
  {
    id: 2,
    username: "admin",
    password: "adminpass", // will be hashed
    roles: ["ADMIN", "USER"],
  },
];

let initialized = false;

// Hash passwords on first use
async function initialize() {
  if (initialized) return;
  for (const user of demoUsers) {
    if (!user.password.startsWith("$2b$")) {
      user.password = await bcrypt.hash(user.password, 10);
    }
  }
  initialized = true;
}

const UserRepository = {
  /**
   * Find user by username
   * @param {string} username
   * @returns {Promise<Object|null>}
   */
  async findByUsername(username) {
    await initialize();
    return demoUsers.find((u) => u.username === username) || null;
  },

  /**
   * Find user by ID
   * @param {number} id
   * @returns {Promise<Object|null>}
   */
  async findById(id) {
    await initialize();
    return demoUsers.find((u) => u.id === id) || null;
  },
};

module.exports = UserRepository;
