const router = require("express").Router();
const authController = require("../app/controllers/AuthController");
const rateLimit = require("express-rate-limit");
const Redis = require("ioredis");
const redisClient = new Redis();
const bcrypt = require("bcrypt");

// Brute-force protection
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 phút
  max: 5, // tối đa 5 lần đăng nhập sai
  message: "Quá nhiều lần đăng nhập sai, vui lòng thử lại sau.",
});

// Caching user info
async function getUserFromCache(username) {
  const cachedUser = await redisClient.get(`user:${username}`);
  if (cachedUser) return JSON.parse(cachedUser);
  // Nếu chưa có cache, truy vấn DB và cache lại
  const user = await authController.findUser(username);
  if (user)
    await redisClient.set(`user:${username}`, JSON.stringify(user), "EX", 3600);
  return user;
}

router.post("/login", loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  const user = await getUserFromCache(username);
  if (!user)
    return res.status(401).json({ message: "Sai tài khoản hoặc mật khẩu" });
  const match = await bcrypt.compare(password, user.password);
  if (!match)
    return res.status(401).json({ message: "Sai tài khoản hoặc mật khẩu" });

  // Lưu session vào Redis
  await redisClient.set(
    `session:${req.sessionID}`,
    JSON.stringify({ userId: user._id }),
    "EX",
    3600
  );

  res.json({ message: "Đăng nhập thành công" });
});

router.get("/logout", async (req, res) => {
  await redisClient.del(`session:${req.sessionID}`);
  req.session.destroy();
  res.json({ message: "Đã đăng xuất" });
});

module.exports = router;
