
const express = require("express");
const { AccessToken } = require("livekit-server-sdk");

const app = express();
app.use(express.static("public"));
app.use(express.json());

app.get("/", (req, res) => {
  res.send("کلاس آنلاین مدرسه فعال است");
});

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/token", async (req, res) => {
  try {
    const { roomName, username } = req.body;

    if (!roomName || !username) {
      return res.status(400).json({
        error: "نام کلاس و نام کاربر لازم است"
      });
    }

    const apiKey = process.env.LIVEKIT_API_KEY;
    const apiSecret = process.env.LIVEKIT_API_SECRET;

    if (!apiKey || !apiSecret) {
      return res.status(500).json({
        error: "تنظیمات سرور کامل نیست"
      });
    }

    const token = new AccessToken(apiKey, apiSecret, {
      identity: username,
      ttl: "2h"
    });

    token.addGrant({
      roomJoin: true,
      room: roomName,
      canPublish: false,
      canSubscribe: true
    });

    res.json({
      token: await token.toJwt()
    });
  } catch (error) {
    res.status(500).json({ error: "خطا در ساخت توکن" });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log("Online class server running on " + PORT);
});

