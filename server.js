
const express = require("express");
const { AccessToken } = require("livekit-server-sdk");

const app = express();
app.use(express.json());

app.get("/", (req, res) => {
  res.send("سرور کلاس آنلاین مدرسه فعال است");
});

app.post("/token", async (req, res) => {
  try {
    const { roomName, participantName } = req.body;

    if (!roomName || !participantName) {
      return res.status(400).json({
        error: "نام کلاس و نام دانش‌آموز الزامی است"
      });
    }

    const apiKey = process.env.LIVEKIT_API_KEY;
    const apiSecret = process.env.LIVEKIT_API_SECRET;

    if (!apiKey || !apiSecret) {
      return res.status(500).json({
        error: "تنظیمات LiveKit انجام نشده است"
      });
    }

    const token = new AccessToken(apiKey, apiSecret, {
      identity: participantName,
      ttl: "2h"
    });

    token.addGrant({
      roomJoin: true,
      room: roomName,
      canPublish: false,
      canSubscribe: true
    });

    const jwt = await token.toJwt();

    res.json({ token: jwt });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "خطا در ساخت توکن" });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log("School server running on port " + PORT);
});
