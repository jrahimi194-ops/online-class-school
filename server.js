
const express = require("express");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");
const {
  AccessToken,
  RoomServiceClient,
  TrackSource
} = require("livekit-server-sdk");

const app = express();

app.use(express.json({ limit: "20kb" }));
app.use(express.static("public"));

const {
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  ADMIN_SETUP_KEY,
  LIVEKIT_API_KEY,
  LIVEKIT_API_SECRET,
  LIVEKIT_URL
} = process.env;

const required = [
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  SUPABASE_SERVICE_ROLE_KEY,
  ADMIN_SETUP_KEY
];

if (required.some(value => !value)) {
  console.error("Server environment variables are incomplete");
  process.exit(1);
}

const db = createClient(
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  }
);

const authClient = createClient(
  SUPABASE_URL,
  SUPABASE_ANON_KEY,
  {
    auth: {
      persistSession: false,
      autoRefreshToken: false
    }
  }
);

// ابزارهای کمکی

function safeEqual(a, b) {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));

  return (
    x.length === y.length &&
    crypto.timingSafeEqual(x, y)
  );
}

function validUsername(username) {
  return (
    typeof username === "string" &&
    /^[a-zA-Z0-9_]{3,32}$/.test(username)
  );
}

function accountEmail(username) {
  return (
    username.toLowerCase() +
    "@accounts.online-class-school.example.com"
  );
}

function validFullName(name) {
  return (
    typeof name === "string" &&
    name.trim().length >= 2 &&
    name.trim().length <= 100
  );
}

function validClassCode(code) {
  return (
    typeof code === "string" &&
    /^[A-Z0-9]{4,12}$/i.test(code.trim())
  );
}

function liveKitReady() {
  return Boolean(
    LIVEKIT_URL &&
    LIVEKIT_API_KEY &&
    LIVEKIT_API_SECRET
  );
}

function getToday() {
  return new Date().toISOString().slice(0, 10);
}

// بررسی ورود کاربر

async function requireUser(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({
        error: "ابتدا وارد حساب شوید"
      });
    }

    const { data, error } = await db.auth.getUser(token);

    if (error || !data.user) {
      return res.status(401).json({
        error: "نشست معتبر نیست"
      });
    }

    const { data: profile, error: profileError } = await db
      .from("profiles")
      .select("id, full_name, username, role")
      .eq("id", data.user.id)
      .single();

    if (profileError || !profile) {
      return res.status(403).json({
        error: "حساب کاربری مجاز نیست"
      });
    }

    req.user = data.user;
    req.profile = profile;

    next();

  } catch (error) {
    console.error("Authentication error:", error.message);

    return res.status(500).json({
      error: "خطای بررسی حساب کاربری"
    });
  }
}

function requireAdmin(req, res, next) {
  if (req.profile.role !== "admin") {
    return res.status(403).json({
      error: "فقط مدیر مدرسه مجاز است"
    });
  }

  next();
}

async function getTeacher(req) {
  const { data, error } = await db
    .from("teachers")
    .select("id")
    .eq("auth_user_id", req.user.id)
    .single();

  if (error || !data) {
    return null;
  }

  return data;
}

async function getTeacherClass(req, classCode) {
  const teacher = await getTeacher(req);

  if (!teacher) {
    return null;
  }

  const { data, error } = await db
    .from("classes")
    .select("id, class_name, class_code")
    .eq("class_code", classCode.trim().toUpperCase())
    .eq("teacher_id", teacher.id)
    .single();

  if (error || !data) {
    return null;
  }

  return data;
}

// صفحه اصلی

app.get("/", (req, res) => {
  res.sendFile(__dirname + "/public/index.html");
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok"
  });
});

// ساخت اولین حساب مدیر

app.post("/setup/admin", async (req, res) => {
  let createdUserId;

  try {
    if (!safeEqual(req.body.setupKey, ADMIN_SETUP_KEY)) {
      return res.status(403).json({
        error: "کلید راه‌اندازی نادرست است"
      });
    }

    const { data: existing, error: existingError } = await db
      .from("profiles")
      .select("id")
      .eq("role", "admin")
      .limit(1);

    if (existingError) throw existingError;

    if (existing && existing.length > 0) {
      return res.status(409).json({
        error: "مدیر قبلاً ساخته شده است"
      });
    }

    const { fullName, username, password } = req.body;

    if (
      !validFullName(fullName) ||
      !validUsername(username) ||
      typeof password !== "string" ||
      password.length < 12
    ) {
      return res.status(400).json({
        error: "نام کامل، نام کاربری معتبر و رمز حداقل ۱۲ حرفی لازم است"
      });
    }

    const { data, error } = await db.auth.admin.createUser({
      email: accountEmail(username),
      password,
      email_confirm: true
    });

    if (error) throw error;

    createdUserId = data.user.id;

    const { error: insertError } = await db
      .from("profiles")
      .insert({
        id: createdUserId,
        full_name: fullName.trim(),
        username: username.toLowerCase(),
        role: "admin"
      });

    if (insertError) throw insertError;

    return res.status(201).json({
      message: "حساب مدیر ساخته شد. اکنون می‌توانید وارد شوید."
    });

  } catch (error) {
    if (createdUserId) {
      await db.auth.admin.deleteUser(createdUserId);
    }

    console.error("Admin setup failed:", error.message);

    return res.status(500).json({
      error: "ساخت حساب مدیر انجام نشد"
    });
  }
});

// ورود مدیر یا معلم

app.post("/auth/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    if (
      !validUsername(username) ||
      typeof password !== "string" ||
      !password
    ) {
      return res.status(400).json({
        error: "نام کاربری یا رمز لازم است"
      });
    }

    const { data, error } = await authClient.auth.signInWithPassword({
      email: accountEmail(username),
      password
    });

    if (error || !data.user || !data.session) {
      return res.status(401).json({
        error: "نام کاربری یا رمز اشتباه است"
      });
    }

    const { data: profile, error: profileError } = await db
      .from("profiles")
      .select("full_name, username, role")
      .eq("id", data.user.id)
      .single();

    if (profileError || !profile) {
      return res.status(403).json({
        error: "حساب کاربری مجاز نیست"
      });
    }

    return res.json({
      access_token: data.session.access_token,
      user: profile
    });

  } catch (error) {
    console.error("Login failed:", error.message);

    return res.status(500).json({
      error: "خطا در ورود"
    });
  }
});

// اطلاعات حساب فعلی

app.get("/auth/me", requireUser, (req, res) => {
  res.json({
    user: req.profile
  });
});

// ساخت حساب معلم توسط مدیر

app.post(
  "/admin/teachers",
  requireUser,
  requireAdmin,
  async (req, res) => {
    let createdUserId;

    try {
      const { fullName, username, password } = req.body;

      if (
        !validFullName(fullName) ||
        !validUsername(username) ||
        typeof password !== "string" ||
        password.length < 12
      ) {
        return res.status(400).json({
          error: "نام کامل، نام کاربری معتبر و رمز حداقل ۱۲ حرفی لازم است"
        });
      }

      const { data, error } = await db.auth.admin.createUser({
        email: accountEmail(username),
        password,
        email_confirm: true
      });

      if (error) throw error;

      createdUserId = data.user.id;

      const { error: profileError } = await db
        .from("profiles")
        .insert({
          id: createdUserId,
          full_name: fullName.trim(),
          username: username.toLowerCase(),
          role: "teacher"
        });

      if (profileError) throw profileError;

      const { error: teacherError } = await db
        .from("teachers")
        .insert({
          auth_user_id: createdUserId,
          full_name: fullName.trim(),
          username: username.toLowerCase()
        });

      if (teacherError) throw teacherError;

      return res.status(201).json({
        message: "حساب معلم ساخته شد"
      });

    } catch (error) {
      if (createdUserId) {
        await db
          .from("profiles")
          .delete()
          .eq("id", createdUserId);

        await db.auth.admin.deleteUser(createdUserId);
      }

      console.error("Teacher creation failed:", error.message);

      return res.status(500).json({
        error: "ساخت حساب معلم انجام نشد"
      });
    }
  }
);

// ساخت کلاس توسط معلم

app.post("/classes", requireUser, async (req, res) => {
  try {
    if (req.profile.role !== "teacher") {
      return res.status(403).json({
        error: "فقط معلم می‌تواند کلاس بسازد"
      });
    }

    const { className } = req.body;

    if (
      typeof className !== "string" ||
      !className.trim() ||
      className.trim().length > 100
    ) {
      return res.status(400).json({
        error: "نام معتبر کلاس لازم است"
      });
    }

    const teacher = await getTeacher(req);

    if (!teacher) {
      return res.status(403).json({
        error: "حساب معلم پیدا نشد"
      });
    }

    const classCode = crypto
      .randomBytes(4)
      .toString("hex")
      .toUpperCase();

    const { data, error } = await db
      .from("classes")
      .insert({
        teacher_id: teacher.id,
        class_name: className.trim(),
        class_code: classCode
      })
      .select("id, class_name, class_code")
      .single();

    if (error) throw error;

    return res.status(201).json({
      class: data
    });

  } catch (error) {
    console.error("Class creation failed:", error.message);

    return res.status(500).json({
      error: "ساخت کلاس انجام نشد"
    });
  }
});

// مشاهده دانش‌آموزان کلاس

app.get(
  "/classes/:classCode/students",
  requireUser,
  async (req, res) => {
    try {
      if (req.profile.role !== "teacher") {
        return res.status(403).json({
          error: "فقط معلم مجاز است"
        });
      }

      const classroom = await getTeacherClass(
        req,
        req.params.classCode
      );

      if (!classroom) {
        return res.status(404).json({
          error: "کلاس پیدا نشد"
        });
      }

      const { data: students, error } = await db
        .from("students")
        .select("id, full_name, created_at")
        .eq("class_id", classroom.id)
        .order("created_at", { ascending: true });

      if (error) throw error;

      return res.json({
        class: classroom,
        students: students || []
      });

    } catch (error) {
      console.error("Student list failed:", error.message);

      return res.status(500).json({
        error: "دریافت فهرست دانش‌آموزان انجام نشد"
      });
    }
  }
);

// ثبت حضور و غیاب

app.post(
  "/classes/:classCode/attendance",
  requireUser,
  async (req, res) => {
    try {
      if (req.profile.role !== "teacher") {
        return res.status(403).json({
          error: "فقط معلم مجاز است"
        });
      }

      const { studentId, present } = req.body;

      if (
        typeof studentId !== "string" ||
        typeof present !== "boolean"
      ) {
        return res.status(400).json({
          error: "شناسه دانش‌آموز و وضعیت حضور لازم است"
        });
      }

      const classroom = await getTeacherClass(
        req,
        req.params.classCode
      );

      if (!classroom) {
        return res.status(404).json({
          error: "کلاس پیدا نشد"
        });
      }

      const { data: student, error: studentError } = await db
        .from("students")
        .select("id")
        .eq("id", studentId)
        .eq("class_id", classroom.id)
        .single();

      if (studentError || !student) {
        return res.status(404).json({
          error: "دانش‌آموز در این کلاس پیدا نشد"
        });
      }

      const today = getToday();

      const { data: existing, error: existingError } = await db
        .from("attendance")
        .select("id")
        .eq("student_id", studentId)
        .eq("class_id", classroom.id)
        .eq("attendance_date", today)
        .maybeSingle();

      if (existingError) throw existingError;

      let result;

      if (existing) {
        result = await db
          .from("attendance")
          .update({ present })
          .eq("id", existing.id);
      } else {
        result = await db
          .from("attendance")
          .insert({
            student_id: studentId,
            class_id: classroom.id,
            attendance_date: today,
            present
          });
      }

      if (result.error) throw result.error;

      return res.json({
        message: present
          ? "حضور دانش‌آموز ثبت شد"
          : "غیبت دانش‌آموز ثبت شد"
      });

    } catch (error) {
      console.error("Attendance update failed:", error.message);

      return res.status(500).json({
        error: "ثبت وضعیت حضور و غیاب انجام نشد"
      });
    }
  }
);

// کنترل اجازه میکروفون و دوربین دانش‌آموز در LiveKit

app.post(
  "/classes/:classCode/students/:studentId/permissions",
  requireUser,
  async (req, res) => {
    try {
      if (req.profile.role !== "teacher") {
        return res.status(403).json({
          error: "فقط معلم مجاز است"
        });
      }

      const { microphone, camera } = req.body;

      if (
        typeof microphone !== "boolean" ||
        typeof camera !== "boolean"
      ) {
        return res.status(400).json({
          error: "وضعیت میکروفون و دوربین نامعتبر است"
        });
      }

      if (!liveKitReady()) {
        return res.status(500).json({
          error: "تنظیمات LiveKit کامل نیست"
        });
      }

      const classroom = await getTeacherClass(
        req,
        req.params.classCode
      );

      if (!classroom) {
        return res.status(404).json({
          error: "کلاس پیدا نشد"
        });
      }

      const { data: student, error: studentError } = await db
        .from("students")
        .select("id")
        .eq("id", req.params.studentId)
        .eq("class_id", classroom.id)
        .single();

      if (studentError || !student) {
        return res.status(404).json({
          error: "دانش‌آموز پیدا نشد"
        });
      }

      const roomService = new RoomServiceClient(
        LIVEKIT_URL,
        LIVEKIT_API_KEY,
        LIVEKIT_API_SECRET
      );

      const identity = "student_" + student.id;

      // دانش‌آموز باید ابتدا به کلاس زنده متصل شده باشد
      await roomService.getParticipant(
        classroom.class_code,
        identity
      );

      const sources = [];

      if (microphone) {
        sources.push(TrackSource.MICROPHONE);
      }

      if (camera) {
        sources.push(TrackSource.CAMERA);
      }

      await roomService.updateParticipant(
        classroom.class_code,
        identity,
        undefined,
        {
          canSubscribe: true,
          canPublish: sources.length > 0,
          canPublishSources: sources,
          canPublishData: false
        }
      );

      return res.json({
        message: "مجوزهای دانش‌آموز در LiveKit تغییر کرد",
        microphone,
        camera
      });

    } catch (error) {
      console.error("LiveKit permission error:", error.message);

      return res.status(500).json({
        error: "اعمال مجوز انجام نشد؛ ممکن است دانش‌آموز هنوز متصل نباشد"
      });
    }
  }
);

// ورود دانش‌آموز با کد کلاس

app.post("/students/join", async (req, res) => {
  try {
    const { fullName, classCode } = req.body;

    if (
      !validFullName(fullName) ||
      !validClassCode(classCode)
    ) {
      return res.status(400).json({
        error: "نام معتبر دانش‌آموز و کد کلاس را وارد کنید"
      });
    }

    const { data: classroom, error: classError } = await db
      .from("classes")
      .select("id, class_name, class_code")
      .eq("class_code", classCode.trim().toUpperCase())
      .single();

    if (classError || !classroom) {
      return res.status(404).json({
        error: "کد کلاس معتبر نیست"
      });
    }

    const { data: student, error: studentError } = await db
      .from("students")
      .insert({
        full_name: fullName.trim(),
        class_id: classroom.id
      })
      .select("id, full_name")
      .single();

    if (studentError) throw studentError;

    const { error: attendanceError } = await db
      .from("attendance")
      .insert({
        student_id: student.id,
        class_id: classroom.id,
        attendance_date: getToday(),
        present: true
      });

    if (attendanceError) {
      await db
        .from("students")
        .delete()
        .eq("id", student.id);

      throw attendanceError;
    }

    return res.status(201).json({
      message: "ورود شما ثبت شد",
      student,
      class: classroom
    });

  } catch (error) {
    console.error("Student join failed:", error.message);

    return res.status(500).json({
      error: "ورود دانش‌آموز انجام نشد"
    });
  }
});

// دریافت توکن اتصال دانش‌آموز به کلاس زنده

app.post("/students/token", async (req, res) => {
  try {
    if (!liveKitReady()) {
      return res.status(500).json({
        error: "تنظیمات LiveKit کامل نیست"
      });
    }

    const { studentId, classCode } = req.body;

    if (
      typeof studentId !== "string" ||
      !validClassCode(classCode)
    ) {
      return res.status(400).json({
        error: "اطلاعات ورود کامل نیست"
      });
    }

    const { data: classroom, error: classError } = await db
      .from("classes")
      .select("id, class_code")
      .eq("class_code", classCode.trim().toUpperCase())
      .single();

    if (classError || !classroom) {
      return res.status(404).json({
        error: "کلاس پیدا نشد"
      });
    }

    const { data: student, error: studentError } = await db
      .from("students")
      .select("id, full_name")
      .eq("id", studentId)
      .eq("class_id", classroom.id)
      .single();

    if (studentError || !student) {
      return res.status(403).json({
        error: "دانش‌آموز این کلاس نیست"
      });
    }

    const token = new AccessToken(
      LIVEKIT_API_KEY,
      LIVEKIT_API_SECRET,
      {
        identity: "student_" + student.id,
        name: student.full_name,
        ttl: "2h"
      }
    );

    token.addGrant({
      roomJoin: true,
      room: classroom.class_code,
      canPublish: false,
      canSubscribe: true
    });

    return res.json({
      token: await token.toJwt(),
      serverUrl: LIVEKIT_URL
    });

  } catch (error) {
    console.error("Student token failed:", error.message);

    return res.status(500).json({
      error: "ساخت توکن دانش‌آموز انجام نشد"
    });
  }
});

// دریافت توکن LiveKit برای معلم

app.post("/token", requireUser, async (req, res) => {
  try {
    if (req.profile.role !== "teacher") {
      return res.status(403).json({
        error: "فقط معلم مجاز است"
      });
    }

    if (!liveKitReady()) {
      return res.status(500).json({
        error: "تنظیمات LiveKit کامل نیست"
      });
    }

    const { classCode } = req.body;

    if (!validClassCode(classCode)) {
      return res.status(400).json({
        error: "کد کلاس معتبر نیست"
      });
    }

    const classroom = await getTeacherClass(
      req,
      classCode
    );

    if (!classroom) {
      return res.status(404).json({
        error: "کلاس پیدا نشد"
      });
    }

    const token = new AccessToken(
      LIVEKIT_API_KEY,
      LIVEKIT_API_SECRET,
      {
        identity: req.user.id,
        name: req.profile.full_name,
        ttl: "2h"
      }
    );

    token.addGrant({
      roomJoin: true,
      room: classroom.class_code,
      canPublish: true,
      canSubscribe: true
    });

    return res.json({
      token: await token.toJwt(),
      serverUrl: LIVEKIT_URL
    });

  } catch (error) {
    console.error("Teacher token failed:", error.message);

    return res.status(500).json({
      error: "ساخت توکن انجام نشد"
    });
  }
});

// اجرای سرور

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(
    "Online class server running on port " + PORT
  );
});


