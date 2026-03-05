import express from "express";
import mongoose from "mongoose";
import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import crypto from "crypto";

dotenv.config();

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());

mongoose
  .connect(process.env.MONGO_URI)
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.log("Mongo Error:", err.message));

const userSchema = new mongoose.Schema(
  {
    fullName: { type: String, required: true, trim: true },
    email: { type: String, required: true, unique: true, lowercase: true, trim: true },
    phoneNumber: { type: String, required: true, trim: true },
    passwordHash: { type: String, required: true },
    role: { type: String, enum: ["user", "admin"], default: "user" },
    language: { type: String, enum: ["en", "ar"], default: "en" },
    emailVerified: { type: Boolean, default: false },
  },
  { timestamps: true }
);

const farmSchema = new mongoose.Schema(
  {
    ownerId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    locationText: { type: String, default: "" },
    geo: {
      lat: { type: Number, default: null },
      lng: { type: Number, default: null },
    },
    farmSize: { type: String, required: true, trim: true },
    cropsTypes: { type: String, required: true, trim: true },
    soilType: { type: String, required: true, trim: true },
    irrigationType: { type: String, required: true, trim: true },
  },
  { timestamps: true }
);

const resetSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, lowercase: true, trim: true, index: true },
    code: { type: String, required: true },
    expiresAt: { type: Date, required: true },
    used: { type: Boolean, default: false },
  },
  { timestamps: true }
);

const emailVerifySchema = new mongoose.Schema(
  {
    userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true, index: true },
    token: { type: String, required: true, unique: true, index: true },
    expiresAt: { type: Date, required: true },
    used: { type: Boolean, default: false },
  },
  { timestamps: true }
);

const User = mongoose.model("User", userSchema);
const Farm = mongoose.model("Farm", farmSchema);
const PasswordReset = mongoose.model("PasswordReset", resetSchema);
const EmailVerification = mongoose.model("EmailVerification", emailVerifySchema);

const signToken = (user) => {
  return jwt.sign(
    { userId: user._id.toString(), role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
};

const make5DigitCode = () => Math.floor(10000 + Math.random() * 90000).toString();

const auth = (req, res, next) => {
  const header = req.headers.authorization;
  if (!header) return res.status(401).send("No token");

  const parts = header.split(" ");
  const token = parts.length === 2 ? parts[1] : null;
  if (!token) return res.status(401).send("Invalid token format");

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = decoded.userId;
    req.role = decoded.role;
    next();
  } catch {
    return res.status(401).send("Invalid token");
  }
};

const isAdmin = (req, res, next) => {
  if (req.role !== "admin") return res.status(403).send("Admin only");
  next();
};

app.get("/", (req, res) => {
  res.send("Backend is running");
});

app.post("/auth/register", async (req, res) => {
  try {
    const { fullName, email, phoneNumber, password, confirmPassword, language } = req.body;

    if (!fullName || !email || !phoneNumber || !password || !confirmPassword) {
      return res.status(400).send("Missing required fields");
    }

    if (password !== confirmPassword) {
      return res.status(400).send("Passwords do not match");
    }

    const existing = await User.findOne({ email: email.toLowerCase() });
    if (existing) {
      return res.status(400).send("Email already exists");
    }

    const passwordHash = await bcrypt.hash(password, 10);

    const user = await User.create({
      fullName,
      email: email.toLowerCase(),
      phoneNumber,
      passwordHash,
      role: "user",
      language: language === "ar" ? "ar" : "en",
      emailVerified: false,
    });

    const verifyToken = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);

    await EmailVerification.create({
      userId: user._id,
      token: verifyToken,
      expiresAt,
      used: false,
    });

    res.status(201).json({
      message: "Registered",
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        role: user.role,
        language: user.language,
        emailVerified: user.emailVerified,
      },
      nextStep: "confirm_email",
      debugVerifyToken: process.env.NODE_ENV === "production" ? undefined : verifyToken,
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/auth/verify-email", async (req, res) => {
  try {
    const token = req.query.token?.toString();
    if (!token) return res.status(400).send("Token is required");

    const record = await EmailVerification.findOne({ token, used: false });
    if (!record) return res.status(400).send("Invalid token");
    if (record.expiresAt.getTime() < Date.now()) return res.status(400).send("Token expired");

    const user = await User.findById(record.userId);
    if (!user) return res.status(400).send("Invalid request");

    user.emailVerified = true;
    await user.save();

    record.used = true;
    await record.save();

    res.status(200).json({ message: "Email verified" });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).send("Email and password are required");
    }

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) {
      return res.status(400).send("Wrong email or password");
    }

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) {
      return res.status(400).send("Wrong email or password");
    }

    if (!user.emailVerified) {
      return res.status(403).json({ message: "Email not verified", nextStep: "confirm_email" });
    }

    const token = signToken(user);

    res.status(200).json({
      message: "Logged in",
      token,
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        role: user.role,
        language: user.language,
        emailVerified: user.emailVerified,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/auth/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    if (!email) return res.status(400).send("Email is required");

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(200).json({ message: "Code sent" });

    const code = make5DigitCode();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000);

    await PasswordReset.create({
      email: email.toLowerCase(),
      code,
      expiresAt,
      used: false,
    });

    res.status(200).json({ message: "Code sent" });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/auth/verify-reset-code", async (req, res) => {
  try {
    const { email, code } = req.body;
    if (!email || !code) return res.status(400).send("Email and code are required");

    const record = await PasswordReset.findOne({
      email: email.toLowerCase(),
      code: code.toString(),
      used: false,
    }).sort({ createdAt: -1 });

    if (!record) return res.status(400).send("Invalid code");
    if (record.expiresAt.getTime() < Date.now()) return res.status(400).send("Code expired");

    res.status(200).json({ message: "Code verified" });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/auth/reset-password", async (req, res) => {
  try {
    const { email, code, newPassword, confirmPassword } = req.body;

    if (!email || !code || !newPassword || !confirmPassword) {
      return res.status(400).send("Missing required fields");
    }

    if (newPassword !== confirmPassword) {
      return res.status(400).send("Passwords do not match");
    }

    const record = await PasswordReset.findOne({
      email: email.toLowerCase(),
      code: code.toString(),
      used: false,
    }).sort({ createdAt: -1 });

    if (!record) return res.status(400).send("Invalid code");
    if (record.expiresAt.getTime() < Date.now()) return res.status(400).send("Code expired");

    const user = await User.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(400).send("Invalid request");

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    await user.save();

    record.used = true;
    await record.save();

    res.status(200).json({ message: "Password updated" });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/me", auth, async (req, res) => {
  try {
    const user = await User.findById(req.userId, { passwordHash: 0 });
    if (!user) return res.status(404).send("User not found");

    res.status(200).json({
      user: {
        id: user._id,
        fullName: user.fullName,
        email: user.email,
        phoneNumber: user.phoneNumber,
        role: user.role,
        language: user.language,
        emailVerified: user.emailVerified,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.post("/farm-info", auth, async (req, res) => {
  try {
    const { farmSize, cropsTypes, soilType, irrigationType, locationText, geo } = req.body;

    if (!farmSize || !cropsTypes || !soilType || !irrigationType) {
      return res.status(400).send("Missing required fields");
    }

    const farm = await Farm.findOneAndUpdate(
      { ownerId: req.userId },
      {
        ownerId: req.userId,
        farmSize,
        cropsTypes,
        soilType,
        irrigationType,
        locationText: locationText ?? "",
        geo: geo ?? { lat: null, lng: null },
      },
      { new: true, upsert: true }
    );

    res.status(200).json({
      message: "Farm info saved",
      farm: {
        id: farm._id,
        farmSize: farm.farmSize,
        cropsTypes: farm.cropsTypes,
        soilType: farm.soilType,
        irrigationType: farm.irrigationType,
        locationText: farm.locationText,
        geo: farm.geo,
        createdAt: farm.createdAt,
        updatedAt: farm.updatedAt,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/farm-info", auth, async (req, res) => {
  try {
    const farm = await Farm.findOne({ ownerId: req.userId });
    if (!farm) return res.status(404).send("Farm not found");

    res.status(200).json({
      farm: {
        id: farm._id,
        farmSize: farm.farmSize,
        cropsTypes: farm.cropsTypes,
        soilType: farm.soilType,
        irrigationType: farm.irrigationType,
        locationText: farm.locationText,
        geo: farm.geo,
        createdAt: farm.createdAt,
        updatedAt: farm.updatedAt,
      },
    });
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.get("/admin/users", auth, isAdmin, async (req, res) => {
  try {
    const users = await User.find({}, { passwordHash: 0 });
    res.status(200).json(users);
  } catch (err) {
    res.status(500).json({ message: err.message });
  }
});

app.listen(port, () => {
  console.log(`Server is started on port ${port}`);
});