const mongoose = require("mongoose");

const { hashPassword, issueAuthToken, verifyPassword } = require("../lib/auth");
const { createError, ensure } = require("../lib/http");
const { UserModel } = require("../models/user-model");

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function sanitizeUser(user) {
  if (!user) return null;

  const identifier =
    typeof user.id === "string"
      ? user.id
      : user._id && typeof user._id.toString === "function"
        ? user._id.toString()
        : null;

  return {
    id: identifier,
    name: user.name,
    email: user.email,
    createdAt: user.createdAt ? new Date(user.createdAt).toISOString() : null,
    lastLoginAt: user.lastLoginAt ? new Date(user.lastLoginAt).toISOString() : null,
  };
}

function normalizeEmail(email) {
  return String(email || "").trim().toLowerCase();
}

function validateRegistrationInput({ name, email, password }) {
  ensure(String(name || "").trim().length >= 2, 400, "Name is too short.");
  ensure(EMAIL_PATTERN.test(normalizeEmail(email)), 400, "Provide a valid email.");
  ensure(
    typeof password === "string" &&
      password.length >= 8 &&
      /[A-Z]/.test(password) &&
      /[a-z]/.test(password) &&
      /\d/.test(password),
    400,
    "Password must be at least 8 characters and include upper, lower, and numeric characters."
  );
}

async function registerUser({ name, email, password }) {
  validateRegistrationInput({ name, email, password });

  const normalizedEmail = normalizeEmail(email);

  const existingUser = await UserModel.exists({ email: normalizedEmail });
  if (existingUser) {
    throw createError(409, "An account with that email already exists.");
  }

  let createdUser;

  try {
    createdUser = await UserModel.create({
      name: String(name).trim(),
      email: normalizedEmail,
      passwordHash: hashPassword(password),
      lastLoginAt: new Date(),
    });
  } catch (error) {
    if (error && error.code === 11000) {
      throw createError(409, "An account with that email already exists.");
    }

    throw error;
  }

  return {
    user: sanitizeUser(createdUser),
    token: issueAuthToken({
      id: createdUser.id,
      email: createdUser.email,
      name: createdUser.name,
    }),
  };
}

async function loginUser({ email, password }) {
  const normalizedEmail = normalizeEmail(email);
  ensure(EMAIL_PATTERN.test(normalizedEmail), 400, "Provide a valid email.");
  ensure(typeof password === "string" && password.length > 0, 400, "Password is required.");

  const user = await UserModel.findOne({ email: normalizedEmail });

  if (!user || !verifyPassword(password, user.passwordHash)) {
    throw createError(401, "Invalid email or password.");
  }

  user.lastLoginAt = new Date();
  await user.save();

  return {
    user: sanitizeUser(user),
    token: issueAuthToken({
      id: user.id,
      email: user.email,
      name: user.name,
    }),
  };
}

async function getUserById(userId) {
  if (!mongoose.isValidObjectId(userId)) {
    return null;
  }

  const user = await UserModel.findById(userId).lean();
  return sanitizeUser(user);
}

module.exports = {
  getUserById,
  loginUser,
  registerUser,
  sanitizeUser,
};
