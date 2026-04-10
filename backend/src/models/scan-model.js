const { Schema, model, models } = require("mongoose");

const scanSchema = new Schema(
  {
    ownerKind: {
      type: String,
      enum: ["user", "guest"],
      default: "user",
      index: true,
    },
    userId: {
      type: Schema.Types.ObjectId,
      ref: "User",
      required() {
        return this.ownerKind === "user";
      },
      default: null,
      index: true,
    },
    guestIpHash: {
      type: String,
      default: null,
      index: true,
    },
    trialAccessHash: {
      type: String,
      default: null,
    },
    type: {
      type: String,
      enum: ["file", "url"],
      required: true,
      index: true,
    },
    status: {
      type: String,
      enum: ["queued", "processing", "completed", "failed"],
      default: "queued",
      index: true,
    },
    category: {
      type: String,
      required: true,
    },
    title: {
      type: String,
      required: true,
    },
    target: {
      type: String,
      required: true,
    },
    verdict: {
      type: String,
      default: null,
    },
    confidence: {
      type: Number,
      default: 0,
    },
    summary: {
      type: String,
      default: "",
    },
    error: {
      type: String,
      default: null,
    },
    details: {
      type: Schema.Types.Mixed,
      default: null,
    },
    uploadedFile: {
      originalName: String,
      storedName: String,
      path: String,
      size: Number,
      deletedAt: {
        type: Date,
        default: null,
      },
    },
    startedAt: {
      type: Date,
      default: null,
    },
    completedAt: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: true,
    versionKey: false,
  }
);

scanSchema.index({ userId: 1, createdAt: -1 });
scanSchema.index({ type: 1, status: 1, createdAt: 1 });
scanSchema.index({ ownerKind: 1, guestIpHash: 1, createdAt: -1 });

module.exports = {
  ScanModel: models.Scan || model("Scan", scanSchema),
};
