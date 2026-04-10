const mongoose = require("mongoose");

const { mongoUri } = require("../config");

async function connectToDatabase() {
  if (mongoose.connection.readyState === 1) {
    return mongoose.connection;
  }

  await mongoose.connect(mongoUri, {
    serverSelectionTimeoutMS: 10000,
  });

  return mongoose.connection;
}

module.exports = {
  connectToDatabase,
  mongoose,
};
