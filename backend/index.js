const { createApp } = require("./src/app");
const { port } = require("./src/config");
const { connectToDatabase } = require("./src/lib/database");
const { bootstrapFileScanQueue } = require("./src/services/file-scan-queue-service");

async function start() {
  await connectToDatabase();
  await bootstrapFileScanQueue();

  const app = createApp();

  app.listen(port, () => {
    console.log(`WebGuard API running on http://localhost:${port}`);
  });
}

start().catch(error => {
  console.error("Failed to start WebGuard:", error);
  process.exit(1);
});
