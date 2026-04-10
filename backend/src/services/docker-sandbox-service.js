const path = require("path");
const { spawn } = require("child_process");

const {
  dockerSandboxImage,
  sandboxTimeoutSeconds,
} = require("../config");
const { createError } = require("../lib/http");

const backendRoot = path.join(__dirname, "..", "..");
let sandboxImageReadyPromise = null;

function runDockerCommand(args, label, { allowNonZero = false } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn("docker", args, {
      cwd: backendRoot,
      windowsHide: true,
      env: process.env,
    });

    let stdout = "";
    let stderr = "";

    child.stdout.on("data", chunk => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", chunk => {
      stderr += chunk.toString();
    });

    child.on("error", error => {
      reject(
        createError(
          502,
          `Docker ${label} failed: ${error.message || error}. Ensure Docker Desktop and the daemon are running.`
        )
      );
    });

    child.on("close", exitCode => {
      if (!allowNonZero && exitCode !== 0) {
        reject(
          createError(
            502,
            `Docker ${label} failed with exit code ${exitCode}. ${
              stderr.trim() || stdout.trim() || "No container output was captured."
            }`
          )
        );
        return;
      }

      resolve({
        exitCode,
        stdout,
        stderr,
      });
    });
  });
}

async function ensureDockerSandboxImage() {
  if (!sandboxImageReadyPromise) {
    sandboxImageReadyPromise = (async () => {
      try {
        await runDockerCommand(
          ["image", "inspect", dockerSandboxImage],
          "image lookup"
        );
      } catch {
        await runDockerCommand(
          ["build", "-t", dockerSandboxImage, backendRoot],
          "image build"
        );
      }
    })().catch(error => {
      sandboxImageReadyPromise = null;
      throw error;
    });
  }

  return sandboxImageReadyPromise;
}

function parseRunnerEvents(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean)
    .filter(line => line.startsWith("[runner]\t"))
    .map(line => {
      const parts = line.split("\t");
      return {
        name: parts[1] || "",
        args: parts.slice(2),
      };
    });
}

async function runDockerSandbox(file, extension) {
  await ensureDockerSandboxImage();

  const absoluteFilePath = path.resolve(file.path);
  const inputDirectory = path.dirname(absoluteFilePath);
  const inputFilename = path.basename(absoluteFilePath);
  const result = await runDockerCommand(
    [
      "run",
      "--rm",
      "--network",
      "none",
      "-v",
      `${inputDirectory}:/input:ro`,
      dockerSandboxImage,
      "/run.sh",
      `/input/${inputFilename}`,
      extension,
      String(sandboxTimeoutSeconds),
    ],
    "sandbox run",
    { allowNonZero: true }
  );

  return {
    containerExitCode: result.exitCode,
    stdout: result.stdout,
    stderr: result.stderr,
    combinedOutput: `${result.stdout}\n${result.stderr}`.trim(),
    runnerEvents: parseRunnerEvents(`${result.stdout}\n${result.stderr}`),
  };
}

module.exports = {
  runDockerSandbox,
};
