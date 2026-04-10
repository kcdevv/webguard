const fs = require("fs/promises");
const path = require("path");
const { randomUUID } = require("crypto");
const { spawn } = require("child_process");

const { uploadDir } = require("../config");
const { createError } = require("../lib/http");

const ARCHIVE_APPLICATION_EXTENSION_PRIORITY = new Map([
  [".exe", 100],
  [".msi", 95],
  [".scr", 90],
  [".com", 88],
  [".bat", 85],
  [".cmd", 84],
  [".ps1", 83],
  [".hta", 82],
  [".vbs", 80],
  [".vbe", 79],
  [".js", 78],
  [".jse", 77],
  [".wsf", 76],
  [".wsh", 75],
  [".jar", 74],
  [".lnk", 72],
  [".pif", 70],
]);

function getArchiveApplicationPriority(filename, magicLabel = "") {
  const extension = path.extname(String(filename || "")).toLowerCase();
  const extensionPriority =
    ARCHIVE_APPLICATION_EXTENSION_PRIORITY.get(extension) || 0;

  if (
    extensionPriority === 0 &&
    /portable executable|mz executable/i.test(String(magicLabel || ""))
  ) {
    return 98;
  }

  return extensionPriority;
}

function isArchiveApplicationCandidate(entry) {
  return getArchiveApplicationPriority(entry?.relativePath, entry?.magicLabel) > 0;
}

async function runCommand(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      windowsHide: true,
      ...options,
    });

    let stdout = "";
    let stderr = "";

    child.stdout.on("data", chunk => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", chunk => {
      stderr += chunk.toString();
    });
    child.on("error", reject);
    child.on("close", exitCode => {
      if (exitCode !== 0) {
        reject(
          new Error(
            `${command} ${args.join(" ")} failed with exit code ${exitCode}: ${
              stderr.trim() || stdout.trim() || "no error output"
            }`
          )
        );
        return;
      }

      resolve({ stdout, stderr, exitCode });
    });
  });
}

async function extractArchive(zipPath, destinationPath) {
  if (process.platform === "win32") {
    try {
      await runCommand(
        "powershell.exe",
        [
          "-NoProfile",
          "-Command",
          "Expand-Archive -LiteralPath $env:WEBGUARD_ZIP_PATH -DestinationPath $env:WEBGUARD_DEST_PATH -Force",
        ],
        {
          env: {
            ...process.env,
            WEBGUARD_ZIP_PATH: zipPath,
            WEBGUARD_DEST_PATH: destinationPath,
          },
        }
      );
      return;
    } catch (error) {
      throw createError(
        400,
        `Archive extraction failed for "${path.basename(zipPath)}": ${
          error.message || error
        }`
      );
    }
  }

  try {
    await runCommand("unzip", ["-qq", zipPath, "-d", destinationPath]);
  } catch (error) {
    throw createError(
      400,
      `Archive extraction failed for "${path.basename(zipPath)}": ${
        error.message || error
      }`
    );
  }
}

async function readMagicLabel(filePath) {
  let handle;

  try {
    handle = await fs.open(filePath, "r");
    const buffer = Buffer.alloc(16);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    const header = buffer.subarray(0, bytesRead);

    if (header.length >= 2 && header[0] === 0x4d && header[1] === 0x5a) {
      return "MZ executable";
    }
    if (
      header.length >= 4 &&
      header[0] === 0x50 &&
      header[1] === 0x4b &&
      header[2] === 0x03 &&
      header[3] === 0x04
    ) {
      return "ZIP archive";
    }
    if (
      header.length >= 4 &&
      header[0] === 0x25 &&
      header[1] === 0x50 &&
      header[2] === 0x44 &&
      header[3] === 0x46
    ) {
      return "PDF document";
    }
    if (
      header.length >= 4 &&
      header[0] === 0xd0 &&
      header[1] === 0xcf &&
      header[2] === 0x11 &&
      header[3] === 0xe0
    ) {
      return "OLE compound document";
    }
    if (
      header.length >= 4 &&
      header[0] === 0x7f &&
      header[1] === 0x45 &&
      header[2] === 0x4c &&
      header[3] === 0x46
    ) {
      return "ELF executable";
    }
  } catch {}
  finally {
    await handle?.close().catch(() => {});
  }

  return "";
}

async function collectFiles(rootDir, currentDir = rootDir) {
  const entries = await fs.readdir(currentDir, { withFileTypes: true });
  const files = [];

  for (const entry of entries) {
    const absolutePath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(rootDir, absolutePath)));
      continue;
    }

    if (!entry.isFile()) {
      continue;
    }

    const relativePath = path.relative(rootDir, absolutePath);
    const stats = await fs.stat(absolutePath);
    const magicLabel = await readMagicLabel(absolutePath);

    files.push({
      absolutePath,
      relativePath: relativePath.split(path.sep).join("/"),
      name: entry.name,
      extension: path.extname(entry.name).toLowerCase(),
      size: stats.size,
      magicLabel,
      depth:
        relativePath.split(path.sep).filter(Boolean).length - 1,
      isHidden: entry.name.startsWith("."),
      hasDoubleExtension:
        entry.name.split(".").filter(Boolean).length > 2,
    });
  }

  return files;
}

function sortArchiveApplicationCandidates(entries) {
  return [...entries].sort((left, right) => {
    const priorityDelta =
      getArchiveApplicationPriority(right.relativePath, right.magicLabel) -
      getArchiveApplicationPriority(left.relativePath, left.magicLabel);
    if (priorityDelta !== 0) {
      return priorityDelta;
    }

    if (left.depth !== right.depth) {
      return left.depth - right.depth;
    }

    return right.size - left.size;
  });
}

async function inspectArchive(file) {
  const tempDir = path.join(uploadDir, `archive-inspection-${randomUUID()}`);
  await fs.mkdir(tempDir, { recursive: true });

  try {
    await extractArchive(file.path, tempDir);
    const entries = await collectFiles(tempDir);
    const applicationCandidates = sortArchiveApplicationCandidates(
      entries.filter(isArchiveApplicationCandidate)
    );

    return {
      tempDir,
      entries,
      applicationCandidates,
    };
  } catch (error) {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function cleanupArchiveInspection(tempDir) {
  if (!tempDir) {
    return;
  }

  await fs.rm(tempDir, { recursive: true, force: true }).catch(() => {});
}

module.exports = {
  cleanupArchiveInspection,
  getArchiveApplicationPriority,
  inspectArchive,
  isArchiveApplicationCandidate,
};
