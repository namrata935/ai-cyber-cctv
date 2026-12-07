import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const python = process.platform === "win32" ? "py" : "python3";
const args = process.platform === "win32" ? ["-3"] : [];
args.push("model_server.py");

const child = spawn(python, args, {
  cwd: fileURLToPath(new URL("..", import.meta.url)),
  env: {
    ...process.env,
    KERAS_HOME: process.env.KERAS_HOME ?? join(tmpdir(), ".keras"),
    YOLO_CONFIG_DIR: process.env.YOLO_CONFIG_DIR ?? join(tmpdir(), ".ultralytics"),
    MPLCONFIGDIR: process.env.MPLCONFIGDIR ?? tmpdir(),
  },
  stdio: "inherit",
});

child.on("error", (error) => {
  console.error(`Could not start Python (${python}): ${error.message}`);
  process.exitCode = 1;
});

child.on("exit", (code, signal) => {
  process.exitCode = code ?? (signal ? 1 : 0);
});
