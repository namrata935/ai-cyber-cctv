import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

// Runs a Python script from the repo root with the project's model environment
// (.venv-model, Python 3.12 with the packages from requirements-model.txt).
// The newest system Python often has no TensorFlow/MediaPipe wheels yet, so fall
// back to it only when the venv is missing.
//   node scripts/run-python.mjs <script.py> [args...]
export function runPython(script, scriptArgs = []) {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const venvPython = process.platform === "win32"
    ? join(root, ".venv-model", "Scripts", "python.exe")
    : join(root, ".venv-model", "bin", "python");
  const useVenv = existsSync(venvPython);
  const python = useVenv ? venvPython : process.platform === "win32" ? "py" : "python3";
  const args = !useVenv && process.platform === "win32" ? ["-3"] : [];
  args.push(script, ...scriptArgs);
  if (!useVenv) {
    console.warn("[python] .venv-model not found, using system Python. If imports fail, run:");
    console.warn("  py -3.12 -m venv .venv-model && .venv-model\\Scripts\\python -m pip install -r requirements-model.txt");
  }

  const child = spawn(python, args, {
    cwd: root,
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
  return child;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const [script, ...rest] = process.argv.slice(2);
  if (!script) {
    console.error("usage: node scripts/run-python.mjs <script.py> [args...]");
    process.exit(2);
  }
  runPython(script, rest);
}
