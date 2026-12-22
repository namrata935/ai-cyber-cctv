import { runPython } from "./run-python.mjs";

runPython("model_server.py", process.argv.slice(2));
