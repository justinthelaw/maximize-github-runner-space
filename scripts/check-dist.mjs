import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";

function git(args) {
  const result = spawnSync("git", args, { encoding: "utf8", shell: false });
  if (result.error !== undefined) throw result.error;
  if (result.status !== 0) {
    throw new Error(`git ${args[0]} failed: ${result.stderr.trim()}`);
  }
  return result.stdout.trim();
}

const changed = git(["diff", "--name-status", "--", "dist"]);
const untracked = git([
  "ls-files",
  "--others",
  "--exclude-standard",
  "--",
  "dist",
]);
const differences = [
  !existsSync("dist/index.js") ? "Missing generated dist/index.js" : "",
  changed ? `Changed:\n${changed}` : "",
  untracked ? `Untracked:\n${untracked}` : "",
].filter(Boolean);

if (differences.length !== 0) {
  console.error("Committed dist files do not match a clean build.");
  console.error(differences.join("\n"));
  console.error(
    "Run npm run build, then review and commit the resulting dist changes.",
  );
  process.exitCode = 1;
}
