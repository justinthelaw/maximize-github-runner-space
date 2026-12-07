import { AsyncLocalStorage } from "node:async_hooks";
import { spawn } from "node:child_process";
import { runCommand, type CommandOptions } from "./command.js";
import type { CommandResult } from "./types.js";

export const WINDOWS_REPARSE_POINT_ATTRIBUTE = 0x400;

export type WindowsFileAttributeRunner = (
  executable: string,
  args: readonly string[],
  options: CommandOptions,
) => Promise<CommandResult>;

export interface WindowsPathStatsLike {
  readonly dev: bigint | number;
  readonly ino: bigint | number;
  readonly size?: bigint | number;
  readonly mtimeNs?: bigint | number;
  readonly fileAttributes?: number;
  isDirectory?(): boolean;
  isFile?(): boolean;
  isSymbolicLink(): boolean;
}

export interface InitialWindowsPathObservation<
  Stats extends WindowsPathStatsLike,
> {
  readonly path: string;
  readonly stats: Stats;
}

export interface StableWindowsPathObservation<
  Stats extends WindowsPathStatsLike,
> extends InitialWindowsPathObservation<Stats> {
  readonly fileAttributes: number;
}

export type WindowsPathIdentityComparator<Stats extends WindowsPathStatsLike> =
  (path: string, before: Stats, after: Stats) => boolean;

const TRUSTED_WINDOWS_POWERSHELL =
  "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const WINDOWS_FILE_ATTRIBUTE_FAILURE_PREFIX = "maximize-space-probe-error:";
const PROBE_PROGRESS_PREFIX = "maximize-space-probe-progress:";
const PROBE_PROGRESS =
  /^maximize-space-probe-progress:(ready|received|decode-[0-9]{1,5}|attribute-[0-9]{1,5}|serialize)$/;
const WINDOWS_FILE_ATTRIBUTE_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$PSModuleAutoLoadingPreference = 'None'",
  `[Console]::Error.WriteLine("${PROBE_PROGRESS_PREFIX}ready")`,
  "while ($null -ne ($encoded = [Console]::In.ReadLine())) {",
  `  [Console]::Error.WriteLine("${PROBE_PROGRESS_PREFIX}received")`,
  "  $stage = 'decode-input'",
  "  try {",
  // Base64 cannot contain commas. This avoids importing PowerShell modules
  // to decode/encode JSON on a cold runner.
  "    $index = 0",
  "    $attributes = @(foreach ($part in $encoded.Split([char]',')) {",
  "      $stage = 'decode-input'",
  `      [Console]::Error.WriteLine("${PROBE_PROGRESS_PREFIX}decode-" + $index)`,
  "      $path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part))",
  "      $stage = 'read-attributes'",
  `      [Console]::Error.WriteLine("${PROBE_PROGRESS_PREFIX}attribute-" + $index)`,
  "      $index++",
  "      [int64][System.IO.File]::GetAttributes([string]$path)",
  "    })",
  "    $stage = 'serialize-output'",
  `    [Console]::Error.WriteLine("${PROBE_PROGRESS_PREFIX}serialize")`,
  "    [Console]::Out.WriteLine('[' + ($attributes -join ',') + ']')",
  "  } catch {",
  `    [Console]::Out.WriteLine("${WINDOWS_FILE_ATTRIBUTE_FAILURE_PREFIX}" + $stage)`,
  "  }",
  "}",
].join("\n");
const WINDOWS_FILE_ATTRIBUTE_COMMAND = Buffer.from(
  WINDOWS_FILE_ATTRIBUTE_SCRIPT,
  "utf16le",
).toString("base64");

const WINDOWS_FILE_ATTRIBUTE_ARGS = [
  "-NoLogo",
  "-NoProfile",
  "-NonInteractive",
  "-InputFormat",
  "Text",
  "-OutputFormat",
  "Text",
  "-EncodedCommand",
  WINDOWS_FILE_ATTRIBUTE_COMMAND,
];
const PROBE_TIMEOUT_MS = 30_000;
const MAX_PROBE_OUTPUT = 2 * 1024 * 1024;
const attributeSession = new AsyncLocalStorage<
  (input: string) => Promise<CommandResult>
>();

/**
 * Reuse the trusted process, not its observations. Each request still obtains
 * fresh attributes between the caller's identity checks.
 */
export async function withWindowsFileAttributeSession<T>(
  work: () => Promise<T>,
): Promise<T> {
  if (process.platform !== "win32") return await work();
  const child = spawn(TRUSTED_WINDOWS_POWERSHELL, WINDOWS_FILE_ATTRIBUTE_ARGS, {
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
    shell: false,
  });
  let pending: ((result: CommandResult) => void) | undefined;
  let failure: CommandResult | undefined;
  let stdout = "";
  let stderrLength = 0;
  let stderr = "";
  let hasStarted = false;
  let progress = "";

  const fail = (
    exitCode: number,
    truncated: "stdout" | "stderr" | undefined = undefined,
  ): void => {
    if (failure !== undefined) return;
    failure = {
      exitCode,
      stdout: "",
      stderr: exitCode === 124 ? progress : "",
      ...(truncated === "stdout" ? { stdoutTruncated: true } : {}),
      ...(truncated === "stderr" ? { stderrTruncated: true } : {}),
    };
    pending?.(failure);
    child.kill();
    child.stdin.destroy();
    child.stdout.destroy();
    child.stderr.destroy();
    child.unref();
  };

  child.on("error", () => fail(127));
  child.on("close", (code) => fail(code || 1));
  child.stdin.on("error", () => fail(1));
  child.stderr.on("data", (chunk: Buffer) => {
    stderrLength += chunk.length;
    if (stderrLength > MAX_PROBE_OUTPUT) {
      fail(1, "stderr");
      return;
    }
    stderr += chunk.toString("ascii");
    const lines = stderr.split("\n");
    stderr = lines.pop() ?? "";
    for (const line of lines) {
      const marker = PROBE_PROGRESS.exec(line.trimEnd())?.[1];
      if (marker === undefined) continue;
      hasStarted = true;
      progress = marker;
    }
  });
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
    if (failure !== undefined) return;
    stdout += chunk;
    if (stdout.length > MAX_PROBE_OUTPUT) {
      fail(1, "stdout");
      return;
    }
    const newline = stdout.indexOf("\n");
    if (newline < 0) return;
    if (pending === undefined || newline !== stdout.length - 1) {
      fail(1);
      return;
    }
    const response = stdout.slice(0, newline).trimEnd();
    pending({ exitCode: 0, stdout: response, stderr: "" });
  });

  // Inventory may issue parallel requests. Keep one outstanding request so
  // output cannot be associated with the wrong validation.
  let tail = Promise.resolve();
  const read = (input: string): Promise<CommandResult> => {
    const result = tail.then(async () => {
      if (failure !== undefined) return failure;
      return await new Promise<CommandResult>((resolve) => {
        stdout = "";
        progress = hasStarted ? "awaiting-request" : "starting";
        const deadline = setTimeout(() => fail(124), PROBE_TIMEOUT_MS);
        pending = (response) => {
          clearTimeout(deadline);
          pending = undefined;
          resolve(response);
        };
        child.stdin.write(input + "\n");
      });
    });
    tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  };
  try {
    return await attributeSession.run(read, work);
  } finally {
    fail(1);
  }
}

/**
 * Read Windows file attributes without allowing a target path to become code
 * or a command-line option. The executable and script are fixed; paths travel
 * only as JSON data on the child's standard input.
 */
export async function readWindowsFileAttributes(
  paths: readonly string[],
  execute?: WindowsFileAttributeRunner,
): Promise<readonly number[]> {
  if (paths.length === 0) return [];

  const input = paths
    .map((path) => Buffer.from(path, "utf8").toString("base64"))
    .join(",");
  const scoped =
    execute === undefined ? attributeSession.getStore() : undefined;
  const result =
    scoped === undefined
      ? await (execute ?? runCommand)(
          TRUSTED_WINDOWS_POWERSHELL,
          WINDOWS_FILE_ATTRIBUTE_ARGS,
          {
            input,
            silent: true,
            timeoutMs: PROBE_TIMEOUT_MS,
          },
        )
      : await scoped(input);
  const failureStage = new RegExp(
    `^${WINDOWS_FILE_ATTRIBUTE_FAILURE_PREFIX}(decode-input|read-attributes|serialize-output)$`,
  ).exec(result.stdout.trimEnd())?.[1];
  const incompleteReasons = [
    ...(result.exitCode === 0 ? [] : [`exit code ${result.exitCode}`]),
    ...(result.stdoutTruncated === true ? ["stdout truncated"] : []),
    ...(result.stderrTruncated === true ? ["stderr truncated"] : []),
    ...(failureStage === undefined ? [] : [`probe stage ${failureStage}`]),
    ...(result.exitCode === 124 &&
    /^(starting|awaiting-request|ready|received|decode-[0-9]{1,5}|attribute-[0-9]{1,5}|serialize)$/.test(
      result.stderr,
    )
      ? [`last progress ${result.stderr}`]
      : []),
  ];
  if (incompleteReasons.length > 0) {
    throw new Error(
      `Unable to read complete Windows file attributes safely (${incompleteReasons.join(", ")}).`,
    );
  }

  // Windows PowerShell 5.1 can emit bounded startup progress records as
  // CLIXML on stderr even when an encoded command succeeds. Stderr is not the
  // result channel: script failures are terminating, while the stdout payload
  // below must still be a complete, exact attribute array. Truncated stderr
  // remains fatal because its classification would be incomplete.

  let parsed: unknown;
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    throw new Error("Windows file attribute probe returned malformed output.");
  }
  if (
    !Array.isArray(parsed) ||
    parsed.length !== paths.length ||
    parsed.some(
      (value) =>
        typeof value !== "number" || !Number.isSafeInteger(value) || value < 0,
    )
  ) {
    throw new Error("Windows file attribute probe returned malformed output.");
  }
  return parsed;
}

function windowsPathKind(stats: WindowsPathStatsLike): string {
  if (stats.isSymbolicLink()) return "link";
  if (stats.isDirectory?.() === true) return "directory";
  if (stats.isFile?.() === true) return "file";
  return "other";
}

function sameWindowsPathIdentity(
  _path: string,
  before: WindowsPathStatsLike,
  after: WindowsPathStatsLike,
): boolean {
  return before.dev === after.dev && before.ino === after.ino;
}

function validateWindowsFileAttributes(
  paths: readonly string[],
  attributes: readonly number[],
): void {
  if (
    attributes.length !== paths.length ||
    Array.from({ length: paths.length }, (_, index) => attributes[index]).some(
      (value) =>
        typeof value !== "number" || !Number.isSafeInteger(value) || value < 0,
    )
  ) {
    throw new Error("Windows file attribute probe returned malformed output.");
  }
}

/**
 * Complete an explicit-attribute observation without combining pre-probe
 * identity with post-probe filesystem state. Native lstat does not expose the
 * reparse bit, so each awaited attribute batch is sandwiched between stable
 * lstat generations and the post-attribute generation is authoritative.
 */
export async function observeStableWindowsPaths<
  Stats extends WindowsPathStatsLike,
>(
  initial: readonly InitialWindowsPathObservation<Stats>[],
  lstatPath: (path: string) => Promise<Stats>,
  readAttributes: (
    paths: readonly string[],
  ) => Promise<readonly number[]> = readWindowsFileAttributes,
  additionalIdentity: WindowsPathIdentityComparator<Stats> = () => true,
): Promise<readonly StableWindowsPathObservation<Stats>[]> {
  if (initial.length === 0) return [];
  const embedded = initial.map(({ stats }) => stats.fileAttributes);
  if (embedded.every((value): value is number => value !== undefined)) {
    validateWindowsFileAttributes(
      initial.map(({ path }) => path),
      embedded,
    );
    return initial.map(({ path, stats }, index) => ({
      path,
      stats,
      fileAttributes: embedded[index] ?? 0,
    }));
  }

  const paths = initial.map(({ path }) => path);
  const attributes = await readAttributes(paths);
  validateWindowsFileAttributes(paths, attributes);
  const stable: StableWindowsPathObservation<Stats>[] = [];
  for (const [index, before] of initial.entries()) {
    let after: Stats;
    try {
      after = await lstatPath(before.path);
    } catch {
      throw new Error(
        `Windows path changed during file attribute inspection: '${before.path}'.`,
      );
    }
    if (
      windowsPathKind(before.stats) !== windowsPathKind(after) ||
      !sameWindowsPathIdentity(before.path, before.stats, after) ||
      !additionalIdentity(before.path, before.stats, after)
    ) {
      throw new Error(
        `Windows path identity or kind changed during file attribute inspection: '${before.path}'.`,
      );
    }
    stable.push({
      path: before.path,
      stats: after,
      fileAttributes: attributes[index] ?? 0,
    });
  }
  return stable;
}

export function isWindowsReparsePoint(fileAttributes: number): boolean {
  return (fileAttributes & WINDOWS_REPARSE_POINT_ATTRIBUTE) !== 0;
}
