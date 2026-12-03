import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { DEFAULT_CONFIG } from "../src/config.js";
import { parseShellCommands } from "../src/guard/shell-parse.js";
import { commandContexts, extractShellMutationTargets } from "../src/guard/shell-targets.js";
import { isInsideWorkspace } from "../src/guard/paths.js";
import { evaluateCommand } from "../src/guard/rules.js";
import { capturePreToolSnapshot, restoreSnapshot } from "../src/snapshot/store.js";

const redirections = [">", ">>", "1>>", "2>", "&>", ">|", "*>", "2>>"];
const samples: Array<[string, string[]]> = [
  ...redirections.flatMap((op) => [
    [`echo x ${op} note.txt`, ["note.txt"]],
    [`echo x ${op}note.txt`, ["note.txt"]],
    [`echo x ${op}"space name.txt"`, ["space name.txt"]],
    [`echo x ${op} note.txt; echo y > next.txt`, ["next.txt", "note.txt"]],
  ] as Array<[string, string[]]>),
  ...["tee", "tee -a", "tee --append"].flatMap((tool) => [
    [`echo hello | ${tool} note.txt`, ["note.txt"]],
    [`echo hello | ${tool} note.txt next.txt`, ["next.txt", "note.txt"]],
  ] as Array<[string, string[]]>),
  ...["Set-Content", "Add-Content", "Out-File", "sc", "ac"].flatMap((tool) => [
    [`${tool} -Path note.txt -Value hello`, ["note.txt"]],
    [`${tool} -LiteralPath "space name.txt" -Encoding utf8`, ["space name.txt"]],
    [`${tool} -Enc utf8 -Path note.txt`, ["note.txt"]],
  ] as Array<[string, string[]]>),
  ...["Remove-Item", "ri", "del", "erase", "rd", "rm"].map((tool) =>
    [`${tool} note.txt`, ["note.txt"]] as [string, string[]]),
  ...["cp -af", "Copy-Item", "cpi", "install -m 644"].flatMap((tool) => [
    [`${tool} source.txt copied.txt`, ["copied.txt"]],
    [`${tool} source.txt folder`, ["folder/source.txt"]],
  ] as Array<[string, string[]]>),
  ...["mv -f", "mi", "Move-Item"].flatMap((tool) => [
    [`${tool} source.txt moved.txt`, ["moved.txt", "source.txt"]],
    [`${tool} source.txt folder`, ["folder/source.txt", "source.txt"]],
  ] as Array<[string, string[]]>),
  ...["ren", "rni", "Rename-Item"].map((tool) =>
    [`${tool} -Path folder/leaf.txt -NewName renamed.txt`, ["folder/leaf.txt", "folder/renamed.txt"]] as [string, string[]]),
  ["sed -i.bak 's/a/b/' note.txt", ["note.txt", "note.txt.bak"]],
  ["sed -i '' 's/a/b/' note.txt", ["note.txt"]],
  ["sed -i .backup 's/a/b/' note.txt", ["note.txt", "note.txt.backup"]],
  ["sed --in-place=.old -e 's/a/b/' note.txt", ["note.txt", "note.txt.old"]],
  ["sed -ne 's/a/b/' -i note.txt", ["note.txt"]],
  ["perl -pi -e 's/a/b/' note.txt", ["note.txt"]],
  ["perl -pi.old -e 's/a/b/' note.txt", ["note.txt", "note.txt.old"]],
  ["truncate -s 0 note.txt", ["note.txt"]],
  ["truncate --size=0 note.txt next.txt", ["next.txt", "note.txt"]],
  ["(echo x > a.txt) && sed -i 's/a/b/' note.txt", ["a.txt", "note.txt"]],
  ["cd folder && sed -i 's/a/b/' leaf.txt", ["folder/leaf.txt"]],
  ["cp -t folder source.txt", ["folder/source.txt"]],
  ["echo hello 2>&1 > note.txt", ["note.txt"]],
  ["echo hello > ../outside.txt", []],
  ...["npm test", "git status", "rg -n words", "node dist/cli.mjs --help", "echo foo", 'echo "> ignored.txt"'].map(
    (command) => [command, []] as [string, string[]]),
];

test("snapshot target matrix covers at least 80 supported and benign commands", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-shell-fixtures-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const cwd = path.join(tmp, "workspace");
  fs.mkdirSync(path.join(cwd, "folder"), { recursive: true });
  fs.writeFileSync(path.join(cwd, "source.txt"), "fixture");
  fs.writeFileSync(path.join(cwd, "folder", "leaf.txt"), "fixture");
  const ctx = { cwd, workspacePaths: [cwd], homeDir: tmp, env: {} };
  const targets = (command: string) => [...new Set(Array.from(commandContexts(parseShellCommands(command), ctx))
    .flatMap(({ cmd, ctx: segment }) => extractShellMutationTargets(cmd, segment).snapshotCandidates)
    .map((file) => path.relative(cwd, file).replaceAll(path.sep, "/")))].sort();
  assert.ok(samples.length >= 80);
  for (const [command, expected] of samples) assert.deepEqual(targets(command), expected, command);
  const encoded = Buffer.from("Set-Content -Path note.txt -Value hello", "utf16le").toString("base64");
  assert.deepEqual(targets(`powershell -EncodedCommand ${encoded}`), ["note.txt"]);
  for (const [command, expected] of samples.slice(-6)) {
    assert.deepEqual(expected, []);
    assert.equal(evaluateCommand(command, ctx), null, command);
  }
});

test("Windows path matching folds case and workspace escapes stay outside", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-shell-containment-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const win = { cwd: "Z:/Fixture/Workspace", workspacePaths: ["Z:/Fixture/Workspace"], homeDir: "Z:/Fixture", platform: "win32" as const };
  assert.equal(isInsideWorkspace("z:/fixture/workspace/Note.txt", win), true);
  assert.equal(isInsideWorkspace("../outside.txt", win), false);
  const cwd = path.join(tmp, "workspace");
  const outside = path.join(tmp, "outside");
  const link = path.join(cwd, "linked");
  fs.mkdirSync(cwd);
  fs.mkdirSync(outside);
  const ctx = { cwd, workspacePaths: [cwd], homeDir: tmp, env: {} };
  try {
    fs.symlinkSync(outside, link, process.platform === "win32" ? "junction" : "dir");
  } catch (error) {
    if (!["EPERM", "EACCES", "ENOSYS"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error;
    const real = fs.realpathSync.native;
    t.mock.method(fs.realpathSync, "native", (name: string) => name === link ? real(outside) : real(name));
  }
  assert.equal(isInsideWorkspace("linked/file.txt", ctx), false);
  assert.deepEqual(extractShellMutationTargets(parseShellCommands("echo x > linked/file.txt")[0]!, ctx).snapshotCandidates, []);
});

test("Windows 8.3 short workspace paths match native realpath expansion", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-short-path-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const longDir = path.join(tmp, "runneradmin", "workspace");
  const shortAlias = path.join(tmp, "RUNNER~1", "workspace");
  fs.mkdirSync(longDir, { recursive: true });
  fs.mkdirSync(shortAlias, { recursive: true });
  const real = fs.realpathSync.native ?? fs.realpathSync;
  t.mock.method(fs.realpathSync, "native", (target: string) => {
    const resolved = real(target);
    return resolved.replace(/RUNNER~1/g, "runneradmin");
  });
  const ctx = { cwd: shortAlias, workspacePaths: [shortAlias], homeDir: tmp, env: {} };
  assert.equal(isInsideWorkspace("note.txt", ctx), true);
  assert.equal(isInsideWorkspace("../outside.txt", ctx), false);
});

test("shell restoration deletes a recorded new file and refuses later directory contents", (t) => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-shell-restore-"));
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));
  const cwd = path.join(tmp, "workspace");
  fs.mkdirSync(cwd);
  const dataDir = path.join(tmp, "data");
  const ctx = { cwd, workspacePaths: [cwd], homeDir: tmp, env: {} };
  const snap = capturePreToolSnapshot({
    toolName: "run_command", commandLine: 'echo x >"added file.txt" > other.txt', fileTargets: [],
    config: DEFAULT_CONFIG, dataDir, ctx,
  });
  assert.ok(snap);
  const newPath = path.join(cwd, "added file.txt");
  fs.writeFileSync(newPath, "fixture");
  const conflict = path.join(cwd, "other.txt");
  fs.mkdirSync(conflict);
  fs.writeFileSync(path.join(conflict, "later.txt"), "preserve");
  assert.throws(() => restoreSnapshot(cwd, dataDir, snap, { homeDir: tmp }), /no longer a regular file/);
  assert.equal(fs.readFileSync(newPath, "utf8"), "fixture");
  const result = restoreSnapshot(cwd, dataDir, snap, { file: "added file.txt", homeDir: tmp });
  assert.deepEqual(result.deleted, ["added file.txt"]);
  assert.equal(fs.existsSync(newPath), false);
  assert.equal(fs.readFileSync(path.join(conflict, "later.txt"), "utf8"), "preserve");
});
