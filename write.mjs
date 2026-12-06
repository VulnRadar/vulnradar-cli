// Writing a file the user or the machine named, without following a symbolic
// link at that path. A repository can commit `results.sarif` as a link to a file
// elsewhere, and a plain write would overwrite that file.
import { closeSync, constants, lstatSync, openSync, writeFileSync } from "node:fs";

/** Throw when `file` is a symbolic link (or, on Windows, a junction). */
export function refuseSymlink(file) {
  if (lstatSync(file, { throwIfNoEntry: false })?.isSymbolicLink()) {
    throw new Error(
      `${file} is a symbolic link, and the CLI does not write through one.`,
    );
  }
}

/**
 * Write `data` to `file`, creating or replacing it. A link at the path is
 * refused; O_NOFOLLOW, where the system has it, also covers a link put there
 * after the check. A link in a folder on the way is not detected: a path the
 * user gives may legitimately go through one.
 */
export function writeFileNoFollow(file, data) {
  refuseSymlink(file);
  const flags =
    constants.O_WRONLY |
    constants.O_CREAT |
    constants.O_TRUNC |
    (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(file, flags, 0o666);
  try {
    writeFileSync(fd, data);
  } finally {
    closeSync(fd);
  }
}
