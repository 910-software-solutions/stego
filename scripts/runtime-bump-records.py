#!/usr/bin/env python3
"""runtime-bump-records.py writes the records of a runtime bump for scripts/runtime-bump.sh: a new entry of
internal/migrationidentity/migration_identity.go and a new row of docs/upgrade.md.

runtime-bump.sh runs it from the root of the checkout with the environment OLD_VERSION, OLD_SUM, NEW_VERSION,
NEW_SUM, OLD_REST, NEW_REST, NEW_BROWSER and NOTE. It writes nothing unless the migration identity has exactly one
entry for OLD_VERSION and docs/upgrade.md exactly one runtime row for OLD_REST: a row of OLD_REST whose text names
"Runtime OLD_VERSION". A release may have more rows, such as the note of a security fix; the new row goes after the
last row of OLD_REST, so the rows of a release stay together, and the other rows of a release stay as they are.

A change that lands before the bump cannot know its version, so its row names "the next stego release" in each version
column. The bump gives each such row the new versions and puts it after the new runtime row, in the order of the file.
It writes nothing while a page of docs/ still says "the next stego release" in its text, or that a version follows in
the bump: a reader of the release cannot tell which version that is.

Each row of the table of versions has an Action, which is "None." when a reader has nothing to do. The bump writes
"None.", because a change of a test needs no action; whoever bumps for another change writes what to do. It writes
nothing while a row has no Action.
"""

import os
from pathlib import Path
import re
import sys
import textwrap


class BumpError(Exception):
    """A record that the bump cannot place; the message says which."""


def migration_identity(text, old_version, old_sum, new_version, new_sum, note):
    """Give the text of migration_identity.go with the entry of new_version after the one of old_version."""
    anchor = '\t"%s": "%s",\n' % (old_version, old_sum)
    if text.count(anchor) != 1:
        raise BumpError("has no single entry for %s" % old_version)
    comment = "%s is %s with %s; no package source changes. Parts and WorkerParts are those of %s." % (
        new_version, old_version, note, old_version)
    entry = "".join("\t// %s\n" % line for line in textwrap.wrap(comment, 112))
    entry += '\t"%s": "%s",\n' % (new_version, new_sum)
    return text.replace(anchor, anchor + entry)


NEXT = "the next stego release"
NEXT_ROW = "| " + " | ".join([NEXT] * 3) + " |"
# A line break can stand between two words of the text.
UNNAMED = re.compile(r"next\s+stego\s+release|versions?\s+follows?\s+in\s+(?:the|its)\s+bump", re.IGNORECASE)


def unnamed(path, text):
    """Give path:line of each place where the text names a version that no reader can look up."""
    return ["%s:%d" % (path, text.count("\n", 0, found.start()) + 1) for found in UNNAMED.finditer(text)]


TABLE = "| rest-crud |"
# A | in a span of code, or after a backslash, is text and not the end of a cell.
CELL_TEXT = re.compile(r"`[^`]*`|\\.")


def without_action(path, text):
    """Give path:line of each row of the table of versions whose fifth cell, the Action, is missing or empty."""
    lines = text.split("\n")
    at = next((i for i, line in enumerate(lines) if line.startswith(TABLE)), len(lines))
    places = []
    while at < len(lines) and lines[at].startswith("|"):
        cells = CELL_TEXT.sub("x", lines[at]).split("|")[1:-1]
        if len(cells) != 5 or not cells[4].strip():
            places.append("%s:%d" % (path, at + 1))
        at += 1
    return places


def upgrade_rows(text, old_rest, old_version, new_rest, new_browser, new_version, new_sum, note):
    """Give the text of docs/upgrade.md with the runtime row of new_rest after the last row of old_rest, and after it
    each row of the next stego release, with the new versions.

    old_rest must have exactly one runtime row, a row that names "Runtime old_version"; any other row of old_rest
    stays as it is."""
    lines = text.split("\n")
    coming = [line for line in lines if line.startswith(NEXT_ROW)]
    lines = [line for line in lines if not line.startswith(NEXT_ROW)]
    prefix = "| %s |" % old_rest
    # "Runtime v0.263.0" and not "Runtime v0.263.01" or "Runtime v0.263.0-rc.1"; a period that ends the
    # sentence may follow.
    names = re.compile(r"\bRuntime %s(?![0-9A-Za-z+-]|\.[0-9A-Za-z])" % re.escape(old_version))
    rows = [i for i, line in enumerate(lines) if line.startswith(prefix)]
    runtime = [i for i in rows if names.search(lines[i])]
    if len(runtime) != 1:
        raise BumpError("has no single row for %s that names Runtime %s (%d found)" % (
            old_rest, old_version, len(runtime)))
    row = (
        "| {new_rest} | {new_browser} | {new_browser} | Runtime {new_version}. It holds each change of {old_rest} too. "
        "The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` {new_version} at {new_sum}. "
        "Runtime {new_version} is {old_version} with {note}; no package of the runtime changes. | None. |").format(
            new_rest=new_rest, new_browser=new_browser, new_version=new_version, old_rest=old_rest,
            new_sum=new_sum, old_version=old_version, note=note)
    versions = "| %s | %s | %s |" % (new_rest, new_browser, new_browser)
    at = rows[-1] + 1
    lines[at:at] = [row] + [versions + line[len(NEXT_ROW):] for line in coming]
    return "\n".join(lines)


def main(environ):
    e = environ
    identity_path = "internal/migrationidentity/migration_identity.go"
    upgrade_path = "docs/upgrade.md"
    try:
        with open(identity_path, encoding="utf-8") as source:
            identity = migration_identity(source.read(), e["OLD_VERSION"], e["OLD_SUM"], e["NEW_VERSION"],
                                          e["NEW_SUM"], e["NOTE"])
    except BumpError as error:
        return "runtime-bump: %s %s" % (identity_path, error)
    try:
        with open(upgrade_path, encoding="utf-8") as source:
            before = source.read()
            upgrade = upgrade_rows(before, e["OLD_REST"], e["OLD_VERSION"], e["NEW_REST"],
                                   e["NEW_BROWSER"], e["NEW_VERSION"], e["NEW_SUM"], e["NOTE"])
    except BumpError as error:
        return "runtime-bump: %s %s" % (upgrade_path, error)
    left = unnamed(upgrade_path, before.replace(NEXT_ROW, ""))
    for page in sorted(Path("docs").rglob("*.md")):
        if page != Path(upgrade_path):
            left += unnamed(page, page.read_text(encoding="utf-8"))
    if left:
        return ("runtime-bump: name the version in place of \"%s\" or of a version that follows in the bump: %s"
                % (NEXT, ", ".join(left)))
    places = without_action(upgrade_path, upgrade)
    if places:
        return "runtime-bump: write what to do, or None., in the Action of %s" % ", ".join(places)
    with open(identity_path, "w", encoding="utf-8") as output:
        output.write(identity)
    with open(upgrade_path, "w", encoding="utf-8") as output:
        output.write(upgrade)
    return None


if __name__ == "__main__":
    sys.exit(main(os.environ))
