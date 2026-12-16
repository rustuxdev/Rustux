#!/usr/bin/env python3
"""Lint mkinitrd recipe source/destination pairs in the Makefile."""

import argparse
import os
import re
import shlex
import sys
from pathlib import Path


ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|\?=|\+=|=)\s*(.*)$")
VARIABLE = re.compile(r"\$\(([A-Za-z_][A-Za-z0-9_]*)\)")
REDIRECT = re.compile(r"^(?:\d*)?(?:>{1,2}|>\|)$|^&>{1,2}$")
INLINE_REDIRECT = re.compile(r"^(?:\d*)?(?:>{1,2}|>\|).+$|^&>{1,2}.+$")


def logical_lines(text):
    """Yield (starting line number, line) with Makefile continuations joined."""
    pending = ""
    start = 0
    for number, line in enumerate(text.splitlines(), 1):
        if not pending:
            start = number
            pending = line
        else:
            pending += line
        if pending.rstrip().endswith("\\"):
            pending = pending.rstrip()[:-1] + " "
        else:
            yield start, pending
            pending = ""
    if pending:
        yield start, pending


def make_variables(lines):
    variables = {}
    pending_name = None
    pending_value = ""
    for _, line in lines:
        if pending_name is not None:
            value = line.strip()
            pending_value += value.rstrip("\\").strip() + " "
            if not value.endswith("\\"):
                variables[pending_name] = pending_value.strip()
                pending_name = None
                pending_value = ""
            continue
        match = ASSIGNMENT.match(line)
        if not match:
            continue
        name, value = match.groups()
        if value.rstrip().endswith("\\"):
            pending_name = name
            pending_value = value.rstrip()[:-1] + " "
        else:
            variables[name] = value.strip()
    if pending_name is not None:
        variables[pending_name] = pending_value.strip()
    return variables


def expand_make_variables(text, variables):
    for _ in range(len(variables) + 1):
        expanded = VARIABLE.sub(
            lambda match: variables.get(match.group(1), match.group(0)), text
        )
        if expanded == text:
            break
        text = expanded
    return text


def documented_targets(lines, variables):
    exact = set()
    patterns = []
    for _, line in lines:
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        colon = line.find(":")
        if colon < 0 or line[colon + 1 :].startswith("="):
            continue
        lhs = expand_make_variables(line[:colon], variables)
        for target in lhs.split():
            if "$(" in target or "$@" in target:
                continue
            if "%" in target:
                patterns.append(target)
            else:
                exact.add(target)
    return exact, patterns


def is_documented_generated(path, exact_targets, target_patterns):
    if path in exact_targets:
        return True
    for pattern in target_patterns:
        regex = "^" + re.escape(pattern).replace("%", ".*") + "$"
        if re.match(regex, path):
            return True
    return False


def source_file(source):
    if source.startswith("link:"):
        return source[5:] != ""
    if source.startswith("mode:"):
        parts = source.split(":", 2)
        if len(parts) != 3 or not re.fullmatch(r"[0-7]{1,4}", parts[1]):
            return False
        source = parts[2]
    return source != ""


def valid_arcname(name):
    if not name or any(character.isspace() for character in name):
        return False
    if name.startswith("/") or "\0" in name:
        return False
    if len(os.fsencode(name)) + 1 > 256:
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def recipe_commands(lines):
    for number, line in lines:
        if not line.startswith("\t"):
            continue
        command = line.strip()
        if command.startswith("@"):
            command = command[1:].lstrip()
        if "mkinitrd.py" not in command:
            continue
        try:
            tokens = shlex.split(command)
        except ValueError as error:
            yield number, None, f"cannot tokenize recipe: {error}"
            continue
        script_index = next(
            (i for i, token in enumerate(tokens) if token.endswith("mkinitrd.py")),
            None,
        )
        if script_index is not None:
            yield number, tokens[script_index + 1 :], None


def primary_initrd_target(lines, variables):
    target = expand_make_variables(variables.get("INITRD", "initrd.cpio"), variables)
    for _, line in lines:
        if not line or line[0].isspace() or line.lstrip().startswith("#"):
            continue
        colon = line.find(":")
        if colon < 0 or line[colon + 1 :].startswith("="):
            continue
        lhs = expand_make_variables(line[:colon], variables)
        if target in lhs.split():
            return target
    return target


def select_primary_recipe_lines(lines, target, variables):
    selected = []
    in_primary_rule = False
    for number, line in lines:
        if not line.startswith("\t"):
            in_primary_rule = False
            if not line or line.lstrip().startswith("#"):
                continue
            colon = line.find(":")
            if colon < 0 or line[colon + 1 :].startswith("="):
                continue
            lhs = expand_make_variables(line[:colon], variables)
            in_primary_rule = target in lhs.split()
        elif in_primary_rule:
            selected.append((number, line))
    return selected


def check_makefile(makefile):
    makefile = Path(makefile)
    text = makefile.read_text(encoding="utf-8")
    lines = list(logical_lines(text))
    variables = make_variables(lines)
    exact_targets, target_patterns = documented_targets(lines, variables)
    target = primary_initrd_target(lines, variables)
    recipes = select_primary_recipe_lines(lines, target, variables)
    errors = []

    found_recipe = False
    for line_number, args, tokenize_error in recipe_commands(recipes):
        found_recipe = True
        if tokenize_error:
            errors.append(f"{makefile}:{line_number}: {tokenize_error}")
            continue

        redirect_positions = []
        first_redirect = len(args)
        for index, token in enumerate(args, 1):
            if REDIRECT.fullmatch(token) or INLINE_REDIRECT.fullmatch(token):
                redirect_positions.append(index)
                first_redirect = min(first_redirect, index - 1)

        if len(redirect_positions) != 1:
            positions = ", ".join(str(position) for position in redirect_positions)
            if not positions:
                positions = "none"
            errors.append(
                f"{makefile}:{line_number}: found {len(redirect_positions)} output "
                f"redirects; expected exactly 1 (argument positions: {positions})"
            )

        pair_args = args[:first_redirect]
        try:
            expanded_args = shlex.split(
                " ".join(
                    expand_make_variables(token, variables) for token in pair_args
                )
            )
        except ValueError as error:
            errors.append(f"{makefile}:{line_number}: cannot tokenize pair list: {error}")
            continue

        for index, token in enumerate(expanded_args, 1):
            if ">" in token:
                errors.append(
                    f"{makefile}:{line_number}: pair token {index} contains literal "
                    f"'>' ({token!r})"
                )

        if len(expanded_args) % 2:
            errors.append(
                f"{makefile}:{line_number}: unpaired source token "
                f"{len(expanded_args)} ({expanded_args[-1]!r})"
            )

        destinations = {}
        for index in range(0, len(expanded_args) - 1, 2):
            source_position = index + 1
            destination_position = index + 2
            source = expanded_args[index]
            destination = expanded_args[index + 1]

            if not source_file(source):
                errors.append(
                    f"{makefile}:{line_number}: source token {source_position} "
                    f"is not an existing host path or documented artifact "
                    f"({source!r})"
                )
            elif not source.startswith("link:"):
                path = source
                if source.startswith("mode:"):
                    path = source.split(":", 2)[2]
                host_path = Path(path)
                if not host_path.is_absolute():
                    host_path = makefile.parent / host_path
                if not host_path.exists() and not is_documented_generated(
                    path, exact_targets, target_patterns
                ):
                    errors.append(
                        f"{makefile}:{line_number}: source token {source_position} "
                        f"is not an existing host path or documented artifact "
                        f"({source!r})"
                    )

            if not valid_arcname(destination):
                errors.append(
                    f"{makefile}:{line_number}: destination token "
                    f"{destination_position} is not a valid cpio arcname "
                    f"({destination!r})"
                )

            if destination in destinations:
                errors.append(
                    f"{makefile}:{line_number}: duplicate destination "
                    f"{destination!r} at pair token {destination_position} "
                    f"(first at pair token {destinations[destination]})"
                )
            else:
                destinations[destination] = destination_position

    if not found_recipe:
        errors.append(
            f"{makefile}: no mkinitrd.py recipe found for target {target!r}"
        )
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("makefile", nargs="?", default="Makefile")
    args = parser.parse_args(argv)
    errors = check_makefile(args.makefile)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
