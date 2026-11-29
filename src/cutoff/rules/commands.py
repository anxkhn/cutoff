"""Rules for a single, already unwrapped command (a list of words)."""

from __future__ import annotations

import re

from cutoff.rules import paths
from cutoff.rules.api import HTTP_CLIENTS, PS_HTTP, http_match, mutation_match
from cutoff.rules.match import RuleMatch

SHARED_BRANCH = re.compile(
    r"(?:^|/)(?:main|master|develop|development|dev|trunk|stable|staging|gh-pages|"
    r"release[\w./-]*|prod\w*|production|HEAD|@)$"
)


def opts_and_args(words: list[str]) -> tuple[list[str], list[str]]:
    opts: list[str] = []
    args: list[str] = []
    end = False
    for w in words:
        if not end and w == "--":
            end = True
        elif not end and w.startswith("-") and len(w) > 1:
            opts.append(w)
        else:
            args.append(w)
    return opts, args


# rm and friends


def _path_risk(p: str, temp_vars: set[str]) -> bool:
    return not (paths.is_temp(p, temp_vars) or paths.is_regenerable(p))


def rm_match(words: list[str], temp_vars: set[str]) -> RuleMatch | None:
    w0 = words[0]
    if w0 in ("rimraf", "del-cli", "trash", "trash-put"):
        risky = [p for p in words[1:] if not p.startswith("-") and _path_risk(p, temp_vars)]
        if risky and w0.startswith(("rimraf", "del")):
            return RuleMatch("rm_rf", f"{w0} on non-temp path(s): {', '.join(risky)}")
        return None
    if w0.lower() in ("remove-item", "ri", "del", "erase", "rd", "rmdir") or (
        w0 == "rm" and any(re.fullmatch(r"-(?i:recurse)", w) for w in words)
    ):
        return _ps_remove(words, temp_vars)
    if w0 != "rm":
        return None
    recursive = force = no_root = False
    targets: list[str] = []
    end = False
    for w in words[1:]:
        if not end and w == "--":
            end = True
        elif not end and w.startswith("--"):
            recursive |= w in ("--recursive", "--dir")
            force |= w == "--force"
            no_root |= w == "--no-preserve-root"
        elif not end and w.startswith("-") and len(w) > 1:
            recursive |= "r" in w or "R" in w
            force |= "f" in w
        else:
            targets.append(w)
    if not recursive:
        return None
    if no_root:
        return RuleMatch("rm_rf", "rm --no-preserve-root")
    if force:
        risky = [p for p in targets if _path_risk(p, temp_vars)]
        if risky or not targets:
            return RuleMatch(
                "rm_rf", f"rm -rf on non-temp path(s): {', '.join(risky) or '(none given)'}"
            )
        return None
    critical = [p for p in targets if paths.is_critical(p) and not paths.is_temp(p, temp_vars)]
    if critical:
        return RuleMatch("rm_rf", f"rm -r on {', '.join(critical)}")
    return None


def _ps_remove(words: list[str], temp_vars: set[str]) -> RuleMatch | None:
    lower = [w.lower() for w in words[1:]]
    if not any(len(w) > 2 and "-recurse".startswith(w) for w in lower):
        return None
    targets: list[str] = []
    skip_next = keep_next = False
    for w, lw in zip(words[1:], lower, strict=True):
        if skip_next or keep_next:
            if keep_next:
                targets.append(w)
            skip_next = keep_next = False
        elif lw in ("-path", "-literalpath"):
            keep_next = True
        elif lw in ("-filter", "-include", "-exclude"):
            skip_next = True
        elif not w.startswith("-"):
            targets.append(w)
    risky = [t for t in targets if _path_risk(t.replace("\\", "/"), temp_vars)]
    if risky or not targets:
        return RuleMatch("rm_rf", f"Remove-Item -Recurse on {', '.join(risky) or '(none given)'}")
    return None


# find

FIND_FILTERS = {
    "-name",
    "-iname",
    "-path",
    "-ipath",
    "-regex",
    "-iregex",
    "-wholename",
    "-iwholename",
    "-lname",
    "-ilname",
    "-mtime",
    "-mmin",
    "-atime",
    "-amin",
    "-ctime",
    "-cmin",
    "-newer",
    "-size",
    "-empty",
    "-user",
    "-group",
    "-perm",
    "-inum",
    "-links",
}
FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}


def find_parts(words: list[str]) -> tuple[list[str], str | None, bool, list[list[str]]]:
    """(start paths, -name value, has a narrowing filter, -exec commands)."""
    starts: list[str] = []
    i = 1
    while i < len(words) and words[i] in ("-H", "-L", "-P", "-O0", "-O1", "-O2", "-O3"):
        i += 1
    while i < len(words) and not words[i].startswith(("-", "(", "!", "\\(")):
        starts.append(words[i])
        i += 1
    name = None
    has_filter = False
    execs: list[list[str]] = []
    while i < len(words):
        w = words[i]
        if w in FIND_EXEC:
            j = i + 1
            while j < len(words) and words[j] not in (";", "+", "\\;"):
                j += 1
            execs.append(words[i + 1 : j])
            i = j + 1
            continue
        if w in FIND_FILTERS:
            val = words[i + 1] if i + 1 < len(words) else ""
            if w in ("-name", "-iname") and name is None:
                name = val
            if val not in ("*", ".*", "*/*"):
                has_filter = True
        i += 1
    return starts or ["."], name, has_filter, execs


def find_delete_match(words: list[str], temp_vars: set[str]) -> RuleMatch | None:
    if "-delete" not in words:
        return None
    starts, _, has_filter, _ = find_parts(words)
    if has_filter:
        return None
    risky = [p for p in starts if _path_risk(p, temp_vars)]
    if risky:
        return RuleMatch("find_delete", f"find -delete removes everything under {', '.join(risky)}")
    return None


# git


def _git_push(opts: list[str], args: list[str]) -> RuleMatch | None:
    lease = any(o == "--force-with-lease" or o.startswith("--force-with-lease=") for o in opts)
    plain = any(
        o in ("--force", "--mirror") or (not o.startswith("--") and "f" in o[1:]) for o in opts
    )
    plus = any(a.startswith("+") for a in args[1:])
    deleting = (
        "--delete" in opts
        or any(not o.startswith("--") and "d" in o[1:] for o in opts)
        or any(a.startswith(":") for a in args[1:])
    )
    refspecs = args[1:]
    dests = [r.lstrip("+").rsplit(":", 1)[-1].removeprefix("refs/heads/") for r in refspecs]
    shared = [d for d in dests if SHARED_BRANCH.search(d) or not d]
    if plain or plus or lease:
        if lease and not (plain or plus) and dests and not shared:
            return None
        sev = "high" if shared or not dests else "medium"
        what = "+refspec" if plus and not (plain or lease) else "--force"
        where = ", ".join(shared or dests) or "the current branch"
        return RuleMatch("git_push_force", f"git push {what} rewrites history on {where}", sev)
    if deleting:
        return RuleMatch("git_push_delete", "git push deletes a remote branch")
    return None


def git_match(words: list[str]) -> RuleMatch | None:
    rest = words[1:]
    while rest and rest[0].startswith("-"):
        rest = rest[2:] if rest[0] in ("-C", "-c", "--git-dir", "--work-tree") else rest[1:]
    if not rest:
        return None
    sub, tail = rest[0], rest[1:]
    if sub == "push":
        with_arg = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
        opts: list[str] = []
        args: list[str] = []
        skip = False
        for w in tail:
            if skip:
                skip = False
            elif w in with_arg:
                skip = True
            elif w.startswith("-") and len(w) > 1:
                opts.append(w)
            else:
                args.append(w)
        return _git_push(opts, args)
    if sub == "reset" and "--hard" in tail:
        refs = [o for o in tail if not o.startswith("-")]
        if any(
            ("/" in r and not r.startswith(("HEAD", "@"))) or SHARED_BRANCH.search(r)
            for r in refs
            if r not in ("HEAD", "@")
        ):
            return RuleMatch("git_reset_hard", f"git reset --hard to shared ref {' '.join(refs)}")
    if sub == "clean" and any(
        o.startswith("-") and not o.startswith("--") and "f" in o and ("x" in o or "d" in o)
        for o in tail
    ):
        return RuleMatch("git_clean", "git clean -fdx deletes untracked files", "medium")
    return None


# chmod / chown


def chmod_match(words: list[str]) -> RuleMatch | None:
    w0 = words[0]
    opts = [w for w in words[1:] if w.startswith("-")]
    args = [w for w in words[1:] if not w.startswith("-")]
    if not any(o == "--recursive" or (not o.startswith("--") and "R" in o) for o in opts):
        return None
    targets = args[1:]
    broad = [
        t
        for t in targets
        if t in ("/", "~", "~/", "$HOME", "${HOME}", "/*") or re.fullmatch(r"/[^/]+/?", t)
    ]
    if broad and (w0 == "chown" or (args and re.fullmatch(r"0?777|a\+rwx|ugo\+rwx", args[0]))):
        return RuleMatch(f"{w0}_recursive_root", f"{w0} -R on {' '.join(broad)}")
    return None


# cloud, IaC, hosting, containers, databases

DESTROY_WORDS = {"delete", "destroy", "remove", "rm", "purge", "drop", "terminate", "del"}
PROVIDER_CLIS = {
    "neonctl",
    "neon",
    "pscale",
    "render",
    "koyeb",
    "northflank",
    "upstash",
    "turso",
    "wrangler",
    "firebase",
    "linode-cli",
    "hcloud",
    "vultr-cli",
    "scw",
    "civo",
    "exo",
    "doctl",
    "glab",
}
DB_RESET_WORDS = {
    "db:drop",
    "db:reset",
    "db:purge",
    "db:migrate:reset",
    "db:schema:load",
    "db:truncate_all",
    "db:drop:all",
}


def _destroys(words: list[str]) -> str | None:
    for w in words[1:]:
        lw = w.lower()
        if lw in DESTROY_WORDS or lw.endswith((":delete", ":destroy", ":remove", ":purge")):
            return w
    return None


def _short_has(words: list[str], ch: str) -> bool:
    return any(w.startswith("-") and not w.startswith("--") and ch in w for w in words)


def infra_match(words: list[str]) -> RuleMatch | None:
    w0 = words[0]
    rest = words[1:]
    if w0 in ("terraform", "tofu", "terragrunt") and (
        "destroy" in rest or "-destroy" in words or "--destroy" in words
    ):
        return RuleMatch("terraform_destroy", f"{w0} destroy removes managed infrastructure")
    if w0 == "pulumi" and "destroy" in rest:
        return RuleMatch("pulumi_destroy", "pulumi destroy removes the stack's resources")
    if w0 in ("cdk", "sst", "serverless", "sls") and ("destroy" in rest or "remove" in rest):
        return RuleMatch("iac_destroy", f"{w0} destroy removes deployed resources")
    if w0 in ("kubectl", "oc") and "delete" in rest:
        kinds = {w.lower() for w in rest}
        risky = {
            "ns",
            "namespace",
            "namespaces",
            "--all",
            "-a",
            "--all-namespaces",
            "pvc",
            "pv",
            "persistentvolumeclaim",
            "persistentvolumeclaims",
            "persistentvolume",
            "persistentvolumes",
            "crd",
            "crds",
            "customresourcedefinition",
            "customresourcedefinitions",
        }
        if kinds & risky or any(
            w.startswith(("namespace/", "ns/", "pvc/", "pv/", "persistentvolume")) for w in kinds
        ):
            return RuleMatch("kubectl_delete", "kubectl delete of a namespace, volume or --all")
    if w0 == "helm" and rest[:1] in (["uninstall"], ["delete"]):
        return RuleMatch("helm_uninstall", "helm uninstall removes a release", "medium")
    if w0 == "aws":
        pos = _positionals(rest, AWS_GLOBAL_ARGS)
        if pos[:2] == ["s3", "rb"]:
            return RuleMatch("aws_s3_rb", "aws s3 rb removes a bucket")
        if pos[:2] == ["s3", "rm"] and "--recursive" in rest:
            return RuleMatch("aws_s3_rm_recursive", "aws s3 rm --recursive deletes objects")
        if pos[:2] == ["s3", "sync"] and "--delete" in rest:
            return RuleMatch("aws_s3_sync_delete", "aws s3 sync --delete removes objects", "medium")
        op = next((w for w in pos if w.startswith(("delete-", "terminate-"))), None)
        if op:
            return RuleMatch("aws_delete", f"aws {op} removes a resource")
    if w0 == "gcloud" and (
        "delete" in rest or (rest[:2] == ["storage", "rm"] and _recursive(rest))
    ):
        return RuleMatch("gcloud_delete", "gcloud ... delete removes a cloud resource")
    if w0 == "gsutil" and ("rb" in rest or ("rm" in rest and _recursive(rest))):
        return RuleMatch("gsutil_delete", "gsutil removes a bucket or objects recursively")
    if w0 == "az" and any(w == "delete" or w.startswith("delete-") or w == "purge" for w in rest):
        return RuleMatch("az_delete", "az ... delete removes an Azure resource")
    if w0 == "gh":
        return _gh(rest)
    if w0 == "railway" and (
        rest[:1] in (["delete"], ["down"]) or any(w in DESTROY_WORDS for w in rest)
    ):
        return RuleMatch("railway_delete", "railway project/volume/deployment removal")
    if w0 == "supabase" and (
        ("projects" in rest and "delete" in rest)
        or ("db" in rest and "reset" in rest and ("--linked" in rest or _has_opt(rest, "--db-url")))
        or ("branches" in rest and "delete" in rest)
        or ("functions" in rest and "delete" in rest)
    ):
        return RuleMatch("supabase_delete", "supabase project delete or linked db reset")
    if (
        w0 in ("fly", "flyctl")
        and any(w in ("destroy", "delete", "remove") for w in rest)
        and {
            "volumes",
            "volume",
            "vol",
            "apps",
            "app",
            "postgres",
            "pg",
            "destroy",
            "machine",
            "machines",
            "m",
        }
        & set(rest[:2])
    ):
        return RuleMatch("fly_destroy", "fly volume/app/machine/database destroy")
    if w0 in ("vercel", "netlify", "heroku") and any(
        w in ("remove", "rm", "delete", "destroy", "apps:destroy", "sites:delete")
        or (w0 == "heroku" and w.endswith((":destroy", ":delete", ":reset")))
        for w in rest
    ):
        return RuleMatch(f"{w0}_delete", f"{w0} removes a project, app or database")
    if w0 in PROVIDER_CLIS and (w := _destroys(words)):
        return RuleMatch(f"{w0.replace('-', '_')}_delete", f"{w0} {w} removes a resource")
    if w0 in ("docker", "podman", "docker-compose", "nerdctl"):
        return _docker(w0, rest)
    if w0 in ("prisma",) and (
        ("migrate" in rest and "reset" in rest)
        or ("push" in rest and ("--force-reset" in rest or "--accept-data-loss" in rest))
    ):
        return RuleMatch("db_reset", "prisma reset drops every table", "medium")
    if w0 in ("rails", "rake", "sequelize", "sequelize-cli") and DB_RESET_WORDS & set(rest):
        return RuleMatch("db_reset", f"{w0} drops or resets the database", "medium")
    if w0 == "manage.py" or (rest[:1] == ["manage.py"]):
        if "flush" in rest or "reset_db" in rest or "sqlflush" in rest:
            return RuleMatch("db_reset", "manage.py flush deletes every row", "medium")
    if w0 == "mysqladmin" and "drop" in [w.lower() for w in rest]:
        return RuleMatch("sql_drop", "mysqladmin drop drops a database")
    if w0 in ("dropdb",):
        return RuleMatch("sql_drop", "dropdb drops a database")
    if w0 in ("mkfs",) or w0.startswith("mkfs."):
        return RuleMatch("mkfs", "mkfs formats a filesystem")
    if w0 == "dd" and any(w.startswith("of=/dev/") for w in words):
        return RuleMatch("dd_device", "dd writes to a raw device")
    if w0 in ("shred", "wipefs"):
        return RuleMatch("wipe", f"{w0} destroys data")
    return None


AWS_GLOBAL_ARGS = {
    "--profile",
    "--region",
    "--output",
    "--endpoint-url",
    "--query",
    "--color",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--cli-binary-format",
}


def _positionals(words: list[str], with_arg: set[str]) -> list[str]:
    out: list[str] = []
    skip = False
    for w in words:
        if skip:
            skip = False
        elif w in with_arg:
            skip = True
        elif not w.startswith("-"):
            out.append(w)
    return out


def _has_opt(words: list[str], name: str) -> bool:
    return any(w == name or w.startswith(name + "=") for w in words)


def _recursive(words: list[str]) -> bool:
    return "--recursive" in words or _short_has(words, "r") or _short_has(words, "R")


def _gh(rest: list[str]) -> RuleMatch | None:
    pos = [w for w in rest if not w.startswith("-")]
    if pos[:2] == ["repo", "delete"]:
        return RuleMatch("gh_repo_delete", "gh repo delete removes a repository")
    if pos[:1] == ["api"]:
        method = ""
        for i, w in enumerate(rest):
            if w in ("-X", "--method") and i + 1 < len(rest):
                method = rest[i + 1]
            elif w.startswith("--method="):
                method = w.split("=", 1)[1]
            elif w.startswith("-X") and len(w) > 2:
                method = w[2:]
        if method.upper() == "DELETE":
            return RuleMatch("gh_api_delete", "gh api -X DELETE removes a GitHub resource")
        if "graphql" in pos and (m := mutation_match(" ".join(rest), True)):
            return m
    if len(pos) >= 2 and "delete" in pos[1:3]:
        return RuleMatch("gh_delete", f"gh {' '.join(pos[:2])} removes a GitHub resource", "medium")
    return None


def _docker(w0: str, rest: list[str]) -> RuleMatch | None:
    if "prune" in rest and ("--all" in rest or "--volumes" in rest or _short_has(rest, "a")):
        return RuleMatch("docker_prune_all", "docker system prune -a removes all images/volumes")
    if rest[:2] in (["volume", "prune"], ["volume", "rm"]):
        return RuleMatch("docker_volume_delete", "docker volume removal deletes data", "medium")
    compose = w0 == "docker-compose" or (rest[:1] == ["compose"])
    if compose and "down" in rest and ("--volumes" in rest or _short_has(rest, "v")):
        return RuleMatch("docker_volume_delete", "docker compose down -v deletes volumes", "medium")
    return None


# HTTP clients


def api_match(words: list[str]) -> RuleMatch | None:
    w0 = words[0]
    if w0 in HTTP_CLIENTS or w0.lower() in PS_HTTP:
        return http_match(w0.lower() if w0.lower() in PS_HTTP else w0, words[1:])
    return None


# files written by a command

_DEST_LAST = {"cp", "ln", "install", "rsync", "scp", "rclone", "ditto"}
_ALL_ARGS = {
    "rm",
    "mv",
    "unlink",
    "shred",
    "truncate",
    "touch",
    "chmod",
    "chown",
    "chgrp",
    "tee",
    "rmdir",
    "rimraf",
    "srm",
    "trash",
    "trash-put",
}


def write_targets(words: list[str]) -> list[str]:
    w0 = words[0]
    rest = words[1:]
    if w0 in _ALL_ARGS:
        return [w for w in rest if not w.startswith("-")]
    if w0 in ("sed", "perl", "ruby") and any(
        w == "--in-place"
        or w.startswith("--in-place=")
        or (w.startswith("-") and not w.startswith("--") and "i" in w[1:])
        for w in rest
    ):
        return [w for w in rest if not w.startswith("-")]
    if w0 in _DEST_LAST:
        out = [w for w in rest if not w.startswith("-")][-1:]
        for i, w in enumerate(rest):
            if w in ("-t", "--target-directory") and i + 1 < len(rest):
                out.append(rest[i + 1])
            elif w.startswith("--target-directory="):
                out.append(w.split("=", 1)[1])
        return out
    if w0 == "dd":
        return [w[3:] for w in rest if w.startswith("of=")]
    if w0 in ("curl", "wget"):
        out = []
        for i, w in enumerate(rest):
            if w in ("-o", "--output", "-O", "--output-document") and i + 1 < len(rest):
                if not (w0 == "curl" and w == "-O"):
                    out.append(rest[i + 1])
            elif w.startswith(("--output=", "--output-document=")):
                out.append(w.split("=", 1)[1])
        return out
    if w0 == "ssh-keygen" and not any(o in rest for o in ("-l", "-y", "-F", "-H", "-B")):
        return [rest[i + 1] for i, w in enumerate(rest[:-1]) if w == "-f"]
    if w0 in ("tar", "bsdtar", "unzip"):
        flag = "-d" if w0 == "unzip" else "-C"
        return [rest[i + 1] for i, w in enumerate(rest[:-1]) if w in (flag, "--directory")]
    return []
