"""Quality check for AI-assistant skills (SKILL.md folders): deterministic score out of 100, no model needed.

Idea borrowed from NVIDIA's SkillEvaluator ("validate before you ship"): cheap static checks that always run, a pass
threshold, and an INCOMPLETE status for checks that could not run (never silently counted as a pass).

Checks per skill: front matter (name = folder, useful description), size, structure, every `--flag` the skill passes to
audit.py must exist in the CLI (stops skills drifting from the tool), no secrets, no personal absolute paths. Across skills:
near-duplicate descriptions. stdlib only; read-only.
"""
import os, re

PASS_SCORE = 70
SECRET = re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{24,}|xox[bp]-[A-Za-z0-9-]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")
PERSONAL = re.compile(r"(/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|[A-Z]:\\Users\\[A-Za-z0-9._-]+)")
FLAG = re.compile(r"(?<![\w-])(--[a-z][a-z0-9-]+)")
WHEN = re.compile(r"(?i)\b(use|usa|trigger|when|cuando|before|after|whenever|if the user|asks?)\b")


def cli_flags(cli_path):
    try: text = open(cli_path, encoding="utf-8").read()
    except OSError: return None
    return set(re.findall(r"add_argument\(\s*\"(--[a-z][a-z0-9-]*)\"", text)) | {"--help"}


def parse_front(text):
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
    if not m: return None, text
    fm = {}
    for ln in m.group(1).splitlines():
        k, _, v = ln.partition(":")
        if _: fm[k.strip()] = v.strip().strip("\"'")
    return fm, text[m.end():]


def check_skill(path, flags):
    name = os.path.basename(os.path.dirname(path)); text = open(path, encoding="utf-8").read()
    fm, body = parse_front(text); checks = []

    def add(key, pts, got, msg, status=None):
        checks.append(dict(check=key, points=pts, earned=got if status != "INCOMPLETE" else 0, status=status or ("pass" if got == pts else "fail"), message=msg))
    if fm is None:
        add("front-matter", 15, 0, "no YAML front matter (--- name / description ---)")
        add("name", 10, 0, "name missing"); add("description", 20, 0, "description missing")
    else:
        add("front-matter", 15, 15, "present")
        add("name", 10, 10 if fm.get("name") == name else 0, "name matches folder" if fm.get("name") == name else f"name `{fm.get('name')}` != folder `{name}`")
        d = fm.get("description", ""); ok = 40 <= len(d) <= 1024; trig = bool(WHEN.search(d))
        add("description", 20, (12 if ok else 0) + (8 if trig else 0), ("length ok" if ok else f"description length {len(d)} (want 40-1024)") + ("; says when to use it" if trig else "; does not say WHEN to use it"))
    n = len([l for l in body.splitlines() if l.strip()])
    add("size", 10, 10 if 5 <= n <= 400 else 0, f"{n} non-empty lines" + ("" if 5 <= n <= 400 else " (want 5-400)"))
    heads = len(re.findall(r"(?m)^#{1,3}\s+\S", body))
    add("structure", 10, 10 if heads >= 2 else (5 if heads == 1 else 0), f"{heads} headings")
    # only flags of OUR CLI: those on a line (or inline-code span) that runs audit.py; flags of git/npm/semgrep are not ours
    used = sorted({f for ln in body.splitlines() if "audit.py" in ln for f in FLAG.findall(ln.split("audit.py", 1)[1])})
    if flags is None: add("cli-flags", 25, 0, "CLI not found: flag check could not run", "INCOMPLETE")
    else:
        bad = [f for f in used if f not in flags]
        add("cli-flags", 25, 25 if not bad else max(0, 25 - 8 * len(bad)), f"{len(used)} flags checked" + (f"; unknown to the CLI: {', '.join(bad)}" if bad else ""))
    add("secrets", 5, 0 if SECRET.search(text) else 5, "secret-looking value found" if SECRET.search(text) else "no secrets")
    add("personal-paths", 5, 0 if PERSONAL.search(text) else 5, "personal absolute path found" if PERSONAL.search(text) else "no personal paths")
    total = sum(c["points"] for c in checks if c["status"] != "INCOMPLETE") or 1
    score = round(100 * sum(c["earned"] for c in checks if c["status"] != "INCOMPLETE") / total, 1)
    incomplete = any(c["status"] == "INCOMPLETE" for c in checks)
    hard = any(c["check"] == "secrets" and c["status"] == "fail" for c in checks)
    status = "FAIL" if hard or score < PASS_SCORE else ("INCOMPLETE" if incomplete else "PASS")
    return dict(skill=name, path=path, score=score, status=status, checks=checks, desc=(fm or {}).get("description", ""))


def _shingles(t, k=3):
    w = re.findall(r"[a-z0-9]+", t.lower()); return {" ".join(w[i:i + k]) for i in range(max(0, len(w) - k + 1))}


def check_dir(root, cli_path=None):
    flags = cli_flags(cli_path) if cli_path else None
    res = [check_skill(os.path.join(root, d, "SKILL.md"), flags) for d in sorted(os.listdir(root)) if os.path.isfile(os.path.join(root, d, "SKILL.md"))]
    overlaps = []
    for i, a in enumerate(res):
        for b in res[i + 1:]:
            sa, sb = _shingles(a["desc"]), _shingles(b["desc"])
            if sa and sb:
                j = len(sa & sb) / len(sa | sb)
                if j >= .5: overlaps.append(dict(a=a["skill"], b=b["skill"], similarity=round(j, 2)))
    return dict(skills=res, overlaps=overlaps, passed=all(r["status"] != "FAIL" for r in res) and not overlaps, threshold=PASS_SCORE)


def render(rep):
    L = [f"{'SKILL':<22}{'SCORE':>6}  STATUS      NOTES"]
    for r in rep["skills"]:
        bad = [c["message"] for c in r["checks"] if c["status"] in ("fail", "INCOMPLETE")]
        L.append(f"{r['skill']:<22}{r['score']:>6}  {r['status']:<11} {'; '.join(bad)[:90]}")
    for o in rep["overlaps"]: L.append(f"OVERLAP  {o['a']} ~ {o['b']}  similarity {o['similarity']}: merge or sharpen the descriptions so the assistant picks the right skill")
    L.append(f"\n{'PASS' if rep['passed'] else 'FAIL'}: threshold {rep['threshold']}/100, {sum(1 for r in rep['skills'] if r['status'] == 'PASS')}/{len(rep['skills'])} skills pass")
    return "\n".join(L)
