#!/usr/bin/python
"""Write the check dashboard as a PDF. Does not change remote hosts."""

DOCUMENTATION = r"""
---
module: policyflow_report
short_description: Write the check dashboard as a PDF
description:
  - Summary mode lists one row per machine.
  - Detail mode adds each control, its framework, the result, and the values.
  - A framework score appears only for a framework selected in the config.
options:
  dest:
    description: Path of the PDF on the control node.
    required: true
    type: path
  hosts:
    description: Machines and their findings.
    required: true
    type: list
  detail:
    description: summary or full.
    type: str
    default: summary
  frameworks:
    description: Frameworks selected for this run.
    type: list
    default: []
"""

INK = (0.12, 0.14, 0.18)
MUTED = (0.38, 0.42, 0.48)
NAVY = (0.09, 0.16, 0.28)
PAPER = (0.96, 0.96, 0.95)
WHITE = (1, 1, 1)
LINE = (0.86, 0.87, 0.89)
PASS = (0.12, 0.48, 0.34)
FAIL = (0.70, 0.22, 0.18)
WAIVED = (0.42, 0.46, 0.52)
AMBER = (0.72, 0.46, 0.12)
MAPPED = ("hipaa", "nis2")


def findings_of(hosts):
    rows = []
    for host in hosts:
        for finding in host.get("findings") or []:
            rows.append(finding)
    return rows


def count_results(findings):
    passed = sum(1 for item in findings if item.get("result") == "pass")
    failed = sum(1 for item in findings if item.get("result") == "fail")
    waived = sum(1 for item in findings if item.get("result") == "waived")
    decided = passed + failed
    score = int(round(100.0 * passed / decided)) if decided else 0
    return passed, failed, waived, score


def category_rows(hosts):
    grouped = {}
    for finding in findings_of(hosts):
        names = finding.get("frameworks") or ["rule"]
        framework = str(names[0])
        category = str(finding.get("category") or "")
        title = str(finding.get("category_title") or category or "Uncategorized")
        key = (framework.lower(), category)
        bucket = grouped.setdefault(key, {"framework": framework, "category": category, "title": title, "findings": []})
        bucket["findings"].append(finding)
    rows = []
    for key in sorted(grouped):
        item = grouped[key]
        automated = [row for row in item["findings"] if row.get("result") in ("pass", "fail")]
        passed, failed, waived, score = count_results(automated) if automated else (0, 0, len(item["findings"]), 0)
        rows.append({
            "framework": item["framework"],
            "category": item["category"],
            "title": item["title"],
            "passed": passed,
            "failed": failed,
            "score": score,
        })
    return rows


def framework_score(hosts, framework):
    matched = []
    for finding in findings_of(hosts):
        names = [str(name).lower() for name in finding.get("frameworks") or []]
        if framework.lower() in names:
            matched.append(finding)
    automated = [item for item in matched if item.get("result") in ("pass", "fail")]
    if not automated:
        return None
    passed, failed, waived, score = count_results(automated)
    return {"passed": passed, "failed": failed, "waived": waived, "score": score}


def clip(value, limit):
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "."


def esc(value):
    return str(value).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def rgb(color):
    return "%.3f %.3f %.3f" % color


class Page(object):
    def __init__(self):
        self.commands = []

    def add(self, command):
        self.commands.append(command)

    def fill(self, color, x, y, width, height):
        self.add("%s rg" % rgb(color))
        self.add("%.2f %.2f %.2f %.2f re f" % (x, y, width, height))

    def text(self, font, size, x, y, value, color):
        self.add("BT")
        self.add("%s rg" % rgb(color))
        self.add("/%s %.1f Tf" % (font, size))
        self.add("1 0 0 1 %.2f %.2f Tm" % (x, y))
        self.add("(%s) Tj" % esc(value))
        self.add("ET")

    def stream(self):
        return ("\n".join(self.commands) + "\n").encode("latin-1", "replace")


def framework_label(hosts, name):
    for host in hosts:
        for finding in host.get("findings") or []:
            names = [str(item).lower() for item in finding.get("frameworks") or []]
            if name.lower() in names and finding.get("version"):
                return "%s %s" % (name.upper(), finding["version"])
    return name.upper()


def result_color(result):
    if result == "pass":
        return PASS
    if result == "fail":
        return FAIL
    return WAIVED


class Document(object):
    def __init__(self, selected):
        self.pages = [Page()]
        self.y = 700
        self.selected = [str(name).lower() for name in selected or []]

    def page(self):
        return self.pages[-1]

    def need(self, height):
        if self.y - height >= 48:
            return
        self.pages.append(Page())
        self.pages[-1].fill(PAPER, 0, 0, 612, 792)
        self.y = 740

    def header(self, hosts, detail):
        page = self.page()
        page.fill(PAPER, 0, 0, 612, 792)
        page.fill(NAVY, 0, 714, 612, 78)
        page.text("F2", 22, 36, 748, "PolicyFlow", WHITE)
        mode = "Detail" if detail == "full" else "Summary"
        page.text("F1", 10, 36, 728, "Check report  ·  %s" % mode, (0.78, 0.84, 0.90))
        label = "%d machine%s in this run" % (len(hosts), "" if len(hosts) == 1 else "s")
        page.text("F1", 10, 400, 746, label, (0.78, 0.84, 0.90))
        self.y = 690

    def score_block(self, hosts):
        passed, failed, waived, score = count_results(findings_of(hosts))
        page = self.page()
        page.fill(WHITE, 36, 548, 250, 130)
        page.text("F1", 9, 52, 650, "SCORE", MUTED)
        page.text("F2", 42, 52, 596, "%d" % score, INK)
        page.text("F1", 11, 128, 610, "of 100", MUTED)
        page.fill(LINE, 52, 572, 202, 8)
        tone = PASS if score >= 80 else AMBER if score >= 50 else FAIL
        page.fill(tone, 52, 572, 202 * (score / 100.0), 8)
        page.text("F1", 8, 52, 556, "Pass divided by pass and fail. Waived is not in the score.", MUTED)
        cards = ((302, "PASS", passed, PASS), (404, "FAIL", failed, FAIL), (506, "WAIVED", waived, WAIVED))
        for left, label, count, color in cards:
            page.fill(WHITE, left, 578, 90, 100)
            page.fill(color, left, 672, 90, 6)
            page.text("F1", 8, left + 12, 650, label, MUTED)
            page.text("F2", 28, left + 12, 610, str(count), INK)
        self.y = 520

    def framework_block(self, hosts, selected):
        names = [str(name).lower() for name in selected or []]
        if not names:
            return
        self.need(70)
        page = self.page()
        page.text("F2", 12, 36, self.y, "Framework scores", INK)
        self.y -= 8
        page.text("F1", 8, 36, self.y - 10, "Computed only from controls observed in this run.", MUTED)
        self.y -= 28
        left = 36
        for name in names:
            stats = framework_score(hosts, name)
            if stats is None:
                continue
            self.need(52)
            page = self.page()
            page.fill(WHITE, left, self.y - 36, 124, 48)
            page.text("F2", 8, left + 6, self.y - 4, clip(framework_label(hosts, name), 22), INK)
            page.text("F2", 14, left + 8, self.y - 24, str(stats["score"]), result_color("pass" if stats["score"] >= 80 else "fail"))
            if name in MAPPED:
                page.text("F1", 6, left + 36, self.y - 22, "mapped", MUTED)
            left += 132
            if left > 480:
                left = 36
                self.y -= 56
        self.y -= 56

    def category_block(self, hosts):
        rows = category_rows(hosts)
        if not rows:
            return
        self.need(70)
        page = self.page()
        page.text("F2", 12, 36, self.y, "Categories", INK)
        self.y -= 18
        page.fill(NAVY, 36, self.y - 6, 540, 20)
        for left, label in ((44, "Framework"), (120, "Category"), (390, "Pass"), (445, "Fail"), (500, "Score")):
            page.text("F1", 8, left, self.y, label, WHITE)
        self.y -= 24
        for row in rows:
            self.need(20)
            page = self.page()
            page.fill((0.985, 0.985, 0.98), 36, self.y - 4, 540, 18)
            page.text("F1", 8, 44, self.y, clip(row["framework"], 12), MUTED)
            label = row["category"] + " " + row["title"]
            page.text("F1", 8, 120, self.y, clip(label.strip(), 42), INK)
            page.text("F1", 8, 390, self.y, str(row["passed"]), PASS)
            page.text("F1", 8, 445, self.y, str(row["failed"]), FAIL)
            page.text("F1", 8, 500, self.y, str(row["score"]), INK)
            self.y -= 20
        self.y -= 12

    def host_summary(self, hosts):
        self.need(70)
        page = self.page()
        page.text("F2", 13, 36, self.y, "Machines", INK)
        self.y -= 18
        page.fill(NAVY, 36, self.y - 6, 540, 20)
        for left, label in ((44, "Host"), (280, "Pass"), (350, "Fail"), (430, "Score")):
            page.text("F1", 8, left, self.y, label, WHITE)
        self.y -= 26
        for host in hosts:
            self.need(24)
            page = self.page()
            passed, failed, waived, score = count_results(host.get("findings") or [])
            page.fill((0.985, 0.985, 0.98), 36, self.y - 4, 540, 22)
            page.text("F1", 9, 44, self.y, clip(host.get("host"), 28), INK)
            page.text("F1", 9, 280, self.y, str(passed), PASS)
            page.text("F1", 9, 350, self.y, str(failed), FAIL)
            page.text("F1", 9, 430, self.y, str(score), INK)
            self.y -= 24

    def detail_tables(self, hosts):
        self.need(60)
        self.page().text("F2", 13, 36, self.y, "Detail", INK)
        self.y -= 16
        for host in hosts:
            self.need(48)
            self.page().text("F2", 11, 36, self.y, clip(host.get("host"), 40), NAVY)
            self.y -= 16
            self.need(22)
            page = self.page()
            page.fill(NAVY, 36, self.y - 4, 540, 18)
            for left, label in ((44, "Check"), (145, "Category"), (270, "Result"), (330, "Expected"), (450, "Actual")):
                page.text("F1", 7, left, self.y, label, WHITE)
            self.y -= 22
            for index, finding in enumerate(host.get("findings") or []):
                self.need(22)
                page = self.page()
                if index % 2 == 0:
                    page.fill((0.985, 0.985, 0.98), 36, self.y - 4, 540, 20)
                page.text("F1", 8, 44, self.y, clip(finding.get("name"), 16), INK)
                page.text("F1", 7, 145, self.y, clip(finding.get("category_title") or finding.get("category") or "rule", 20), MUTED)
                color = result_color(finding.get("result"))
                page.fill(color, 270, self.y - 3, 46, 13)
                page.text("F1", 7, 276, self.y, clip(finding.get("result"), 8), WHITE)
                page.text("F1", 7, 330, self.y, clip(finding.get("desired"), 18), MUTED)
                page.text("F1", 7, 450, self.y, clip(finding.get("observed"), 22), INK)
                self.y -= 20

    def footer(self):
        self.page().text("F1", 8, 36, 28, "A pass means the observed value matched the desired value.", MUTED)


def draw_dashboard(hosts, detail, frameworks):
    document = Document(frameworks)
    document.header(hosts, detail)
    document.score_block(hosts)
    document.framework_block(hosts, frameworks)
    document.category_block(hosts)
    document.host_summary(hosts)
    if detail == "full":
        document.detail_tables(hosts)
    document.footer()
    return document.pages


def pdf_bytes(pages):
    objects = [None, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"]
    content_ids = []
    page_ids = []
    for page in pages:
        content_ids.append(len(objects))
        stream = page.stream()
        objects.append("<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream.decode("latin-1")))
        page_ids.append(len(objects))
        objects.append("PAGE")
    pages_id = len(objects)
    objects.append("PAGES")
    catalog_id = len(objects)
    objects.append("<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
    kids = " ".join("%d 0 R" % page_id for page_id in page_ids)
    objects[pages_id] = "<< /Type /Pages /Count %d /Kids [%s] >>" % (len(page_ids), kids)
    for index, page_id in enumerate(page_ids):
        objects[page_id] = (
            "<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] /Contents %d 0 R "
            "/Resources << /Font << /F1 1 0 R /F2 2 0 R >> >> >>"
            % (pages_id, content_ids[index])
        )
    out = ["%PDF-1.4\n"]
    offsets = [0]
    for number, body in enumerate(objects):
        if number == 0:
            continue
        offsets.append(sum(len(part.encode("latin-1")) for part in out))
        out.append("%d 0 obj\n%s\nendobj\n" % (number, body))
    xref = sum(len(part.encode("latin-1")) for part in out)
    out.append("xref\n0 %d\n" % len(objects))
    out.append("0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.append("%010d 00000 n \n" % offset)
    out.append("trailer\n<< /Size %d /Root %d 0 R >>\n" % (len(objects), catalog_id))
    out.append("startxref\n%d\n%%%%EOF\n" % xref)
    return "".join(out).encode("latin-1")


def main():
    from ansible.module_utils.basic import AnsibleModule

    module = AnsibleModule(
        argument_spec=dict(
            dest=dict(type="path", required=True),
            hosts=dict(type="list", required=True),
            detail=dict(type="str", default="summary", choices=["summary", "full"]),
            frameworks=dict(type="list", default=[]),
        ),
        supports_check_mode=True,
    )
    hosts = module.params["hosts"]
    passed, failed, waived, score = count_results(findings_of(hosts))
    if module.check_mode:
        module.exit_json(changed=False, score=score, pass_count=passed, fail_count=failed, waived_count=waived)
    payload = pdf_bytes(draw_dashboard(hosts, module.params["detail"], module.params["frameworks"]))
    dest = module.params["dest"]
    changed = True
    try:
        with open(dest, "rb") as handle:
            changed = handle.read() != payload
    except OSError:
        changed = True
    if changed:
        import os
        directory = os.path.dirname(dest)
        if directory:
            os.makedirs(directory, exist_ok=True)
        with open(dest, "wb") as handle:
            handle.write(payload)
    module.exit_json(changed=changed, dest=dest, score=score, pass_count=passed, fail_count=failed, waived_count=waived)


if __name__ == "__main__":
    main()
