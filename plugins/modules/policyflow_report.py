#!/usr/bin/python
"""Write a one-page PDF dashboard from check findings. Does not change remote hosts."""

DOCUMENTATION = r"""
---
module: policyflow_report
short_description: Write the check dashboard as a PDF
description:
  - Count pass, fail, and waived findings and write a dashboard PDF.
options:
  dest:
    description: Path of the PDF on the control node.
    required: true
    type: path
  hosts:
    description: Machines and their findings.
    required: true
    type: list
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


def totals(hosts):
    findings = []
    for host in hosts:
        findings.extend(host.get("findings") or [])
    passed = sum(1 for item in findings if item.get("result") == "pass")
    failed = sum(1 for item in findings if item.get("result") == "fail")
    waived = sum(1 for item in findings if item.get("result") == "waived")
    decided = passed + failed
    score = int(round(100.0 * passed / decided)) if decided else 0
    return passed, failed, waived, score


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


def result_color(result):
    if result == "pass":
        return PASS
    if result == "fail":
        return FAIL
    return WAIVED


def draw_dashboard(hosts):
    passed, failed, waived, score = totals(hosts)
    page = Page()
    page.fill(PAPER, 0, 0, 612, 792)
    page.fill(NAVY, 0, 714, 612, 78)
    page.text("F2", 22, 36, 748, "PolicyFlow", WHITE)
    page.text("F1", 10, 36, 728, "Check report", (0.78, 0.84, 0.90))
    page.text("F1", 10, 430, 746, "%d machine%s in this run" % (len(hosts), "" if len(hosts) == 1 else "s"), (0.78, 0.84, 0.90))

    page.fill(WHITE, 36, 560, 250, 130)
    page.text("F1", 9, 52, 662, "SCORE", MUTED)
    page.text("F2", 42, 52, 608, "%d" % score, INK)
    page.text("F1", 11, 128, 622, "of 100", MUTED)
    bar = score / 100.0
    page.fill(LINE, 52, 584, 202, 8)
    tone = PASS if score >= 80 else AMBER if score >= 50 else FAIL
    page.fill(tone, 52, 584, 202 * bar, 8)
    page.text("F1", 8, 52, 568, "Pass divided by pass and fail. Waived is not in the score.", MUTED)

    cards = (
        (302, "PASS", passed, PASS),
        (404, "FAIL", failed, FAIL),
        (506, "WAIVED", waived, WAIVED),
    )
    for left, label, count, color in cards:
        page.fill(WHITE, left, 590, 90, 100)
        page.fill(color, left, 678, 90, 6)
        page.text("F1", 8, left + 12, 656, label, MUTED)
        page.text("F2", 28, left + 12, 616, str(count), INK)

    page.text("F2", 13, 36, 528, "Findings", INK)
    page.text("F1", 9, 36, 512, "Each row is one check on one machine. The result is the observed value compared with the desired value.", MUTED)

    columns = (36, 168, 250, 390)
    headers = ("Check", "Result", "Desired", "Observed")
    y = 486
    page.fill(NAVY, 36, y, 540, 22)
    for left, label in zip(columns, headers):
        page.text("F1", 8, left + 8, y + 7, label, WHITE)
    y -= 26

    row_index = 0
    for host in hosts:
        if y < 72:
            break
        page.text("F2", 10, 36, y + 4, clip(host.get("host", ""), 40), NAVY)
        y -= 22
        for finding in host.get("findings") or []:
            if y < 48:
                break
            if row_index % 2 == 0:
                page.fill((0.985, 0.985, 0.98), 36, y - 4, 540, 24)
            page.text("F1", 9, columns[0] + 8, y + 3, clip(finding.get("name"), 22), INK)
            color = result_color(finding.get("result"))
            page.fill(color, columns[1] + 6, y, 52, 14)
            page.text("F1", 8, columns[1] + 14, y + 3, clip(finding.get("result"), 8), WHITE)
            page.text("F1", 8, columns[2] + 8, y + 3, clip(finding.get("desired"), 24), MUTED)
            page.text("F1", 8, columns[3] + 8, y + 3, clip(finding.get("observed"), 32), INK)
            y -= 26
            row_index += 1

    page.text("F1", 8, 36, 28, "PolicyFlow check. A pass means the observed value matched the desired value.", MUTED)
    return [page]


def pdf_bytes(pages):
    objects = [None, None, None]
    objects[1] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    objects[2] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>"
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
        ),
        supports_check_mode=True,
    )
    hosts = module.params["hosts"]
    passed, failed, waived, score = totals(hosts)
    if module.check_mode:
        module.exit_json(changed=False, score=score, pass_count=passed, fail_count=failed, waived_count=waived)
    payload = pdf_bytes(draw_dashboard(hosts))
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
    module.exit_json(
        changed=changed,
        dest=dest,
        score=score,
        pass_count=passed,
        fail_count=failed,
        waived_count=waived,
    )


if __name__ == "__main__":
    main()
