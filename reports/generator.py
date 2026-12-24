import logging
from pathlib import Path
from typing import Dict, Any, Optional
from datetime import datetime
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

import config
from core.models import Report
from core.utils import generate_report_id
from intelligence.danger_engine import calculate_security_posture, analyze_real_danger
from intelligence.recipes import get_fix_recipes, generate_dev_ticket_markdown

logger = logging.getLogger(__name__)

MARGIN = 48  # around a PDF page, in points


def _enrich_report_data(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """Helper to enrich report data with Plain-English danger analysis and code fix recipes."""
    findings = report_data.get("all_findings") or report_data.get("findings") or []
    target_url = str(report_data.get("target") or report_data.get("target_url") or "")

    posture = calculate_security_posture(findings)
    report_data["posture"] = posture

    for f in findings:
        f["danger"] = analyze_real_danger(f)
        f["recipes"] = get_fix_recipes(f)
        f["dev_ticket"] = generate_dev_ticket_markdown(f, target_url=target_url)

    return report_data


def page_assets() -> Dict[str, Markup]:
    """The dashboard's own CSS and scripts, placed inside the report so a saved file still looks right."""
    static = Path(__file__).parent.parent / "ui" / "static"
    return {name: Markup((static / path).read_text(encoding="utf-8")) for name, path in
            (("fonts_css", "css/fonts.css"), ("shared_css", "css/app.css"), ("theme_js", "js/theme.js"), ("field_js", "js/field.js"))}


class ReportGenerator:
    """Generate HTML and PDF reports from scan results."""

    def __init__(self, template_dir: Optional[str] = None):
        if template_dir is None:
            template_dir = str(Path(__file__).parent / "templates")
        
        self.env = Environment(
            loader=FileSystemLoader(template_dir),
            autoescape=select_autoescape(['html', 'xml'])
        )
        self.env.globals.update(page_assets())

    def generate_html(self, report: Report, output_path: Optional[str] = None) -> str:
        """Generate HTML report from Report object."""
        template = self.env.get_template("report.html")
        report_dict = report.to_dict()
        rep_id = getattr(report, "report_id", None)
        if not rep_id or not isinstance(rep_id, str):
            rep_id = report_dict.get("report_id")
        if not rep_id or not isinstance(rep_id, str):
            if output_path:
                rep_id = Path(output_path).stem.replace("report_", "").replace("scan_", "")
            else:
                rep_id = generate_report_id()
            if hasattr(report, "report_id"):
                report.report_id = rep_id
        report_dict["report_id"] = rep_id
        
        report_dict = _enrich_report_data(report_dict)
        html_content = template.render(report=report_dict, report_id=rep_id)
        
        if output_path:
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html_content)
            logger.info(f"HTML report saved to {output_path}")
            return str(output_file)
        
        return html_content

    def generate_from_dict(self, report_data: Dict[str, Any], 
                          output_path: Optional[str] = None) -> str:
        """Generate HTML report from dictionary."""
        template = self.env.get_template("report.html")
        rep_id = report_data.get("report_id")
        if not rep_id or not isinstance(rep_id, str):
            if output_path:
                rep_id = Path(output_path).stem.replace("report_", "").replace("scan_", "")
            else:
                rep_id = generate_report_id()
            report_data["report_id"] = rep_id
        
        report_data = _enrich_report_data(report_data)
        html_content = template.render(report=report_data, report_id=rep_id)
        
        if output_path:
            output_file = Path(output_path)
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(html_content)
            logger.info(f"HTML report saved to {output_path}")
            return str(output_file)
        
        return html_content

    def generate_pdf(self, report_data: Dict[str, Any], output_path: str) -> str:
        """Write the report as a PDF: the verdict and where to start on the first page, then every finding, worst first."""
        import xml.sax.saxutils as saxutils
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import Flowable, HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib import colors
        from reportlab.pdfgen import canvas

        report_data = _enrich_report_data(report_data)

        class NumberedCanvas(canvas.Canvas):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self._saved_page_states = []

            def showPage(self):
                self._saved_page_states.append(dict(self.__dict__))
                self._startPage()

            def save(self):
                num_pages = len(self._saved_page_states)
                for state in self._saved_page_states:
                    self.__dict__.update(state)
                    self.draw_page_number(num_pages)
                    canvas.Canvas.showPage(self)
                canvas.Canvas.save(self)

            def draw_page_number(self, page_count):
                self.saveState()
                self.setFont('Helvetica', 8)
                self.setFillColor(colors.HexColor('#5F5879'))
                self.drawString(MARGIN, 30, 'Confidential. Made by AutoSecAudit.')
                self.drawRightString(letter[0] - MARGIN, 30, f'Page {self._pageNumber} of {page_count}')
                self.restoreState()

        class SeverityLine(Flowable):
            """A square in the severity color, then the word, as on the web page."""
            def __init__(self, name, extra, fill, color):
                super().__init__()
                self.name, self.extra, self.fill, self.color = name, extra, fill, color

            def wrap(self, available_width, available_height):
                return available_width, 12

            def draw(self):
                self.canv.setFillColor(self.fill)
                self.canv.roundRect(0, 2, 7, 7, 1.5, stroke=0, fill=1)
                self.canv.setFillColor(self.color)
                self.canv.setFont('Helvetica-Bold', 8.5)
                self.canv.drawString(12, 2.5, self.name)
                self.canv.setFont('Helvetica', 8.5)
                self.canv.drawString(12 + self.canv.stringWidth(self.name, 'Helvetica-Bold', 8.5) + 10, 2.5, self.extra)

        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        ink, soft, faint = colors.HexColor('#1B1533'), colors.HexColor('#4B4467'), colors.HexColor('#5F5879')
        rule, tint = colors.HexColor('#D9D5E6'), colors.HexColor('#F4F2FB')
        # Same colors as the light theme in ui/static/css/app.css
        fills = {name: colors.HexColor(code) for name, code in (
            ('critical', '#B80D48'), ('high', '#E8701F'), ('medium', '#F5D14A'), ('low', '#0C8F6A'), ('info', '#3A70EA'))}
        width = letter[0] - 2 * MARGIN

        def style(name, size, leading, color=ink, font='Helvetica', **more):
            return ParagraphStyle(name, fontName=font, fontSize=size, leading=leading, textColor=color, **more)

        title_style = style('Title', 22, 27, font='Helvetica-Bold')
        verdict_style = style('Verdict', 16, 20, font='Helvetica-Bold')
        h2_style = style('Heading', 13, 17, font='Helvetica-Bold', spaceBefore=20, spaceAfter=6)
        finding_style = style('Finding', 11.5, 15, font='Helvetica-Bold')
        body_style = style('Body', 9.5, 13.5, soft)
        small_style = style('Small', 8.5, 12, faint)
        code_style = style('Code', 8.5, 12, soft, font='Courier')
        grade_style = style('Grade', 40, 46, font='Helvetica-Bold')

        def text(value: Any, limit: int = 0) -> str:
            """Findings hold text from the scanned app, so everything is escaped before ReportLab reads it as markup."""
            value = str(value or '').strip()
            if limit and len(value) > limit:
                value = value[:limit].rstrip() + ' ...'
            return saxutils.escape(value).replace('\n', '<br/>')

        def level(finding: Dict[str, Any]) -> str:
            name = str(finding.get('severity') or 'info').lower()
            return name if name in fills else 'info'

        def place(finding: Dict[str, Any]) -> str:
            endpoint = str(finding.get('endpoint') or '')
            if endpoint.startswith('/'):
                return f"{finding.get('method') or 'GET'} {endpoint}"
            return endpoint or ':'.join(str(part) for part in (finding.get('host'), finding.get('port')) if part)

        def row(cells: list, widths: list, *commands: tuple) -> Table:
            table = Table([cells], colWidths=widths)
            table.setStyle(TableStyle([('LEFTPADDING', (0, 0), (-1, -1), 0), ('RIGHTPADDING', (0, 0), (-1, -1), 0),
                                       ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 0),
                                       ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'), *commands]))
            return table

        target_name = str(report_data.get('target') or 'Unknown target')
        doc = SimpleDocTemplate(str(output_file), pagesize=letter, leftMargin=MARGIN - 6, rightMargin=MARGIN - 6, topMargin=48,  # the frame adds 6
                                bottomMargin=56, title=f"AutoSecAudit Report - {target_name}", author="AutoSecAudit")

        order = {name: number for number, name in enumerate(fills)}
        sureness = {'high': 0, 'medium': 1, 'low': 2}
        findings = sorted(report_data.get('all_findings') or report_data.get('findings') or [],
                          key=lambda f: (order[level(f)], sureness.get(str(f.get('confidence') or 'medium').lower(), 1)))
        counts = {name: sum(1 for f in findings if level(f) == name) for name in fills}

        # First page: which app, how bad it is, and where to start
        meta = [f"Scanned {text(report_data.get('timestamp') or 'at an unknown time')}"]
        if report_data.get('auth_status'):
            meta.append(f"Sign-in: {text(report_data['auth_status'])}")
        story = [Paragraph(f'Security report for {text(target_name)}', title_style), Spacer(1, 4), Paragraph(', '.join(meta), body_style)]
        if report_data.get('scan_mode') == 'demo':
            story += [Spacer(1, 8), Paragraph('<b>DEMO MODE - simulated results.</b> No live scan was run against this target.', body_style)]

        posture = report_data.get('posture') or calculate_security_posture(findings)
        headline, _, rest = str(posture['summary']).partition('. ')
        verdict = [Paragraph(text(headline.rstrip('.')), verdict_style), Spacer(1, 4)]
        if rest:
            verdict += [Paragraph(text(rest), body_style), Spacer(1, 4)]
        verdict.append(Paragraph(f"Grade {text(posture['grade'])}: {text(posture['grade_label'])}, score {posture['score']} of 100", small_style))
        story += [Spacer(1, 20), row([Paragraph(text(posture['grade']), grade_style), verdict], [96, width - 96],
                                     ('BACKGROUND', (0, 0), (-1, -1), tint), ('LEFTPADDING', (0, 0), (0, 0), 20),
                                     ('TOPPADDING', (0, 0), (-1, -1), 18), ('BOTTOMPADDING', (0, 0), (-1, -1), 18)), Spacer(1, 16)]

        present = [name for name in fills if counts[name]]
        if present:
            story += [row([''] * len(present), [width * counts[name] / len(findings) for name in present],
                          *[('BACKGROUND', (n, 0), (n, 0), fills[name]) for n, name in enumerate(present)],
                          ('LINEAFTER', (0, 0), (-2, -1), 2, colors.white), ('FONTSIZE', (0, 0), (-1, -1), 4), ('LEADING', (0, 0), (-1, -1), 8)),
                      Spacer(1, 8), Paragraph(f"<b>{len(findings)} finding{'' if len(findings) == 1 else 's'}:</b> "
                                              + ', '.join(f'{counts[name]} {name}' for name in present), body_style),
                      Paragraph('Start with these', h2_style)]
            for number, finding in enumerate(findings[:5], 1):
                story.append(row([SeverityLine('', '', fills[level(finding)], soft), Paragraph(f'<b>{number}. {text(finding.get("title"), 160)}</b>', style('First', 9.5, 13)),
                                  Paragraph(text(place(finding), 90), code_style)], [14, width * 0.6 - 14, width * 0.4],
                                 ('LINEBELOW', (0, 0), (-1, -1), 0.5, rule), ('TOPPADDING', (0, 0), (-1, -1), 7), ('BOTTOMPADDING', (0, 0), (-1, -1), 7)))
        else:
            story.append(Paragraph('This scan found nothing. That does not prove the app is safe, only that these scanners saw no flaw.', body_style))

        if findings:
            story += [PageBreak(), Paragraph('All findings', style('All', 16, 22, font='Helvetica-Bold', spaceAfter=4))]
        for number, finding in enumerate(findings, 1):
            danger = finding.get('danger') or analyze_real_danger(finding)
            severity, evidence = level(finding), finding.get('evidence') or finding.get('raw_output')
            advice = danger.get('how_to_fix') or finding.get('remediation')
            references = [str(value) for value in (finding.get('owasp_tag'), finding.get('cwe_id'), finding.get('cve_id')) if value]
            head = [HRFlowable(width='100%', thickness=0.5, color=rule, spaceBefore=12, spaceAfter=10),
                    SeverityLine(severity.capitalize(), f"{str(finding.get('confidence') or 'medium').capitalize()} confidence", fills[severity], soft),
                    Spacer(1, 3), Paragraph(f'{number}. {text(finding.get("title") or "Untitled finding")}', finding_style)]
            if place(finding):
                head += [Spacer(1, 2), Paragraph(text(f"{place(finding)} {finding.get('param') or ''}", 200), code_style)]
            body = []
            if danger.get('headline'):
                body += [Spacer(1, 6), Paragraph(f"<b>{text(danger['headline'])}.</b> {text(danger.get('what_attacker_can_do'))}", body_style)]
            if evidence:
                body += [Spacer(1, 5), Paragraph('<b>Proof</b>', body_style), Paragraph(text(evidence, 500), code_style)]
            elif finding.get('description'):
                body += [Spacer(1, 5), Paragraph(f"<b>What the scanner saw.</b> {text(finding['description'], 700)}", body_style)]
            if advice:
                body += [Spacer(1, 5), Paragraph(f'<b>How to fix it.</b> {text(advice, 1200)}', body_style)]
            if references:
                body += [Spacer(1, 5), Paragraph(text(', '.join(references)), small_style)]
            length = sum(len(str(value or '')) for value in (advice, danger.get('what_attacker_can_do'))) + min(len(str(evidence or finding.get('description') or '')), 700)
            story += [KeepTogether(head + body)] if length < 1500 else [KeepTogether(head + body[:2]), *body[2:]]

        doc.build(story, canvasmaker=NumberedCanvas)
        logger.info(f"PDF report saved to {output_path}")
        return str(output_file)

    def generate_report(self, report: Report, 
                       previous_report: Optional[Report] = None,
                       output_path: Optional[str] = None) -> str:
        """Generate full report with optional delta comparison."""
        if previous_report:
            from intelligence.delta import DeltaAnalyzer
            delta_analyzer = DeltaAnalyzer()
            delta = delta_analyzer.compare(report, previous_report)
            report_data = report.to_dict()
            report_data["delta"] = delta
        else:
            report_data = report.to_dict()
        
        rep_id = getattr(report, "report_id", None)
        if not rep_id or not isinstance(rep_id, str):
            rep_id = report_data.get("report_id")
        if not rep_id or not isinstance(rep_id, str):
            rep_id = generate_report_id()
            if hasattr(report, "report_id"):
                report.report_id = rep_id
        report_data["report_id"] = rep_id

        if output_path is None:
            output_path = f"{config.REPORTS_DIR}/report_{rep_id}.html"
        
        return self.generate_from_dict(report_data, output_path)
