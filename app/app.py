from fastapi import FastAPI, Body
from pydantic import BaseModel
from typing import List, Optional
import re
import json

app = FastAPI(title="Obsolete SAP Report Detector — Rule2480067")

# ------------------------------------------------------------
# SNIPPET HELPER
# ------------------------------------------------------------
def extract_line(text: str, pos: int) -> str:
    s = text.rfind("\n", 0, pos) + 1
    e = text.find("\n", pos)
    if e == -1:
        e = len(text)
    return text[s:e].strip()

def get_line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1

# ------------------------------------------------------------
# OBSOLETE REPORT LIST (SAP Note 2480067)
# ------------------------------------------------------------
OBSOLETE_REPORTS = [
    "/ATL/PCN874", "/BGLOCS/FI_AA_TAX_DEPR", "/BGLOCS/FI_CFS", "/BGLOCS/FI_FIXASSREP01",
    "/BGLOCS/FI_RFASLD20", "/CCEE/HRFI_EC_TAX", "/CCEE/HRFI_RFUVDE00",
    "/CCEE/HR_GL_ACCOUNT_STATEMENT", "/CCEE/HR_OPZ_STAT_1",
    "/CCEE/ROFI_394_2016", "/CCEE/ROFIRFUVDE2017", "/CCEE/ROFI_VIES_390_XML",
    "/CCEE/ROFITRIAL", "/CCEE/RO_ACHART", "/CCEE/RSFIAA_TAX_DEPR_GROUP",
    "/CCEE/SIFIDDV1", "/CCEE/SIFI_EXPORT_GL_LINE", "/CCEE/SIFI_KRD",
    "/CCEE/SIFI_POBOTI1", "/CCEE/SIFI_POBOTI3", "/CCEE/SIFI_RFASLM00_SI",
    "/CCEE/SIFI_SFR", "/SAPTR/KDVBaBs", "CL_WHT_AT", "CO_WHT_INCOME_DCL",
    "CO_WHT_VAT_DCL", "FITR_INVTRY", "FOT_B2A_ADMIN", "J_1AFONR", "J_1AF205",
    "J_1AF217", "J_1AF317", "J_1GCL000", "J_1GFPAREPORT", "J_1GGL000",
    "J_1GTBDE0", "J_1GTBGL0", "J_1GTBKR0", "J_1GVL000", "J_3RFFORM4",
    "J_3RF_BUY_BOOK_03", "J_3RF_REGISTERS", "J_3RF_REGINV", "J_3RF_SELL_BOOK_02",
    "J_3RF_TAX_REPORT", "J_3RF_TAX_XML_EXPORT", "J_3RF_VAT_CLARIF_REQUEST",
    "J_3RM_RN_OPERATIONS", "J_3RVATDECL", "J_3R_PTAX_DECL", "J_3R_TTAX_DECL",
    "J_CL_BALANCE_SHEET", "RAIDSG_CAP_ALLOW", "RAIDSG_CAP_RETIRE", "RAITAR01",
    "RAITAR02", "RAIDIT_DEPR", "RFASLD02", "RFASLD11B", "RFASLD12",
    "RFASLD15", "RFASLD20", "RFBILA00", "RFCLLIB01", "RFCLLIB01_PE",
    "RFCLLIB02", "RFCLLIB03_PE", "RFCLLIB04_PE", "RFGLKR00",
    "RFIDHU_AUDIT_REPORT", "RFIDHU_DSP", "RFIDMXFORMAT29", "RFIDPL07",
    "RFIDPL10", "RFIDPL15", "RFIDYYWT", "RFITEMAR_NO", "RFITEMAP_NO",
    "RFITEMGL_NO", "RFQSCI01", "RFUMSV00", "RFUMSV45R", "RFUMSV49R",
    "RFUSVB10", "RFUTAX00", "RFUVDE00", "RFVEPBOOK", "RFVESBOOK",
    "RPFIEG_TXCLR", "RPFIEG_TXREM", "RPFIFR_OVERDUE_INV",
    "RPFIGLMX_AUXACCOUNTING", "RPFIGLMX_EACCOUNTING", "RPFIGLMX_JE_DETAILS",
    "RPFIKZ_VATRET", "RPFISKEVAT", "RPFIWTAR_SIRE_SICORE", "RPFIWTIT_CU",
    "RPFIWTQA_TAXR", "RPFIWTSA_CERT", "RPFIWTIN_QRETURNS",
    "RPFIAAPT_MAPAS_FISCAIS", "RPFIMY_GST", "TRIVAT", "TRSLIST"
]

REPORT_RE = re.compile(
    rf"(?P<report>{'|'.join(re.escape(r) for r in OBSOLETE_REPORTS)})",
    re.IGNORECASE
)

# ------------------------------------------------------------
# MODELS (REFERENCE STYLE)
# ------------------------------------------------------------
class Finding(BaseModel):
    prog_name: Optional[str] = None
    incl_name: Optional[str] = None
    types: Optional[str] = None
    blockname: Optional[str] = None
    starting_line: Optional[int] = None
    ending_line: Optional[int] = None
    issues_type: Optional[str] = None
    severity: Optional[str] = None
    message: Optional[str] = None
    suggestion: Optional[str] = None
    snippet: Optional[str] = None

class Unit(BaseModel):
    pgm_name: str
    inc_name: str
    type: str
    name: Optional[str] = None
    code: Optional[str] = ""
    findings: Optional[List[Finding]] = None

# ------------------------------------------------------------
# CORE SCAN
# ------------------------------------------------------------
def scan_unit(unit: Unit) -> dict:
    src = unit.code or ""
    findings = []

    seen = set()

    for m in REPORT_RE.finditer(src):
        report = m.group("report")

        if report.lower() in seen:
            continue
        seen.add(report.lower())

        affected_line = extract_line(src, m.start())

        findings.append(Finding(
            prog_name=unit.pgm_name,
            incl_name=unit.inc_name,
            types=unit.type,
            blockname=unit.name,
            starting_line=get_line_no(src, m.start()),
            ending_line=get_line_no(src, m.start()),
            issues_type="ObsoleteReportUsage",
            severity="error",
            message=f"Report '{report}' is obsolete as per SAP Note 2480067.",
            suggestion=f"Report '{report}' migrated to DRC. Stop using this report.",
            snippet=affected_line
        ))

    obj = unit.model_dump()
    obj["findings"] = [f.model_dump() for f in findings]
    return obj

# ------------------------------------------------------------
# ENDPOINTS (ALWAYS TWO)
# ------------------------------------------------------------
@app.post("/remediate-array")
async def detect_obsolete_reports_array(units: List[Unit] = Body(...)):
    results = []
    for u in units:
        res = scan_unit(u)
        if res["findings"]:
            results.append(res)
    return results

@app.post("/remediate")
async def detect_obsolete_reports(unit: Unit = Body(...)):
    return scan_unit(unit)
