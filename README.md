# Cyber Hardware Recommendation Studio

This tool recommends cyber security hardware manufacturers and products against NIC/STL-style requirements.
Firewall, Anti-DDoS, WAF, NDR, NIPS/IPS, Anti-APT/Sandbox, and SSL Offloader selection now live in one unified recommender.

## Run

```powershell
cd "C:\Users\hp\Desktop\nic_firewall_ranker"
.\run_local.ps1 -Install
```

After the first installation, use:

```powershell
.\run_local.ps1
```

The launcher creates a temporary local password, prints the URL, and automatically moves to the next free port if `8515` is busy. To request another starting port:

```powershell
.\run_local.ps1 -Port 8600
```

## Go-Live Quick Check

Run this before every demo or deployment:

```powershell
.\release_check.ps1
```

The strict company-deployment gate requires company identity, security infrastructure attestations, and sufficient trusted catalog coverage. Start from `.env.production.example`, then run:

```powershell
.\release_check.ps1 -Strict
```

## Docker Deployment

```powershell
docker build -t nic-firewall-recommender .
docker run --rm -p 8501:8501 nic-firewall-recommender
```

Then open:

```text
http://localhost:8501
```

For cloud deployment, see `DEPLOYMENT.md`.

## What You Can Do

- Upload a requirement/specification PDF.
- Review and correct extracted requirement values.
- Rank by manufacturer.
- Rank by individual product.
- Compare selected products side by side.
- Upload a verified product catalog JSON.
- Upload product catalogs as JSON, CSV, or Excel.
- Download a product catalog Excel template.
- Upload a manufacturer datasheet PDF and create a draft product record.
- Extract multiple products from table/matrix datasheet PDFs when possible.
- Edit product data inside the app.
- Save verified product databases inside the app.
- Save/load projects.
- Choose scoring mode: balanced, performance, budget, or compliance.
- View a scoring explanation page.
- Track India firewall vendor coverage.
- Check market/data readiness.
- Review official vendor source links.
- Track an audit trail for saved projects and product database changes.
- Shortlist products and generate a compliance matrix.
- View charts for manufacturer scores, product scores, evidence, and throughput.
- Use `Unified Recommender` to choose any security hardware type and rank official-source products.
- Compare Anti-DDoS, WAF, NDR, NIPS/IPS, Anti-APT/Sandbox, and SSL Offloader options from the hardware catalog.
- Compare additional platform categories: SIEM, SOAR, DAM, PAM, ZTNA, EDR, Secure Web Gateway, and Email Security Gateway.
- Use RFP sizing presets for hardware line items such as Type-1/Type-2/Type-3 NIPS and Type-1/Type-2 SSL Offloader.
- Use firewall type recommendations for Type-1 branch, Type-2 distribution, Type-3 data centre, and Type-4 high-end data centre firewalls.
- Run official-source refresh from the Sources tab to fetch vendor pages/PDFs and queue review candidates.
- Enable automatic source refresh with `$env:AUTO_REFRESH_SOURCES="1"` before launching Streamlit.
- Inspect PDF extraction diagnostics after upload to see detected sections, candidate lines, active metrics, and warnings.
- Review winner-vs-runner-up comparison, evidence quality, and source trust before accepting a recommendation.
- Download branded PDF, HTML, Markdown, CSV, JSON, and Excel outputs for the active recommendation.
- Use hardware catalog admin filters to find untrusted rows and vendor-confirmation gaps.
- Use `RFP Bundle` to recommend every non-firewall RFP hardware line in one table.
- Use `Hardware Charts` for the selected hardware type instead of firewall-only charts.
- Download a full RFP hardware vendor response workbook with separate sheets per line item.
- Add report branding with prepared-for and prepared-by fields.
- Download a vendor response Excel sheet.
- Download PDF, HTML, Markdown, CSV, and JSON outputs.
- Download a full Excel workbook.

## Best Workflow

1. Run the web app.
2. Upload the requirement PDF.
3. Correct the extracted values in the sidebar.
4. Check `PDF extraction diagnostics` and correct any questionable values in the sidebar.
5. Run `Sources -> Market Refresh` to queue current official-source candidates.
6. Upload manufacturer datasheets in `PDF Extraction`.
7. Add all table-extracted products, or add the single-product fallback draft.
8. Fix values in `Verified Database`.
9. Save the verified product database.
10. Check `India Coverage` and `Sources` to see which vendors still need product data.
11. Choose scoring mode in the sidebar.
12. Check `RFP Bundle` for firewall type recommendations and every non-firewall line item.
13. Check `Manufacturer Ranking`, `Product Ranking`, and `Compare Products`.
14. Select shortlisted products.
15. Check the `Compliance Matrix`.
16. Check the `Charts` tab for presentation visuals.
17. Use `What do you want to recommend?` in the sidebar to switch between Firewall, Anti-DDoS, WAF, NDR, NIPS/IPS, Anti-APT, SSL Offloader, SIEM, SOAR, DAM, PAM, ZTNA, EDR, SWG, and Email Security.
18. Save the project.
19. Generate and download the PDF report, Excel workbook, vendor response sheet, and product catalog JSON.

## Important

`data/products_seed.json` is starter/demo data. For serious use, verify product values from official manufacturer datasheets or websites.

The 15,000-row catalog is research coverage, not 15,000 independently verified products. Strict deployment uses only rows with adequate official-source evidence and fails categories that do not yet meet the configured trusted-depth threshold.

The system is intentionally explainable, not black-box. It checks mandatory requirements first, then scores performance, features, support, cost, and evidence quality.

Vendor names alone are not enough for ranking. A vendor becomes rankable only after at least one product model has verified specifications in the product catalog.

For the hardware suite, products with unclear official Gbps sizing are kept visible for research but blocked from final trusted recommendation until vendor confirmation is added.

Platform categories use their own capacity units: SIEM uses EPS/FPM, EDR uses protected endpoints, PAM/ZTNA/SWG use licensed users, email security uses mailboxes, and SOAR/DAM use integrations or data sources. An unsized platform requirement may produce a functional shortlist, but the app blocks a final winner until category-specific sizing evidence is present.

The strongest workflow is to use trusted-only mode for final decisions, then use the gap analysis and evidence viewer to decide which vendor datasheets or OEM confirmations still need to be collected.

If a performance requirement is set to `0`, that metric is ignored instead of giving every product a perfect score for that metric.

For manual firewall entries, the app expects enough non-zero sizing values to avoid weak recommendations. For uploaded RFP PDFs, section-aware extraction can produce a best-fit draft with fewer values, but the diagnostics panel will warn you to review the extracted fields before procurement use.

Automatic source refresh does not blindly trust scraped data. It queues candidates in `outputs/catalog_refresh_candidates.json`; promote rows into the verified catalog only after exact model, metric, unit, and source evidence are checked.

The official-source refresh is bounded and parallelized. Every successful fetch records its UTC retrieval time and SHA-256 hash. Run the evidence and MNC audits directly when reviewing a release:

```powershell
python catalog_refresh.py --workers 8
python official_source_audit.py --workers 8 --timeout 30 --strict
python mnc_readiness_audit.py --strict
```

Audit artifacts are written to `outputs/MNC_READINESS_AUDIT.md`, `outputs/mnc_readiness_audit.json`, and `outputs/official_source_evidence_ledger.json`.

Production controls now include hostile-upload validation, optional fail-closed malware scanning, role-based identity, two-person export/catalog approval, SHA-256 artifact binding, tamper-evident audit events, and Excel formula-injection protection. Company SSO/MFA, HTTPS/security headers, encrypted storage, backup restore, monitoring, privacy/legal approval, and independently verified catalog depth still require deployment-owner evidence. See `SECURITY.md`, `DEPLOYMENT.md`, and `MNC_PRODUCTION_RUNBOOK.md`.

## CLI

```powershell
python cli_rank.py --requirements data\nic_test_requirement.json --products data\products_seed.json --report-output outputs\firewall_recommendation_report.md --pdf-output outputs\firewall_recommendation_report.pdf
```

## Tests

```powershell
python -m pytest -q
```
